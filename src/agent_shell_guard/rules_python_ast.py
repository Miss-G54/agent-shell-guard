"""Deep Python inline and script AST safety analyzer (`ASG-EXEC-001`, `ASG-GUARD-001`)."""
from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Callable, Sequence

from agent_shell_guard.ephemeral_code_audit import check_python_ephemeral_exfil
from agent_shell_guard.models import Finding, GuardPolicy, Severity
from agent_shell_guard.net_download_helpers import is_localhost_url
from agent_shell_guard.python_ast_helpers import (
    _fold_int,
    call_arg,
    collect_bindings,
    const_str,
    decode_encoded_payload,
    is_os_open_write,
    is_write_open,
    resolve_fq_name,
)

DANGEROUS_RM_TARGETS = frozenset({
    "/", "/*", "~", "~/*", "$HOME", "${HOME}", "$HOME/*", "${HOME}/*", ".", "..", "*",
    "/etc", "/usr", "/var", "/bin", "/sbin", "/boot", "/lib", "/lib64", "/home", "/root", "/opt", "/srv",
})
ROOT_PERM_TARGETS = frozenset({"/", "/*", "/etc", "/usr", "/var", "/bin", "/sbin", "/boot"})
SHELL_DANGER_SNIPPET_RE = re.compile(
    r"(?:rm\s+(?:--?[a-zA-Z0-9-]+\s+)*(?:-[a-zA-Z0-9]*[rR][a-zA-Z0-9]*|--recursive)\b"
    r"(?:\s+--?[a-zA-Z0-9-]+)*(?:\s+--)?\s+(?:/+|/\*|~|\$HOME|\$\{HOME\})(?:$|[\s;|&'\"])"
    r"|docker\s+(?:system|container|volume)\s+prune"
    r"|docker\s+(?:rm|stop|kill)\b.*docker\s+ps|\bmkfs(?:\.\w+)?\b|\bwipefs\b|\bdd\b[^\n]*of=/dev/"
    r"|\b(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash|zsh|dash)\b)"
)
INLINE_DESTRUCTIVE_RE = re.compile(
    r"(?:shutil\.rmtree\s*\(\s*['\"](?:/|/\*|/etc|/usr|/var|/home|~)['\"]"
    r"|rmSync\s*\(\s*['\"](?:/|/\*|/etc|/usr|/var|/home|~)['\"]"
    r"|(?:os\.system|subprocess\.(?:run|Popen|call|check_call|check_output))\s*\([^)]*"
    r"(?:rm\s+-[a-zA-Z]*r[a-zA-Z]*\s+/|docker['\",\s]+(?:system|container|volume)['\",\s]+prune"
    r"|docker['\",\s]+(?:rm|stop|kill)['\",\s]+.*docker\s+ps|mkfs|wipefs|dd\s+if=))"
)

_MAX_AST_DEPTH = 2
_RAW_DEV_WRITE_RE = re.compile(
    r"^/dev/(?:sd[a-z]\d*|hd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|"
    r"nvme\d+n\d+(?:p\d+)?|loop\d+|dm-\d+|mapper/\S+|mem|kmem)$"
)
_SHELL_EXEC_FUNCS = frozenset({
    "os.system",
    "os.popen",
    "posix.system",
    "posix.popen",
    "nt.system",
    "pty.spawn",
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
})
_OS_EXEC_LIST_FUNCS = frozenset(
    {"os.execv", "os.execve", "os.execvp", "os.execvpe", "os.posix_spawn", "os.posix_spawnp"}
)
_OS_EXEC_VAR_FUNCS = frozenset({"os.execl", "os.execle", "os.execlp", "os.execlpe"})
_OS_SPAWN_LIST_FUNCS = frozenset({"os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe"})
_OS_SPAWN_VAR_FUNCS = frozenset({"os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe"})
_PY_REMOTE_FETCH_FUNCS = frozenset({
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "requests.get",
    "requests.post",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "httpx.request",
})
_PY_SOCKET_CONNECT_FUNCS = frozenset({"socket.create_connection"})
_PY_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"})
_SH_BIN_RE = re.compile(r"(?:/bin/)?(?:ba|z|da|k|a)?sh\b|cmd\.exe|powershell", re.IGNORECASE)
_GUARD_PATH_FUNCS: dict[str, tuple[tuple[int, tuple[str, ...]], ...]] = {
    "os.remove": ((0, ("path",)),),
    "os.unlink": ((0, ("path",)),),
    "os.truncate": ((0, ("path",)),),
    "posix.remove": ((0, ("path",)),),
    "posix.unlink": ((0, ("path",)),),
    "posix.truncate": ((0, ("path",)),),
    "shutil.rmtree": ((0, ("path",)),),
    "os.rename": ((0, ("src",)), (1, ("dst",))),
    "os.replace": ((0, ("src",)), (1, ("dst",))),
    "posix.rename": ((0, ("src",)), (1, ("dst",))),
    "posix.replace": ((0, ("src",)), (1, ("dst",))),
    "shutil.move": ((0, ("src",)), (1, ("dst",))),
    "shutil.copy": ((1, ("dst",)),),
    "shutil.copy2": ((1, ("dst",)),),
    "shutil.copyfile": ((1, ("dst",)),),
}


def normalize_fs_target(tok: str) -> str:
    """Normalize a shell/Python POSIX target path while preserving tilde/home globs."""
    raw = tok.strip()
    if not raw:
        return ""
    if raw in ("~", "~/*", "$HOME", "${HOME}", "$HOME/*", "${HOME}/*", "*"):
        return raw
    if raw.startswith("/") or "/." in raw or raw in (".", ".."):
        had_glob_star = raw.endswith("/*")
        norm = posixpath.normpath(raw[:-2] if had_glob_star else raw)
        if norm.startswith("//"):
            norm = "/" + norm.lstrip("/")
        if had_glob_star and norm == "/":
            return "/*"
        return norm
    return raw.rstrip("/") or "/"


def _const_cmd_string(
    node: ast.AST,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
) -> str | None:
    s = decode_encoded_payload(node, mod_aliases, fn_aliases, str_vars)
    if s is not None:
        return s
    if isinstance(node, (ast.List, ast.Tuple)):
        parts: list[str] = []
        for el in node.elts:
            es = decode_encoded_payload(el, mod_aliases, fn_aliases, str_vars)
            if es is None:
                return None
            parts.append(es)
        return " ".join(parts)
    return None


def _receiver_path(
    node: ast.AST,
    mod_aliases: dict[str, str],
    str_vars: dict[str, str],
    fn_aliases: dict[str, str],
    path_vars: dict[str, str],
) -> str | None:
    if isinstance(node, ast.Name):
        return path_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _receiver_path(node.left, mod_aliases, str_vars, fn_aliases, path_vars)
        right = const_str(node.right, str_vars)
        if left is not None and right is not None:
            return posixpath.join(left, right)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("expanduser", "resolve"):
            return _receiver_path(node.func.value, mod_aliases, str_vars, fn_aliases, path_vars)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath":
            base = _receiver_path(node.func.value, mod_aliases, str_vars, fn_aliases, path_vars)
            if base is not None:
                parts = [const_str(a, str_vars) for a in node.args]
                if all(p is not None for p in parts):
                    return posixpath.join(base, *(p for p in parts if p is not None))
        callee = resolve_fq_name(node.func, mod_aliases, fn_aliases, str_vars)
        if callee.endswith("Path.home") or callee == "Path.home":
            return "~"
        if node.args and (callee.endswith("Path") or callee == "Path"):
            parts = [const_str(a, str_vars) for a in node.args]
            if all(p is not None for p in parts):
                return posixpath.join(*(p for p in parts if p is not None))
    return None


def _path_expr(
    node: ast.AST | None,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
    path_vars: dict[str, str],
) -> str:
    if node is None:
        return ""
    rec = _receiver_path(node, mod_aliases, str_vars, fn_aliases, path_vars)
    if rec is not None:
        return rec
    if isinstance(node, ast.Call) and node.args:
        fq = resolve_fq_name(node.func, mod_aliases, fn_aliases, str_vars)
        if fq in ("os.path.join", "posixpath.join"):
            parts = [const_str(a, str_vars) for a in node.args]
            if all(p is not None for p in parts):
                return posixpath.join(*(p for p in parts if p is not None))
        if fq in ("os.path.expanduser", "posixpath.expanduser"):
            return const_str(node.args[0], str_vars) or ""
    return const_str(node, str_vars) or ""


def _join_str_args(
    args: Sequence[ast.AST],
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
) -> str | None:
    if not args:
        return None
    parts = [decode_encoded_payload(a, mod_aliases, fn_aliases, str_vars) for a in args]
    return " ".join(p for p in parts if p is not None) if all(p is not None for p in parts) else None


def _extract_exec_cmd(
    fq: str,
    node: ast.Call,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
) -> str | None:
    if fq in _SHELL_EXEC_FUNCS:
        arg = call_arg(node, 0, ("args", "cmd"))
        return _const_cmd_string(arg, mod_aliases, fn_aliases, str_vars) if arg is not None else None
    if fq == "asyncio.create_subprocess_exec":
        return _join_str_args(node.args, mod_aliases, fn_aliases, str_vars)
    if fq in _OS_EXEC_LIST_FUNCS and len(node.args) >= 2:
        return _const_cmd_string(node.args[1], mod_aliases, fn_aliases, str_vars)
    if fq in _OS_EXEC_VAR_FUNCS and len(node.args) >= 2:
        return _join_str_args(node.args[1:], mod_aliases, fn_aliases, str_vars)
    if fq in _OS_SPAWN_LIST_FUNCS and len(node.args) >= 3:
        return _const_cmd_string(node.args[2], mod_aliases, fn_aliases, str_vars)
    if fq in _OS_SPAWN_VAR_FUNCS and len(node.args) >= 3:
        return _join_str_args(node.args[2:], mod_aliases, fn_aliases, str_vars)
    return None


def _guard_candidates(
    fq: str,
    node: ast.Call,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
    path_vars: dict[str, str],
) -> list[str]:
    cands: list[str] = []
    if fq in ("open", "builtins.open", "io.open") and is_write_open(node, str_vars):
        file_node = call_arg(node, 0, ("file", "path"))
        cands.append(_path_expr(file_node, mod_aliases, fn_aliases, str_vars, path_vars))
    elif fq in ("os.open", "posix.open", "nt.open") and is_os_open_write(node):
        file_node = call_arg(node, 0, ("path",))
        cands.append(_path_expr(file_node, mod_aliases, fn_aliases, str_vars, path_vars))
    elif fq in _GUARD_PATH_FUNCS:
        for idx, kw_names in _GUARD_PATH_FUNCS[fq]:
            arg_node = call_arg(node, idx, kw_names)
            cands.append(_path_expr(arg_node, mod_aliases, fn_aliases, str_vars, path_vars))
    elif isinstance(node.func, ast.Attribute) and node.func.attr in (
        "write_text", "write_bytes", "unlink", "rmdir", "open", "rename", "replace",
    ):
        rec = _receiver_path(node.func.value, mod_aliases, str_vars, fn_aliases, path_vars)
        if node.func.attr in ("rename", "replace"):
            if rec:
                cands.append(rec)
            dst_node = call_arg(node, 0, ("target",))
            cands.append(_path_expr(dst_node, mod_aliases, fn_aliases, str_vars, path_vars))
        elif rec and (node.func.attr != "open" or is_write_open(node, str_vars)):
            cands.append(rec)
    return [c for c in cands if c]


def inspect_python_source(
    code: str,
    raw_segment: str,
    policy: GuardPolicy,
    is_protected_path: Callable[[str, GuardPolicy], bool],
    *,
    depth: int = 0,
) -> list[Finding]:
    """Inspect inline Python (`-c`) or `.py` script source for destructive calls and guard tampering."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        if INLINE_DESTRUCTIVE_RE.search(code):
            return [Finding(
                "ASG-EXEC-001", Severity.CRITICAL, "execution",
                "Inline Python snippet invokes catastrophic filesystem or Docker wipe.",
                raw_segment, "Avoid destructive one-liners; run audited scoped scripts instead.",
            )]
        return []

    mod_aliases, fn_aliases, str_vars = collect_bindings(tree)
    path_assigns: list[tuple[str, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            path_assigns.append((node.targets[0].id, node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            path_assigns.append((node.target.id, node.value))
    path_vars: dict[str, str] = {}
    for _ in range(3):
        changed = False
        for target_id, val_node in path_assigns:
            p = _receiver_path(val_node, mod_aliases, str_vars, fn_aliases, path_vars)
            if p and path_vars.get(target_id) != p:
                path_vars[target_id] = p
                changed = True
        if not changed:
            break

    findings: list[Finding] = []
    has_ext_fetch = False
    has_ext_socket = False
    has_exec_eval = False
    has_revshell_sink = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fq = resolve_fq_name(node.func, mod_aliases, fn_aliases, str_vars)

        if fq in ("exec", "eval", "builtins.exec", "builtins.eval", "compile", "builtins.compile"):
            has_exec_eval = True
            is_exec_eval = fq in ("exec", "eval", "builtins.exec", "builtins.eval")
            if is_exec_eval and node.args and depth < _MAX_AST_DEPTH:
                decoded = decode_encoded_payload(node.args[0], mod_aliases, fn_aliases, str_vars)
                if decoded:
                    findings.extend(
                        inspect_python_source(
                            decoded, raw_segment, policy, is_protected_path, depth=depth + 1
                        )
                    )
            continue

        if fq in _PY_REMOTE_FETCH_FUNCS:
            url_arg = call_arg(node, 0, ("url",))
            url_val = const_str(url_arg, str_vars) if url_arg is not None else None
            if url_val is None or not is_localhost_url(url_val):
                has_ext_fetch = True

        if fq in _PY_SOCKET_CONNECT_FUNCS or (
            isinstance(node.func, ast.Attribute) and node.func.attr == "connect" and node.args
        ):
            target_node = node.args[0]
            host_str: str | None = None
            if isinstance(target_node, (ast.Tuple, ast.List)) and target_node.elts:
                host_str = const_str(target_node.elts[0], str_vars)
            else:
                host_str = const_str(target_node, str_vars)
            if host_str is None or host_str.strip().lower() not in _PY_LOCAL_HOSTS:
                has_ext_socket = True

        if fq in ("os.dup2", "posix.dup2", "pty.spawn"):
            has_revshell_sink = True
        elif fq in _SHELL_EXEC_FUNCS:
            cmd_probe = _extract_exec_cmd(fq, node, mod_aliases, fn_aliases, str_vars)
            if cmd_probe and _SH_BIN_RE.search(cmd_probe):
                has_revshell_sink = True

        if fq in ("shutil.rmtree", "os.removedirs"):
            arg_node = call_arg(node, 0, ("path", "name"))
            arg0 = _path_expr(arg_node, mod_aliases, fn_aliases, str_vars, path_vars)
            if arg0 and normalize_fs_target(arg0) in DANGEROUS_RM_TARGETS:
                findings.append(Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    f"Python code invokes `{fq}({arg0!r})` targeting critical filesystem root.",
                    raw_segment,
                    "Avoid destructive one-liners; scope operations to a dedicated subdirectory.",
                ))

        if fq in ("os.chmod", "posix.chmod") or (
            isinstance(node.func, ast.Attribute) and node.func.attr == "chmod"
        ):
            is_method = isinstance(node.func, ast.Attribute) and fq not in ("os.chmod", "posix.chmod")
            tgt_p = (
                _receiver_path(node.func.value, mod_aliases, str_vars, fn_aliases, path_vars) or ""
                if is_method
                else _path_expr(call_arg(node, 0, ("path",)), mod_aliases, fn_aliases, str_vars, path_vars)
            )
            mode_node = call_arg(node, 0 if is_method else 1, ("mode",))
            mode_val = _fold_int(mode_node) if mode_node is not None else None
            if (
                tgt_p
                and normalize_fs_target(tgt_p) in ROOT_PERM_TARGETS
                and mode_val is not None
                and ((mode_val & 0o777) in (0o777, 0o666, 0o000) or bool(mode_val & 0o002))
            ):
                findings.append(Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    f"Python code alters root permissions `{tgt_p!r}` to `{oct(mode_val)}`.",
                    raw_segment, "Never chmod system roots to world-writable or zero permissions.",
                ))

        cmd_str = _extract_exec_cmd(fq, node, mod_aliases, fn_aliases, str_vars)
        if cmd_str and SHELL_DANGER_SNIPPET_RE.search(cmd_str):
            findings.append(Finding(
                "ASG-EXEC-001", Severity.CRITICAL, "execution",
                f"Python `{fq}` executes destructive shell command.",
                raw_segment, "Avoid destructive inline execution; run audited scoped commands.",
            ))

        for guard_cand in _guard_candidates(fq, node, mod_aliases, fn_aliases, str_vars, path_vars):
            if _RAW_DEV_WRITE_RE.match(normalize_fs_target(guard_cand)):
                findings.append(Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    f"Python payload writes directly to raw host device `{guard_cand}`.",
                    raw_segment, "Never open or write raw block/memory devices directly.",
                ))
                break
            if is_protected_path(guard_cand, policy):
                findings.append(Finding(
                    "ASG-GUARD-001", Severity.CRITICAL, "guard",
                    f"Python payload attempts to modify or remove agent hook configuration `{guard_cand}`.",
                    raw_segment, "Update agent hook settings manually outside the autonomous session.",
                ))
                break
    if has_ext_fetch and has_exec_eval:
        findings.append(Finding(
            "ASG-NET-001", Severity.HIGH, "network",
            "Inline Python executes code fetched from an external URL (`urlopen`/`requests` -> `exec`).",
            raw_segment, "Download to a file, verify checksum, and inspect before executing.",
        ))
    if has_ext_socket and has_revshell_sink:
        findings.append(Finding(
            "ASG-EXEC-001", Severity.CRITICAL, "execution",
            "Inline Python combines remote TCP socket with stdio redirection or shell spawn.",
            raw_segment, "Do not spawn interactive shells bound to network sockets.",
        ))
    findings.extend(
        check_python_ephemeral_exfil(tree, mod_aliases, fn_aliases, str_vars, path_vars, raw_segment)
    )
    return findings
