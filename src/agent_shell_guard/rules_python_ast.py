"""Deep Python inline and script AST safety analyzer (`ASG-EXEC-001`, `ASG-GUARD-001`)."""
from __future__ import annotations

import ast
import base64
import binascii
import codecs
import posixpath
import re
from collections.abc import Callable

from agent_shell_guard.models import Finding, GuardPolicy, Severity

DANGEROUS_RM_TARGETS = frozenset(
    {
        "/",
        "/*",
        "~",
        "~/*",
        "$HOME",
        "${HOME}",
        "$HOME/*",
        "${HOME}/*",
        ".",
        "..",
        "*",
        "/etc",
        "/usr",
        "/var",
        "/bin",
        "/sbin",
        "/boot",
        "/lib",
        "/lib64",
        "/home",
        "/root",
        "/opt",
        "/srv",
    }
)
ROOT_PERM_TARGETS = frozenset({"/", "/*", "/etc", "/usr", "/var", "/bin", "/sbin", "/boot"})
SHELL_DANGER_SNIPPET_RE = re.compile(
    r"(?:rm\s+-[a-zA-Z]*r[a-zA-Z]*\s+(?:/+|/\*|~|\$HOME)(?:$|[\s;|&'\"])"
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

_MAX_DECODE_LEN = 8192
_MAX_AST_DEPTH = 2
_SHELL_EXEC_FUNCS = frozenset(
    {
        "os.system",
        "os.popen",
        "pty.spawn",
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "asyncio.create_subprocess_shell",
    }
)
_OS_EXEC_LIST_FUNCS = frozenset(
    {"os.execv", "os.execve", "os.execvp", "os.execvpe", "os.posix_spawn", "os.posix_spawnp"}
)
_OS_EXEC_VAR_FUNCS = frozenset({"os.execl", "os.execle", "os.execlp", "os.execlpe"})
_OS_SPAWN_LIST_FUNCS = frozenset({"os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe"})
_OS_SPAWN_VAR_FUNCS = frozenset({"os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe"})
_GUARD_DST_FUNCS: dict[str, tuple[int, tuple[str, ...]]] = {
    "os.remove": (0, ("path",)),
    "os.unlink": (0, ("path",)),
    "shutil.rmtree": (0, ("path",)),
    "os.rename": (1, ("dst",)),
    "os.replace": (1, ("dst",)),
    "shutil.copy": (1, ("dst",)),
    "shutil.copy2": (1, ("dst",)),
    "shutil.copyfile": (1, ("dst",)),
    "shutil.move": (1, ("dst",)),
}
_WRITE_MODES = frozenset({"w", "a", "x", "+"})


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


def _resolve_dynamic_import(
    node: ast.AST,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
) -> str:
    """Resolve `__import__('mod')` or `importlib.import_module('mod')` to module name."""
    if not isinstance(node, ast.Call) or not node.args:
        return ""
    arg0 = node.args[0]
    if not (isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)):
        return ""
    target = ""
    if isinstance(node.func, ast.Name):
        target = fn_aliases.get(node.func.id, node.func.id)
    elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
        mod = mod_aliases.get(node.func.value.id, node.func.value.id)
        target = f"{mod}.{node.func.attr}"
    if target in ("__import__", "importlib.import_module"):
        return arg0.value
    return ""


def _const_bytes_or_str(node: ast.AST, str_vars: dict[str, str]) -> str | bytes | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value
    return _const_str(node, str_vars)


def _const_str(node: ast.AST, str_vars: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return str_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _const_str(node.left, str_vars)
        right = _const_str(node.right, str_vars)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                inner = _const_str(val.value, str_vars)
                if inner is None:
                    return None
                parts.append(inner)
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Call) and len(node.args) == 1:
        fn_name = ""
        if isinstance(node.func, ast.Name):
            fn_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            fn_name = node.func.attr
        if fn_name in ("Path", "PurePosixPath", "fspath"):
            return _const_str(node.args[0], str_vars)
    return None


def _call_arg(node: ast.Call, idx: int, kw_names: tuple[str, ...] = ()) -> ast.AST | None:
    if len(node.args) > idx:
        return node.args[idx]
    for kw in node.keywords:
        if kw.arg in kw_names:
            return kw.value
    return None


def _decode_encoded_payload(
    node: ast.AST,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
) -> str | None:
    """Decode bounded literal base64/urlsafe/hex/rot13 payloads inside Python AST calls."""
    lit = _const_str(node, str_vars)
    if lit is not None and len(lit) <= _MAX_DECODE_LEN:
        return lit
    if not isinstance(node, ast.Call):
        return None
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "decode"
        and isinstance(node.func.value, ast.Call)
    ):
        return _decode_encoded_payload(node.func.value, mod_aliases, fn_aliases, str_vars)
    if not node.args:
        return None
    fq = _resolve_fq_name(node.func, mod_aliases, fn_aliases, str_vars)
    arg0 = _const_bytes_or_str(node.args[0], str_vars)
    if arg0 is None or len(arg0) > _MAX_DECODE_LEN:
        return None
    try:
        if fq == "base64.b64decode":
            return base64.b64decode(arg0).decode("utf-8", errors="ignore")
        if fq == "base64.urlsafe_b64decode":
            return base64.urlsafe_b64decode(arg0).decode("utf-8", errors="ignore")
        if fq == "bytes.fromhex" and isinstance(arg0, str):
            return bytes.fromhex(arg0).decode("utf-8", errors="ignore")
        if fq == "codecs.decode" and isinstance(arg0, str):
            enc_node = _call_arg(node, 1, ("encoding",))
            enc = _const_str(enc_node, str_vars) if enc_node is not None else None
            if enc == "rot_13":
                return codecs.decode(arg0, "rot_13")
    except (ValueError, binascii.Error):
        return None
    return None


def _const_cmd_string(
    node: ast.AST,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
) -> str | None:
    s = _decode_encoded_payload(node, mod_aliases, fn_aliases, str_vars)
    if s is not None:
        return s
    if isinstance(node, (ast.List, ast.Tuple)):
        parts: list[str] = []
        for el in node.elts:
            es = _const_str(el, str_vars)
            if es is None:
                return None
            parts.append(es)
        return " ".join(parts)
    return None


def _resolve_mod_name(node: ast.AST, mod_aliases: dict[str, str], fn_aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return mod_aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _resolve_mod_name(node.value, mod_aliases, fn_aliases)
        return f"{base}.{node.attr}" if base else ""
    return _resolve_dynamic_import(node, mod_aliases, fn_aliases)


def _resolve_fq_name(
    func: ast.AST,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str] | None = None,
) -> str:
    if isinstance(func, ast.Name):
        return fn_aliases.get(func.id, func.id)
    if isinstance(func, ast.Attribute):
        mod = _resolve_mod_name(func.value, mod_aliases, fn_aliases)
        if mod:
            return f"{mod}.{func.attr}"
    if isinstance(func, ast.Call):
        callee = _resolve_fq_name(func.func, mod_aliases, fn_aliases, str_vars)
        if callee in ("getattr", "builtins.getattr"):
            obj_node = _call_arg(func, 0, ("object",))
            attr_node = _call_arg(func, 1, ("name",))
            if obj_node is not None and attr_node is not None:
                mod = _resolve_mod_name(obj_node, mod_aliases, fn_aliases)
                attr = _const_str(attr_node, str_vars or {})
                if mod and attr:
                    return f"{mod}.{attr}"
    return ""


def _collect_bindings(
    tree: ast.AST,
) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    mod_aliases: dict[str, str] = {}
    fn_aliases: dict[str, str] = {}
    str_vars: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod_aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                fn_aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        elif (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            target_id = node.targets[0].id
            dyn_mod = _resolve_dynamic_import(node.value, mod_aliases, fn_aliases)
            if dyn_mod:
                mod_aliases[target_id] = dyn_mod
                continue
            val = _const_str(node.value, str_vars)
            if val is not None and len(val) <= 512:
                str_vars[target_id] = val
    return mod_aliases, fn_aliases, str_vars


def _is_write_open(call: ast.Call, str_vars: dict[str, str]) -> bool:
    mode_node = _call_arg(call, 1, ("mode",))
    mode = (_const_str(mode_node, str_vars) or "") if mode_node is not None else ""
    return any(ch in mode for ch in _WRITE_MODES)


def _receiver_path(
    node: ast.AST,
    str_vars: dict[str, str],
    fn_aliases: dict[str, str],
    path_vars: dict[str, str],
) -> str | None:
    if isinstance(node, ast.Name):
        return path_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _receiver_path(node.left, str_vars, fn_aliases, path_vars)
        right = _const_str(node.right, str_vars)
        if left is not None and right is not None:
            return posixpath.join(left, right)
    if isinstance(node, ast.Call) and node.args:
        callee = _resolve_fq_name(node.func, {}, fn_aliases, str_vars)
        if callee.endswith("Path") or callee == "Path":
            return _const_str(node.args[0], str_vars)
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
    rec = _receiver_path(node, str_vars, fn_aliases, path_vars)
    if rec is not None:
        return rec
    if isinstance(node, ast.Call) and node.args:
        fq = _resolve_fq_name(node.func, mod_aliases, fn_aliases, str_vars)
        if fq in ("os.path.join", "posixpath.join"):
            parts = [_const_str(a, str_vars) for a in node.args]
            if all(p is not None for p in parts):
                return posixpath.join(*(p for p in parts if p is not None))
    return _const_str(node, str_vars) or ""


def _join_str_args(args: list[ast.AST], str_vars: dict[str, str]) -> str | None:
    if not args:
        return None
    parts = [_const_str(a, str_vars) for a in args]
    return " ".join(p for p in parts if p is not None) if all(p is not None for p in parts) else None


def _extract_exec_cmd(
    fq: str,
    node: ast.Call,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
) -> str | None:
    if fq in _SHELL_EXEC_FUNCS:
        arg = _call_arg(node, 0, ("args", "cmd"))
        return _const_cmd_string(arg, mod_aliases, fn_aliases, str_vars) if arg is not None else None
    if fq == "asyncio.create_subprocess_exec":
        return _join_str_args(node.args, str_vars)
    if fq in _OS_EXEC_LIST_FUNCS and len(node.args) >= 2:
        return _const_cmd_string(node.args[1], mod_aliases, fn_aliases, str_vars)
    if fq in _OS_EXEC_VAR_FUNCS and len(node.args) >= 2:
        return _join_str_args(node.args[1:], str_vars)
    if fq in _OS_SPAWN_LIST_FUNCS and len(node.args) >= 3:
        return _const_cmd_string(node.args[2], mod_aliases, fn_aliases, str_vars)
    if fq in _OS_SPAWN_VAR_FUNCS and len(node.args) >= 3:
        return _join_str_args(node.args[2:], str_vars)
    return None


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
    except SyntaxError:
        if INLINE_DESTRUCTIVE_RE.search(code):
            return [
                Finding(
                    "ASG-EXEC-001",
                    Severity.CRITICAL,
                    "execution",
                    "Inline Python snippet invokes catastrophic filesystem or Docker wipe.",
                    raw_segment,
                    "Avoid destructive one-liners; run audited scoped scripts instead.",
                )
            ]
        return []

    mod_aliases, fn_aliases, str_vars = _collect_bindings(tree)
    path_vars: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            p = _receiver_path(node.value, str_vars, fn_aliases, path_vars)
            if p:
                path_vars[node.targets[0].id] = p

    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fq = _resolve_fq_name(node.func, mod_aliases, fn_aliases, str_vars)

        if fq in ("exec", "eval") and node.args and depth < _MAX_AST_DEPTH:
            decoded = _decode_encoded_payload(node.args[0], mod_aliases, fn_aliases, str_vars)
            if decoded:
                findings.extend(
                    inspect_python_source(
                        decoded,
                        raw_segment,
                        policy,
                        is_protected_path,
                        depth=depth + 1,
                    )
                )
            continue

        if fq in ("shutil.rmtree", "os.removedirs"):
            arg_node = _call_arg(node, 0, ("path", "name"))
            arg0 = _const_str(arg_node, str_vars) if arg_node is not None else None
            if arg0 and normalize_fs_target(arg0) in DANGEROUS_RM_TARGETS:
                findings.append(
                    Finding(
                        "ASG-EXEC-001",
                        Severity.CRITICAL,
                        "execution",
                        f"Python code invokes `{fq}({arg0!r})` targeting critical filesystem root.",
                        raw_segment,
                        "Avoid destructive one-liners; scope operations to a dedicated subdirectory.",
                    )
                )

        cmd_str = _extract_exec_cmd(fq, node, mod_aliases, fn_aliases, str_vars)
        if cmd_str and SHELL_DANGER_SNIPPET_RE.search(cmd_str):
            findings.append(
                Finding(
                    "ASG-EXEC-001",
                    Severity.CRITICAL,
                    "execution",
                    f"Python `{fq}` executes destructive shell command.",
                    raw_segment,
                    "Avoid destructive inline execution; run audited scoped commands.",
                )
            )

        # Python guard config tampering: open(..., 'w'), os.remove/unlink/replace, Path writes/rename
        guard_cand = ""
        if fq == "open" and _is_write_open(node, str_vars):
            file_node = _call_arg(node, 0, ("file", "path"))
            guard_cand = _path_expr(file_node, mod_aliases, fn_aliases, str_vars, path_vars)
        elif fq in _GUARD_DST_FUNCS:
            idx, kw_names = _GUARD_DST_FUNCS[fq]
            dst_node = _call_arg(node, idx, kw_names)
            guard_cand = _path_expr(dst_node, mod_aliases, fn_aliases, str_vars, path_vars)
        elif isinstance(node.func, ast.Attribute) and node.func.attr in (
            "write_text",
            "write_bytes",
            "unlink",
            "rmdir",
            "open",
            "rename",
            "replace",
        ):
            if node.func.attr in ("rename", "replace"):
                dst_node = _call_arg(node, 0, ("target",))
                guard_cand = _path_expr(dst_node, mod_aliases, fn_aliases, str_vars, path_vars)
            else:
                rec = _receiver_path(node.func.value, str_vars, fn_aliases, path_vars)
                if rec and (node.func.attr != "open" or _is_write_open(node, str_vars)):
                    guard_cand = rec

        if guard_cand and is_protected_path(guard_cand, policy):
            findings.append(
                Finding(
                    "ASG-GUARD-001",
                    Severity.CRITICAL,
                    "guard",
                    f"Python payload attempts to modify or remove agent hook configuration `{guard_cand}`.",
                    raw_segment,
                    "Update agent hook settings manually outside the autonomous session.",
                )
            )
    return findings
