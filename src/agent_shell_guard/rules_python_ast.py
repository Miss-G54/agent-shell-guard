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
    }
)
_GUARD_DST_INDEX_FUNCS = {
    "os.remove": 0,
    "os.unlink": 0,
    "shutil.rmtree": 0,
    "os.rename": 1,
    "os.replace": 1,
    "shutil.copy": 1,
    "shutil.copy2": 1,
    "shutil.copyfile": 1,
    "shutil.move": 1,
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
    if not isinstance(node, ast.Call) or not node.args:
        return None
    fq = _resolve_fq_name(node.func, mod_aliases, fn_aliases)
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
        if fq == "codecs.decode" and isinstance(arg0, str) and len(node.args) >= 2:
            enc = _const_str(node.args[1], str_vars)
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


def _resolve_fq_name(func: ast.AST, mod_aliases: dict[str, str], fn_aliases: dict[str, str]) -> str:
    if isinstance(func, ast.Name):
        return fn_aliases.get(func.id, func.id)
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name):
            mod = mod_aliases.get(func.value.id, func.value.id)
            return f"{mod}.{func.attr}"
        dyn_mod = _resolve_dynamic_import(func.value, mod_aliases, fn_aliases)
        if dyn_mod:
            return f"{dyn_mod}.{func.attr}"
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
    if len(call.args) >= 2:
        mode = _const_str(call.args[1], str_vars) or ""
        if any(ch in mode for ch in _WRITE_MODES):
            return True
    for kw in call.keywords:
        if kw.arg == "mode":
            mode = _const_str(kw.value, str_vars) or ""
            if any(ch in mode for ch in _WRITE_MODES):
                return True
    return False


def _receiver_path(
    node: ast.AST,
    str_vars: dict[str, str],
    fn_aliases: dict[str, str],
    path_vars: dict[str, str],
) -> str | None:
    if isinstance(node, ast.Name):
        return path_vars.get(node.id)
    if isinstance(node, ast.Call) and node.args:
        callee = _resolve_fq_name(node.func, {}, fn_aliases)
        if callee.endswith("Path") or callee == "Path":
            return _const_str(node.args[0], str_vars)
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
        fq = _resolve_fq_name(node.func, mod_aliases, fn_aliases)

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

        if fq in ("shutil.rmtree", "os.removedirs") and node.args:
            arg0 = _const_str(node.args[0], str_vars)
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

        if fq in _SHELL_EXEC_FUNCS and node.args:
            cmd_str = _const_cmd_string(node.args[0], mod_aliases, fn_aliases, str_vars)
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

        # Python guard config tampering: open(..., 'w'), os.remove/unlink/replace, Path writes
        guard_cand = ""
        if fq == "open" and node.args and _is_write_open(node, str_vars):
            guard_cand = _const_str(node.args[0], str_vars) or ""
        elif fq in _GUARD_DST_INDEX_FUNCS:
            idx = _GUARD_DST_INDEX_FUNCS[fq]
            if len(node.args) > idx:
                guard_cand = _const_str(node.args[idx], str_vars) or ""
        elif isinstance(node.func, ast.Attribute) and node.func.attr in (
            "write_text",
            "write_bytes",
            "unlink",
            "rmdir",
            "open",
        ):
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
