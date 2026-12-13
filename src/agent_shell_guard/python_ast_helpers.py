"""Static folding, binding resolution, and open-flag helpers for `rules_python_ast`."""
from __future__ import annotations

import ast
import base64
import binascii
import codecs
import os

_MAX_DECODE_LEN = 8192
_MAX_FOLD_DEPTH = 12
_WRITE_MODES = frozenset({"w", "a", "x", "+"})
_OS_WRITE_FLAG_NAMES = frozenset({"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"})
_OS_WRITE_MASK = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

STAR_EXPORTS: dict[str, tuple[str, ...]] = {
    "os": (
        "system", "popen", "remove", "unlink", "rename", "replace", "removedirs",
        "truncate", "open", "posix_spawn", "posix_spawnp",
        "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
        "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
    ),
    "posix": ("system", "popen", "remove", "unlink", "rename", "replace", "truncate", "open"),
    "nt": ("system", "remove", "unlink", "rename", "replace", "truncate", "open"),
    "shutil": ("rmtree", "copy", "copy2", "copyfile", "move"),
    "subprocess": ("run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"),
    "asyncio": ("create_subprocess_shell", "create_subprocess_exec"),
    "pty": ("spawn",),
    "builtins": ("eval", "exec", "compile", "__import__", "getattr", "open"),
    "io": ("open",),
    "pathlib": ("Path", "PurePosixPath"),
}

_SENSITIVE_ROOTS = frozenset({
    "os", "posix", "nt", "shutil", "subprocess", "asyncio", "pty", "builtins", "io", "importlib",
})


def _is_sensitive_ref(ref: str) -> bool:
    root = ref.split(".", 1)[0]
    return root in _SENSITIVE_ROOTS or ref in ("eval", "exec", "compile", "__import__", "getattr", "open")


def _norm_builtins(ref: str) -> str:
    if ref == "__builtins__":
        return "builtins"
    if ref.startswith("__builtins__."):
        return "builtins." + ref[len("__builtins__."):]
    return ref


def call_arg(node: ast.Call, idx: int, kw_names: tuple[str, ...] = ()) -> ast.AST | None:
    """Return positional argument `idx` or matching keyword argument from a Call node."""
    if len(node.args) > idx:
        return node.args[idx]
    for kw in node.keywords:
        if kw.arg in kw_names:
            return kw.value
    return None


def _fold_int(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _fold_int(node.operand)
        return -inner if inner is not None else None
    return None


def const_str(node: ast.AST, str_vars: dict[str, str], depth: int = 0) -> str | None:
    """Statically fold Python string expressions (concat, f-strings, slices, join, chr, Path)."""
    if depth > _MAX_FOLD_DEPTH:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value[:_MAX_DECODE_LEN]
    if isinstance(node, ast.Name):
        return str_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = const_str(node.left, str_vars, depth + 1), const_str(node.right, str_vars, depth + 1)
        if left is not None and right is not None and len(left) + len(right) <= _MAX_DECODE_LEN:
            return left + right
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        ls, ri = const_str(node.left, str_vars, depth + 1), _fold_int(node.right)
        if (
            ls is not None
            and ri is not None
            and 0 <= ri <= _MAX_DECODE_LEN
            and len(ls) * ri <= _MAX_DECODE_LEN
        ):
            return ls * ri
        li, rs = _fold_int(node.left), const_str(node.right, str_vars, depth + 1)
        if (
            rs is not None
            and li is not None
            and 0 <= li <= _MAX_DECODE_LEN
            and len(rs) * li <= _MAX_DECODE_LEN
        ):
            return rs * li
        return None
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        total = 0
        for val in node.values:
            inner = (
                const_str(val.value, str_vars, depth + 1)
                if isinstance(val, ast.FormattedValue)
                else const_str(val, str_vars, depth + 1)
            )
            if inner is None or (total := total + len(inner)) > _MAX_DECODE_LEN:
                return None
            parts.append(inner)
        return "".join(parts)
    if isinstance(node, ast.Subscript):
        base = const_str(node.value, str_vars, depth + 1)
        if base is None:
            return None
        if isinstance(node.slice, ast.Slice):
            lo = _fold_int(node.slice.lower) if node.slice.lower is not None else None
            hi = _fold_int(node.slice.upper) if node.slice.upper is not None else None
            st = _fold_int(node.slice.step) if node.slice.step is not None else None
            if (
                (node.slice.lower is not None and lo is None)
                or (node.slice.upper is not None and hi is None)
                or (node.slice.step is not None and st is None)
                or st == 0
            ):
                return None
            return base[slice(lo, hi, st)]
        idx = _fold_int(node.slice)
        return base[idx] if idx is not None and -len(base) <= idx < len(base) else None
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "chr" and len(node.args) == 1:
            code = _fold_int(node.args[0])
            return chr(code) if code is not None and 0 <= code <= 0x10FFFF else None
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and len(node.args) == 1
            and isinstance(node.args[0], (ast.List, ast.Tuple))
        ):
            sep = const_str(node.func.value, str_vars, depth + 1)
            if sep is not None:
                elts = [const_str(el, str_vars, depth + 1) for el in node.args[0].elts]
                if all(e is not None for e in elts):
                    joined = sep.join(e for e in elts if e is not None)
                    return joined if len(joined) <= _MAX_DECODE_LEN else None
        if len(node.args) == 1:
            fn_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if fn_name in ("Path", "PurePosixPath", "fspath"):
                return const_str(node.args[0], str_vars, depth + 1)
    return None


def _const_bytes_or_str(node: ast.AST, str_vars: dict[str, str]) -> str | bytes | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value
    return const_str(node, str_vars)


def _resolve_target(raw: str, mod_aliases: dict[str, str], fn_aliases: dict[str, str]) -> str:
    cur = _norm_builtins(raw)
    for _ in range(4):
        cur = _norm_builtins(cur)
        if cur in fn_aliases and fn_aliases[cur] != cur:
            cur = fn_aliases[cur]
            continue
        if cur in mod_aliases and mod_aliases[cur] != cur:
            cur = mod_aliases[cur]
            continue
        parts = cur.split(".")
        head = parts[0]
        if head in fn_aliases and fn_aliases[head] != head:
            cur = ".".join([fn_aliases[head], *parts[1:]])
        elif head in mod_aliases and mod_aliases[head] != head:
            cur = ".".join([mod_aliases[head], *parts[1:]])
        else:
            break
    return _norm_builtins(cur)


def resolve_fq_name(
    func: ast.AST,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str] | None = None,
    depth: int = 0,
) -> str:
    """Resolve Name, Attribute, Subscript (`sys.modules`/`__builtins__`), `__import__`, `getattr`."""
    if depth > _MAX_FOLD_DEPTH:
        return ""
    sv = str_vars or {}
    if isinstance(func, ast.Name):
        return _resolve_target(func.id, mod_aliases, fn_aliases)
    if isinstance(func, ast.Attribute):
        parent = resolve_fq_name(func.value, mod_aliases, fn_aliases, sv, depth + 1)
        return _resolve_target(f"{parent}.{func.attr}", mod_aliases, fn_aliases) if parent else ""
    if isinstance(func, ast.Subscript):
        base = resolve_fq_name(func.value, mod_aliases, fn_aliases, sv, depth + 1)
        key = const_str(func.slice, sv)
        if base == "sys.modules" and key:
            return key
        if base in ("builtins", "builtins.__dict__") and key:
            return f"builtins.{key}"
        return ""
    if isinstance(func, ast.Call):
        callee = resolve_fq_name(func.func, mod_aliases, fn_aliases, sv, depth + 1)
        if callee in ("__import__", "builtins.__import__", "importlib.import_module"):
            arg_node = call_arg(func, 0, ("name",))
            mod = const_str(arg_node, sv) if arg_node is not None else None
            return mod or ""
        if callee in ("getattr", "builtins.getattr"):
            obj_node = call_arg(func, 0, ("object",))
            attr_node = call_arg(func, 1, ("name",))
            if obj_node is not None and attr_node is not None:
                mod = resolve_fq_name(obj_node, mod_aliases, fn_aliases, sv, depth + 1)
                attr = const_str(attr_node, sv)
                if mod and attr:
                    return _resolve_target(f"{mod}.{attr}", mod_aliases, fn_aliases)
    return ""


def decode_encoded_payload(
    node: ast.AST,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
    depth: int = 0,
) -> str | None:
    """Decode bounded literal base64/urlsafe/hex/rot13/compile payloads inside Python AST calls."""
    if depth > _MAX_FOLD_DEPTH:
        return None
    lit = const_str(node, str_vars)
    if lit is not None and len(lit) <= _MAX_DECODE_LEN:
        return lit
    if not isinstance(node, ast.Call):
        return None
    if isinstance(node.func, ast.Attribute) and node.func.attr == "decode":
        if isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, bytes):
            return node.func.value.value[:_MAX_DECODE_LEN].decode("utf-8", errors="ignore")
        if isinstance(node.func.value, ast.Call):
            return decode_encoded_payload(node.func.value, mod_aliases, fn_aliases, str_vars, depth + 1)
    fq = resolve_fq_name(node.func, mod_aliases, fn_aliases, str_vars)
    if fq in ("compile", "builtins.compile"):
        src_node = call_arg(node, 0, ("source",))
        if src_node is None:
            return None
        return decode_encoded_payload(src_node, mod_aliases, fn_aliases, str_vars, depth + 1)
    if not node.args:
        return None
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
            enc_node = call_arg(node, 1, ("encoding",))
            enc = const_str(enc_node, str_vars) if enc_node is not None else None
            if enc and enc.lower().replace("-", "_") == "rot_13" or (enc and enc.lower() == "rot13"):
                return codecs.decode(arg0, "rot_13")
    except (ValueError, binascii.Error):
        return None
    return None


def _unpack_assign(tgt: ast.AST, val: ast.AST, out: list[tuple[str, ast.AST]]) -> None:
    if isinstance(tgt, ast.Name):
        out.append((tgt.id, val))
    elif (
        isinstance(tgt, (ast.Tuple, ast.List))
        and isinstance(val, (ast.Tuple, ast.List))
        and len(tgt.elts) == len(val.elts)
    ):
        for t_el, v_el in zip(tgt.elts, val.elts, strict=True):
            _unpack_assign(t_el, v_el, out)


def collect_bindings(tree: ast.AST) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """Collect import aliases, star exports, string vars, and callable/module variable aliases."""
    mod_aliases: dict[str, str] = {}
    fn_aliases: dict[str, str] = {}
    str_vars: dict[str, str] = {}
    star_modules: list[str] = []
    assigns: list[tuple[str, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                mod_aliases[bound] = alias.name if alias.asname else bound
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    star_modules.append(node.module)
                    continue
                fn_aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Assign) and node.value is not None:
            for tgt in node.targets:
                _unpack_assign(tgt, node.value, assigns)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            assigns.append((node.target.id, node.value))
    for mod in star_modules:
        for sym in STAR_EXPORTS.get(mod, ()):
            fn_aliases.setdefault(sym, f"{mod}.{sym}")
    for _ in range(3):
        changed = False
        for target_id, val_node in assigns:
            val = const_str(val_node, str_vars)
            if val is not None and len(val) <= 512 and str_vars.get(target_id) != val:
                str_vars[target_id] = val
                changed = True
            resolved = resolve_fq_name(val_node, mod_aliases, fn_aliases, str_vars)
            if resolved and resolved != target_id and fn_aliases.get(target_id) != resolved:
                prev = fn_aliases.get(target_id)
                if prev is None or not _is_sensitive_ref(prev) or _is_sensitive_ref(resolved):
                    fn_aliases[target_id] = resolved
                    changed = True
        if not changed:
            break
    return mod_aliases, fn_aliases, str_vars


def is_write_open(call: ast.Call, str_vars: dict[str, str]) -> bool:
    """Return True if `open()` / `io.open()` / `Path.open()` uses a write/append/create mode."""
    mode_node = call_arg(call, 1, ("mode",))
    mode = (const_str(mode_node, str_vars) or "") if mode_node is not None else ""
    return any(ch in mode for ch in _WRITE_MODES)


def is_os_open_write(call: ast.Call) -> bool:
    """Return True if `os.open(path, flags)` specifies any write/truncate/create flag."""
    flags_node = call_arg(call, 1, ("flags",))
    if flags_node is None:
        return False
    for sub in ast.walk(flags_node):
        if isinstance(sub, ast.Attribute) and sub.attr in _OS_WRITE_FLAG_NAMES:
            return True
        if isinstance(sub, ast.Name) and sub.id in _OS_WRITE_FLAG_NAMES:
            return True
        if (
            isinstance(sub, ast.Constant)
            and isinstance(sub.value, int)
            and not isinstance(sub.value, bool)
            and (sub.value & _OS_WRITE_MASK)
        ):
            return True
    return False
