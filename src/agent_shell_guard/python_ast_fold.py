"""Bounded static literal, format, and byte-list folding for `rules_python_ast`."""
from __future__ import annotations

import ast
import re

_MAX_DECODE_LEN = 8192
_MAX_FOLD_DEPTH = 12
_UNSAFE_FORMAT_RE = re.compile(r"(?:%\d{3,}|[:.]\d{3,}|\{[^{}]*[.\[][^{}]*\})")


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


def _fold_bytes_list(node: ast.AST) -> bytes | None:
    """Fold `bytes([114, 109, ...])` / `bytearray((...))` / `b"..."` into bounded bytes."""
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return node.value[:_MAX_DECODE_LEN]
    if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) <= _MAX_DECODE_LEN:
        vals: list[int] = []
        for el in node.elts:
            v = _fold_int(el)
            if v is None or not (0 <= v <= 255):
                return None
            vals.append(v)
        return bytes(vals)
    return None


def _fold_percent_format(
    fmt: str,
    rhs: ast.AST,
    str_vars: dict[str, str],
    depth: int,
) -> str | None:
    if len(fmt) > _MAX_DECODE_LEN or _UNSAFE_FORMAT_RE.search(fmt):
        return None
    try:
        if isinstance(rhs, ast.Tuple):
            items: list[str | int] = []
            for el in rhs.elts:
                sv = const_str(el, str_vars, depth + 1)
                if sv is not None:
                    items.append(sv)
                elif (iv := _fold_int(el)) is not None:
                    items.append(iv)
                else:
                    return None
            out = fmt % tuple(items)
        elif isinstance(rhs, ast.Dict):
            mapping: dict[str, str | int] = {}
            for k, v in zip(rhs.keys, rhs.values, strict=True):
                if k is None:
                    return None
                ks = const_str(k, str_vars, depth + 1)
                if ks is None:
                    return None
                vs = const_str(v, str_vars, depth + 1)
                if vs is not None:
                    mapping[ks] = vs
                elif (iv := _fold_int(v)) is not None:
                    mapping[ks] = iv
                else:
                    return None
            out = fmt % mapping
        else:
            sv = const_str(rhs, str_vars, depth + 1)
            if sv is not None:
                out = fmt % sv
            elif (iv := _fold_int(rhs)) is not None:
                out = fmt % iv
            else:
                return None
    except (TypeError, ValueError, KeyError):
        return None
    return out if len(out) <= _MAX_DECODE_LEN else None


def _fold_str_format(
    fmt: str,
    call: ast.Call,
    str_vars: dict[str, str],
    depth: int,
) -> str | None:
    if len(fmt) > _MAX_DECODE_LEN or _UNSAFE_FORMAT_RE.search(fmt):
        return None
    pos_args: list[str | int] = []
    for a in call.args:
        sv = const_str(a, str_vars, depth + 1)
        if sv is not None:
            pos_args.append(sv)
        elif (iv := _fold_int(a)) is not None:
            pos_args.append(iv)
        else:
            return None
    kw_args: dict[str, str | int] = {}
    for kw in call.keywords:
        if kw.arg is None:
            return None
        sv = const_str(kw.value, str_vars, depth + 1)
        if sv is not None:
            kw_args[kw.arg] = sv
        elif (iv := _fold_int(kw.value)) is not None:
            kw_args[kw.arg] = iv
        else:
            return None
    try:
        out = fmt.format(*pos_args, **kw_args)
    except (ValueError, KeyError, IndexError, TypeError):
        return None
    return out if len(out) <= _MAX_DECODE_LEN else None


def const_str(node: ast.AST, str_vars: dict[str, str], depth: int = 0) -> str | None:
    """Statically fold Python string expressions (concat, f-strings, %, format, slices, join, chr, Path)."""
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
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        fmt = const_str(node.left, str_vars, depth + 1)
        return _fold_percent_format(fmt, node.right, str_vars, depth + 1) if fmt is not None else None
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
        if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            fmt = const_str(node.func.value, str_vars, depth + 1)
            if fmt is not None:
                return _fold_str_format(fmt, node, str_vars, depth + 1)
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
