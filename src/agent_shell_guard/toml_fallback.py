"""Zero-dependency Python 3.10 fallback TOML parser for guard policy loading."""
from __future__ import annotations

import re
from typing import Any

_ESCAPE_MAP = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "\\": "\\", '"': '"'}


def _strip_toml_comment(line: str) -> str:
    in_s = False
    in_d = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and in_d and i + 1 < len(line):
            i += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            return line[:i]
        i += 1
    return line


def _unescape_toml_basic(raw: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt in _ESCAPE_MAP:
                out.append(_ESCAPE_MAP[nxt])
                i += 2
                continue
            if nxt in ("u", "U"):
                width = 4 if nxt == "u" else 8
                hex_part = raw[i + 2 : i + 2 + width]
                if len(hex_part) == width:
                    out.append(chr(int(hex_part, 16)))
                    i += 2 + width
                    continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    depth = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and in_d and i + 1 < len(text):
            buf.append(text[i : i + 2])
            i += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == sep and depth == 0:
                item = "".join(buf).strip()
                if item:
                    parts.append(item)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_dotted_key(raw: str) -> list[str]:
    keys: list[str] = []
    for part in _split_top_level(raw.strip(), "."):
        if (part.startswith('"') and part.endswith('"')) or (part.startswith("'") and part.endswith("'")):
            keys.append(_unescape_toml_basic(part[1:-1]) if part[0] == '"' else part[1:-1])
        elif re.match(r"^[A-Za-z0-9_-]+$", part):
            keys.append(part)
        else:
            raise ValueError(f"Invalid TOML key segment: {part!r}")
    if not keys:
        raise ValueError("Empty TOML key")
    return keys


def _bracket_balance(text: str) -> int:
    in_s = False
    in_d = False
    bal = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and in_d and i + 1 < len(text):
            i += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                bal += 1
            elif ch in "]}":
                bal -= 1
        i += 1
    return bal


def _assign_nested(target: dict[str, Any], keys: list[str], value: Any) -> None:
    cur = target
    for k in keys[:-1]:
        nxt = cur.setdefault(k, {})
        if not isinstance(nxt, dict):
            raise ValueError(f"TOML key conflict at {k!r}")
        cur = nxt
    cur[keys[-1]] = value


def _parse_toml_value(raw: str) -> Any:
    val = raw.strip()
    if not val:
        raise ValueError("Empty TOML value")
    if val.startswith('"""') and val.endswith('"""') and len(val) >= 6:
        inner = val[3:-3]
        return _unescape_toml_basic(inner[1:] if inner.startswith("\n") else inner)
    if val.startswith("'''") and val.endswith("'''") and len(val) >= 6:
        inner = val[3:-3]
        return inner[1:] if inner.startswith("\n") else inner
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return _unescape_toml_basic(val[1:-1])
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1]
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        return [_parse_toml_value(item) for item in _split_top_level(val[1:-1], ",")]
    if val.startswith("{") and val.endswith("}"):
        obj: dict[str, Any] = {}
        for item in _split_top_level(val[1:-1], ","):
            eq_parts = _split_top_level(item, "=")
            if len(eq_parts) != 2:
                raise ValueError(f"Invalid TOML inline table entry: {item!r}")
            _assign_nested(obj, _parse_dotted_key(eq_parts[0]), _parse_toml_value(eq_parts[1]))
        return obj
    num = val.replace("_", "")
    if re.match(r"^[+-]?\d+$", num):
        return int(num)
    if re.match(r"^[+-]?\d+\.\d+$", num):
        return float(num)
    raise ValueError(f"Unsupported or invalid TOML value: {val!r}")


def parse_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal zero-dependency TOML parser for Python 3.10 compatibility."""
    root: dict[str, Any] = {}
    current = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        cleaned = _strip_toml_comment(lines[i]).strip()
        i += 1
        if not cleaned:
            continue
        if cleaned.startswith("[[") and cleaned.endswith("]]"):
            keys = _parse_dotted_key(cleaned[2:-2])
            cur = root
            for k in keys[:-1]:
                node = cur.setdefault(k, {})
                cur = node[-1] if isinstance(node, list) else node
            arr = cur.setdefault(keys[-1], [])
            if not isinstance(arr, list):
                raise ValueError(f"TOML array-table conflict at {keys[-1]!r}")
            entry: dict[str, Any] = {}
            arr.append(entry)
            current = entry
            continue
        if cleaned.startswith("[") and cleaned.endswith("]"):
            keys = _parse_dotted_key(cleaned[1:-1])
            cur = root
            for k in keys:
                node = cur.setdefault(k, {})
                cur = node[-1] if isinstance(node, list) else node
            current = cur
            continue
        eq_idx = -1
        in_s = in_d = False
        for idx, ch in enumerate(cleaned):
            if ch == "'" and not in_d:
                in_s = not in_s
            elif ch == '"' and not in_s:
                in_d = not in_d
            elif ch == "=" and not in_s and not in_d:
                eq_idx = idx
                break
        if eq_idx < 1:
            raise ValueError(f"Invalid TOML line: {cleaned!r}")
        key_parts = _parse_dotted_key(cleaned[:eq_idx])
        val_text = cleaned[eq_idx + 1 :].strip()
        while (
            (val_text.startswith('"""') and (len(val_text) < 6 or not val_text.endswith('"""')))
            or (val_text.startswith("'''") and (len(val_text) < 6 or not val_text.endswith("'''")))
            or _bracket_balance(val_text) > 0
        ):
            if i >= len(lines):
                raise ValueError(f"Unterminated multiline TOML value for {'.'.join(key_parts)!r}")
            nxt_line = lines[i]
            i += 1
            if not val_text.startswith(('"""', "'''")):
                nxt_line = _strip_toml_comment(nxt_line)
            val_text = f"{val_text}\n{nxt_line}"
        _assign_nested(current, key_parts, _parse_toml_value(val_text))
    return root
