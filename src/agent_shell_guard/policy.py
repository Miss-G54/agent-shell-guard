"""JSON and TOML guard policy loader (`.agent-shell-guard.toml`, `pyproject.toml`, `*.json`)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agent_shell_guard.models import GuardPolicy, Severity

try:
    import tomllib as _tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    _tomllib = None

DEFAULT_TOML_FILENAME = ".agent-shell-guard.toml"
_RULE_ACTION_ALIASES = {
    "block": "block",
    "deny": "block",
    "error": "block",
    "warn": "warn",
    "warning": "warn",
    "off": "off",
    "disable": "off",
    "disabled": "off",
    "ignore": "off",
}
_SEVERITY_MAP = {
    "info": Severity.INFO,
    "warn": Severity.WARN,
    "warning": Severity.WARN,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}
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


def _assign_nested(target: dict[str, Any], keys: list[str], value: Any) -> None:
    cur = target
    for k in keys[:-1]:
        nxt = cur.setdefault(k, {})
        if not isinstance(nxt, dict):
            raise ValueError(f"TOML key conflict at {k!r}")
        cur = nxt
    cur[keys[-1]] = value


def _parse_toml_fallback(text: str) -> dict[str, Any]:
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


def parse_toml(text: str) -> dict[str, Any]:
    """Parse TOML using stdlib `tomllib` (Python 3.11+) or the zero-dep 3.10 fallback."""
    if _tomllib is not None:
        return _tomllib.loads(text)
    return _parse_toml_fallback(text)


def _is_toml_path(path: Path) -> bool:
    return path.suffix.lower() == ".toml" or path.name in (DEFAULT_TOML_FILENAME, "pyproject.toml")


def discover_policy_path(start_dir: str | Path | None = None) -> Path | None:
    """Locate `.agent-shell-guard.toml` or `pyproject.toml` with `[tool.agent-shell-guard]`."""
    base = Path(start_dir) if start_dir is not None else Path.cwd()
    direct = base / DEFAULT_TOML_FILENAME
    if direct.is_file():
        return direct
    pyproject = base / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = parse_toml(pyproject.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        tool = data.get("tool")
        if isinstance(tool, dict) and isinstance(tool.get("agent-shell-guard"), dict):
            return pyproject
    return None


def _build_policy_from_dict(raw: dict[str, Any]) -> GuardPolicy:
    disabled = {str(r) for r in (raw.get("disabled_rules") or [])}
    warn_only = {str(r) for r in (raw.get("warn_only_rules") or [])}
    blocked = {str(r) for r in (raw.get("block_rules") or [])}

    rules_tbl = raw.get("rules") or {}
    if not isinstance(rules_tbl, dict):
        raise ValueError("'rules' must be a table mapping rule IDs to block|warn|off")
    for rid, action_raw in rules_tbl.items():
        action = _RULE_ACTION_ALIASES.get(str(action_raw).strip().lower())
        if action is None:
            raise ValueError(f"Invalid rule action for {rid!r}: {action_raw!r} (expected block|warn|off)")
        key = str(rid)
        disabled.discard(key)
        warn_only.discard(key)
        blocked.discard(key)
        if action == "off":
            disabled.add(key)
        elif action == "warn":
            warn_only.add(key)
        else:
            blocked.add(key)

    extra: list[tuple[str, str, str]] = []
    extra_sevs: list[tuple[str, Severity]] = []
    extra_paths: list[tuple[str, str, str]] = []
    protected_paths = [str(p) for p in (raw.get("protected_paths") or [])]

    for idx, item in enumerate(raw.get("extra_deny_patterns") or []):
        if not isinstance(item, dict) or "pattern" not in item:
            raise ValueError(f"extra_deny_patterns[{idx}] must be an object with 'pattern'")
        rid = str(item.get("rule_id") or f"ASG-CUSTOM-{idx + 1:03d}")
        pat = str(item["pattern"])
        re.compile(pat)
        msg = str(item.get("message") or f"Matched custom deny pattern {rid}")
        sev = _parse_severity(item.get("severity"), rid)
        extra.append((rid, pat, msg))
        extra_sevs.append((rid, sev))

    for idx, item in enumerate(raw.get("extra_rules") or []):
        if not isinstance(item, dict) or ("pattern" not in item and "path" not in item):
            raise ValueError(f"extra_rules[{idx}] must be a table with 'pattern' and/or 'path'")
        rid = str(item.get("rule_id") or f"ASG-CUSTOM-{len(extra) + len(extra_paths) + 1:03d}")
        sev = _parse_severity(item.get("severity"), rid)
        if "pattern" in item:
            pat = str(item["pattern"])
            re.compile(pat)
            msg = str(item.get("message") or f"Matched custom rule {rid}")
            extra.append((rid, pat, msg))
            extra_sevs.append((rid, sev))
        if "path" in item:
            pth = str(item["path"])
            msg = str(item.get("message") or f"Protected policy path `{pth}` cannot be modified.")
            extra_paths.append((rid, pth, msg))
            if pth not in protected_paths:
                protected_paths.append(pth)

    allow_cmds = [str(c).strip() for c in (raw.get("allowlist_commands") or []) if str(c).strip()]
    allow_pats = [str(p) for p in (raw.get("allowlist_patterns") or [])]
    allow_tbl = raw.get("allowlist")
    if isinstance(allow_tbl, dict):
        allow_cmds.extend(str(c).strip() for c in (allow_tbl.get("commands") or []) if str(c).strip())
        allow_pats.extend(str(p) for p in (allow_tbl.get("patterns") or []))
    elif allow_tbl is not None:
        raise ValueError("'allowlist' must be a table with 'commands' and/or 'patterns'")
    for pat in allow_pats:
        re.compile(pat)

    return GuardPolicy(
        disabled_rules=frozenset(disabled),
        warn_only_rules=frozenset(warn_only),
        block_rules=frozenset(blocked),
        protected_containers=frozenset(str(c) for c in (raw.get("protected_containers") or [])),
        protected_prefixes=tuple(str(p) for p in (raw.get("protected_prefixes") or [])),
        extra_deny_patterns=tuple(extra),
        extra_rule_severities=tuple(extra_sevs),
        extra_path_rules=tuple(extra_paths),
        allowlist_commands=tuple(allow_cmds),
        allowlist_patterns=tuple(allow_pats),
        fail_on_warn=bool(raw.get("fail_on_warn", False)),
        inspect_scripts=bool(raw.get("inspect_scripts", True)),
        inspect_writes=bool(raw.get("inspect_writes", True)),
        protected_paths=tuple(protected_paths),
    )


def _parse_severity(raw_sev: Any, rid: str) -> Severity:
    if raw_sev is None:
        return Severity.CRITICAL
    sev = _SEVERITY_MAP.get(str(raw_sev).strip().lower())
    if sev is None:
        raise ValueError(f"Invalid severity for {rid!r}: {raw_sev!r}")
    return sev


def load_policy(path: str | Path) -> GuardPolicy:
    """Load a custom guard policy from JSON, `.agent-shell-guard.toml`, or `pyproject.toml`."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if _is_toml_path(p):
        parsed = parse_toml(text)
        if p.name == "pyproject.toml":
            tool = parsed.get("tool")
            sub = tool.get("agent-shell-guard") if isinstance(tool, dict) else None
            if not isinstance(sub, dict):
                raise ValueError("pyproject.toml does not contain a [tool.agent-shell-guard] table")
            raw: Any = sub
        else:
            raw = parsed
    else:
        raw = json.loads(text)
        if not isinstance(raw, dict):
            raise ValueError("Policy JSON root must be an object")
    return _build_policy_from_dict(raw)
