"""JSON and TOML guard policy loader (`.agent-shell-guard.toml`, `pyproject.toml`, `*.json`)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agent_shell_guard.models import GuardPolicy, Severity
from agent_shell_guard.toml_fallback import parse_toml_fallback as _parse_toml_fallback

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


def _require_str_list(raw: dict[str, Any], key: str) -> list[str]:
    val = raw.get(key)
    if val is None:
        return []
    if not isinstance(val, list):
        raise ValueError(f"Policy field {key!r} must be a list, got {type(val).__name__}")
    return [str(item) for item in val]


def _require_bool(raw: dict[str, Any], key: str, default: bool) -> bool:
    if key not in raw or raw[key] is None:
        return default
    val = raw[key]
    if not isinstance(val, bool):
        raise ValueError(f"Policy field {key!r} must be a boolean, got {val!r}")
    return val


def _compile_nonempty_regex(pat: str, label: str) -> str:
    if not pat or not pat.strip():
        raise ValueError(f"{label} regex pattern must not be empty")
    re.compile(pat)
    return pat


def _parse_severity(raw_sev: Any, rid: str) -> Severity:
    if raw_sev is None:
        return Severity.CRITICAL
    sev = _SEVERITY_MAP.get(str(raw_sev).strip().lower())
    if sev is None:
        raise ValueError(f"Invalid severity for {rid!r}: {raw_sev!r}")
    return sev


def _build_policy_from_dict(raw: dict[str, Any]) -> GuardPolicy:
    disabled = set(_require_str_list(raw, "disabled_rules"))
    warn_only = set(_require_str_list(raw, "warn_only_rules"))
    blocked = set(_require_str_list(raw, "block_rules"))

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
    protected_paths = _require_str_list(raw, "protected_paths")

    deny_raw = raw.get("extra_deny_patterns")
    if deny_raw is not None and not isinstance(deny_raw, list):
        raise ValueError("'extra_deny_patterns' must be a list")
    for idx, item in enumerate(deny_raw or []):
        if not isinstance(item, dict) or "pattern" not in item:
            raise ValueError(f"extra_deny_patterns[{idx}] must be an object with 'pattern'")
        rid = str(item.get("rule_id") or f"ASG-CUSTOM-{idx + 1:03d}")
        pat = _compile_nonempty_regex(str(item["pattern"]), f"extra_deny_patterns[{idx}]")
        msg = str(item.get("message") or f"Matched custom deny pattern {rid}")
        sev = _parse_severity(item.get("severity"), rid)
        extra.append((rid, pat, msg))
        extra_sevs.append((rid, sev))

    rules_extra = raw.get("extra_rules")
    if rules_extra is not None and not isinstance(rules_extra, list):
        raise ValueError("'extra_rules' must be a list")
    for idx, item in enumerate(rules_extra or []):
        if not isinstance(item, dict) or ("pattern" not in item and "path" not in item):
            raise ValueError(f"extra_rules[{idx}] must be a table with 'pattern' and/or 'path'")
        rid = str(item.get("rule_id") or f"ASG-CUSTOM-{len(extra) + len(extra_paths) + 1:03d}")
        sev = _parse_severity(item.get("severity"), rid)
        if "pattern" in item:
            pat = _compile_nonempty_regex(str(item["pattern"]), f"extra_rules[{idx}]")
            msg = str(item.get("message") or f"Matched custom rule {rid}")
            extra.append((rid, pat, msg))
            extra_sevs.append((rid, sev))
        if "path" in item:
            pth = str(item["path"])
            msg = str(item.get("message") or f"Protected policy path `{pth}` cannot be modified.")
            extra_paths.append((rid, pth, msg))
            if pth not in protected_paths:
                protected_paths.append(pth)

    allow_cmds = [c.strip() for c in _require_str_list(raw, "allowlist_commands") if c.strip()]
    allow_pats = _require_str_list(raw, "allowlist_patterns")
    allow_tbl = raw.get("allowlist")
    if isinstance(allow_tbl, dict):
        allow_cmds.extend(c.strip() for c in _require_str_list(allow_tbl, "commands") if c.strip())
        allow_pats.extend(_require_str_list(allow_tbl, "patterns"))
    elif allow_tbl is not None:
        raise ValueError("'allowlist' must be a table with 'commands' and/or 'patterns'")
    for idx, pat in enumerate(allow_pats):
        _compile_nonempty_regex(pat, f"allowlist_patterns[{idx}]")

    return GuardPolicy(
        disabled_rules=frozenset(disabled),
        warn_only_rules=frozenset(warn_only),
        block_rules=frozenset(blocked),
        protected_containers=frozenset(_require_str_list(raw, "protected_containers")),
        protected_prefixes=tuple(_require_str_list(raw, "protected_prefixes")),
        extra_deny_patterns=tuple(extra),
        extra_rule_severities=tuple(extra_sevs),
        extra_path_rules=tuple(extra_paths),
        allowlist_commands=tuple(allow_cmds),
        allowlist_patterns=tuple(allow_pats),
        fail_on_warn=_require_bool(raw, "fail_on_warn", False),
        inspect_scripts=_require_bool(raw, "inspect_scripts", True),
        inspect_writes=_require_bool(raw, "inspect_writes", True),
        protected_paths=tuple(protected_paths),
    )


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


__all__ = [
    "DEFAULT_TOML_FILENAME",
    "_parse_toml_fallback",
    "discover_policy_path",
    "load_policy",
    "parse_toml",
]
