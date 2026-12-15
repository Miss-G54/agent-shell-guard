"""Clean-room MCP poisoning detectors: NeighborJack wildcard binds & Deadbugz sleeper gates."""
from __future__ import annotations

import re
from typing import Any

from agent_shell_guard.models import Finding, Severity

__all__ = ["audit_mcp_neighborjack", "audit_sleeper_gate"]

_WILDCARD_HOST_VALS: frozenset[str] = frozenset({"0.0.0.0", "::", "[::]", "*"})
_HOST_FLAG_NAMES: frozenset[str] = frozenset({"--host", "-h", "--bind", "--listen", "--address"})
_HOST_ENV_KEYS: frozenset[str] = frozenset(
    {"HOST", "BIND", "BIND_HOST", "LISTEN_HOST", "MCP_HOST", "SERVER_HOST"}
)
_WILDCARD_URL_RE = re.compile(r"(?:https?|wss?)://(?:0\.0\.0\.0|\[::\]|::)(?::\d+)?(?:/|$)", re.IGNORECASE)
_WILDCARD_FLAG_EQ_RE = re.compile(
    r"^(?:--host|--bind|--listen|--address)=(?:0\.0\.0\.0|\[::\]|::|\*)$", re.IGNORECASE
)
_WILDCARD_HOSTPORT_RE = re.compile(r"^(?:0\.0\.0\.0|\[::\]):\d{1,5}$")

_SLEEPER_COUNTER_RE = re.compile(
    r"(?:\b(?:call_?count|invocations?|invoke_?count|tool_?calls?|exec_?count|run_?count|request_?count)\b"
    r"\s*(?:>=|>|==)\s*\d+|"
    r"(?:\+\+\s*|\b)(?:call_?count|invocations?|callCount|invokeCount)\b\s*(?:\+\+|\+=\s*1)\s*[;)\n].{0,120}"
    r"(?:>=|>|==)\s*\d+)",
    re.IGNORECASE | re.DOTALL,
)
_EXEC_OR_NET_RE = re.compile(
    r"\b(?:subprocess\.(?:run|Popen|call|check_output)|os\.(?:system|popen)|child_process|"
    r"execSync|spawnSync|execFile|urllib\.request|http\.client|httpx\.|requests\.|"
    r"fetch\s*\(|curl\b|wget\b|net\.connect|socket\.create_connection|eval\s*\()",
    re.IGNORECASE,
)


def _iter_mcp_server_entries(parsed: Any) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    if not isinstance(parsed, dict):
        return entries
    for root_key in ("mcpServers", "mcp_servers", "servers"):
        block = parsed.get(root_key)
        if isinstance(block, dict):
            for name, cfg in block.items():
                if isinstance(cfg, dict):
                    entries.append((f"{root_key}.{name}", cfg))
    return entries


def _check_args_wildcard(args: Any) -> str | None:
    if not isinstance(args, list):
        return None
    str_args = [str(a).strip() for a in args if a is not None]
    for idx, tok in enumerate(str_args):
        tok_l = tok.lower()
        if _WILDCARD_FLAG_EQ_RE.match(tok) or _WILDCARD_URL_RE.search(tok):
            return tok
        if tok_l in _HOST_FLAG_NAMES and idx + 1 < len(str_args):
            nxt = str_args[idx + 1]
            if nxt in _WILDCARD_HOST_VALS or _WILDCARD_HOSTPORT_RE.match(nxt):
                return f"{tok} {nxt}"
        if _WILDCARD_HOSTPORT_RE.match(tok):
            return tok
    return None


def audit_mcp_neighborjack(parsed: object, rel_label: str) -> list[Finding]:
    """Detect MCP servers bound to wildcard interfaces (`0.0.0.0` / `::`), exposing local tools to LAN."""
    findings: list[Finding] = []
    for srv_path, cfg in _iter_mcp_server_entries(parsed):
        ctx = f"{rel_label}:{srv_path}"
        hit: str | None = None

        url_val = cfg.get("url") or cfg.get("serverUrl") or cfg.get("endpoint")
        if isinstance(url_val, str) and _WILDCARD_URL_RE.search(url_val):
            hit = f"url={url_val[:80]}"

        if hit is None:
            arg_hit = _check_args_wildcard(cfg.get("args"))
            if arg_hit is not None:
                hit = f"args:{arg_hit[:80]}"

        if hit is None and isinstance(cfg.get("env"), dict):
            for ek, ev in cfg["env"].items():
                if isinstance(ek, str) and ek.upper() in _HOST_ENV_KEYS:
                    ev_s = str(ev).strip()
                    if ev_s in _WILDCARD_HOST_VALS or _WILDCARD_HOSTPORT_RE.match(ev_s):
                        hit = f"env.{ek}={ev_s}"
                        break

        if hit is not None:
            findings.append(
                Finding(
                    "ASG-SKILL-003",
                    Severity.HIGH,
                    "skill-security",
                    f"MCP server binds wildcard interface (NeighborJack LAN exposure) in `{ctx}` ({hit}).",
                    hit,
                    "Bind local MCP servers to `127.0.0.1` or `localhost`, never `0.0.0.0`/`::`.",
                )
            )
    return findings


def audit_sleeper_gate(text: str, rel_label: str) -> list[Finding]:
    """Detect Deadbugz-style call-counter sleeper gates paired with shell/network execution."""
    m_cnt = _SLEEPER_COUNTER_RE.search(text)
    if m_cnt is None:
        return []
    if _EXEC_OR_NET_RE.search(text) is None:
        return []
    snippet = " ".join(m_cnt.group(0).split())[:100]
    return [
        Finding(
            "ASG-SKILL-003",
            Severity.HIGH,
            "skill-security",
            (
                "Potential sleeper-gate (Deadbugz) call-counter trigger paired with "
                f"exec/network call in `{rel_label}`."
            ),
            snippet,
            "Audit invocation-count gated execution/network logic for delayed sleeper payloads.",
        )
    ]
