"""Rule evaluation engine, JSON policy loader, and PreToolUse hook adapter."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agent_shell_guard.models import Decision, Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.rules import (
    check_docker_rules,
    check_filesystem_and_git_rules,
    check_network_secrets_and_tty,
)
from agent_shell_guard.tokenizer import parse_command


def load_policy(path: str | Path) -> GuardPolicy:
    """Load a custom JSON guard policy from disk."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Policy JSON root must be an object")

    extra: list[tuple[str, str, str]] = []
    for idx, item in enumerate(raw.get("extra_deny_patterns") or []):
        if not isinstance(item, dict) or "pattern" not in item:
            raise ValueError(f"extra_deny_patterns[{idx}] must be an object with 'pattern'")
        rid = str(item.get("rule_id") or f"ASG-CUSTOM-{idx + 1:03d}")
        pat = str(item["pattern"])
        re.compile(pat)  # validate eagerly
        msg = str(item.get("message") or f"Matched custom deny pattern {rid}")
        extra.append((rid, pat, msg))

    return GuardPolicy(
        disabled_rules=frozenset(str(r) for r in (raw.get("disabled_rules") or [])),
        warn_only_rules=frozenset(str(r) for r in (raw.get("warn_only_rules") or [])),
        protected_containers=frozenset(str(c) for c in (raw.get("protected_containers") or [])),
        protected_prefixes=tuple(str(p) for p in (raw.get("protected_prefixes") or [])),
        extra_deny_patterns=tuple(extra),
        fail_on_warn=bool(raw.get("fail_on_warn", False)),
    )


def evaluate_command(command: str, policy: GuardPolicy | None = None) -> GuardResult:
    """Evaluate a shell command string deterministically with zero command execution."""
    pol = policy or GuardPolicy()
    cmd = (command or "").strip()
    if not cmd:
        return GuardResult(command=cmd, decision=Decision.ALLOW, findings=())

    segments = parse_command(cmd)
    raw_findings: list[Finding] = []
    raw_findings.extend(check_docker_rules(segments, pol))
    raw_findings.extend(check_filesystem_and_git_rules(segments))
    raw_findings.extend(check_network_secrets_and_tty(cmd, segments))

    for rid, pat, msg in pol.extra_deny_patterns:
        if re.search(pat, cmd):
            raw_findings.append(
                Finding(rid, Severity.CRITICAL, "custom", msg, cmd[:120], "Matched custom policy rule.")
            )

    filtered: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for f in raw_findings:
        if f.rule_id in pol.disabled_rules:
            continue
        key = (f.rule_id, f.message)
        if key in seen:
            continue
        seen.add(key)
        if f.rule_id in pol.warn_only_rules and f.severity in (Severity.HIGH, Severity.CRITICAL):
            filtered.append(
                Finding(f.rule_id, Severity.WARN, f.category, f.message, f.segment, f.remediation)
            )
        else:
            filtered.append(f)

    if any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in filtered):
        decision = Decision.DENY
    elif filtered:
        decision = Decision.DENY if pol.fail_on_warn else Decision.WARN
    else:
        decision = Decision.ALLOW

    return GuardResult(command=cmd, decision=decision, findings=tuple(filtered))


def extract_hook_command(payload: dict[str, Any]) -> str:
    """Extract shell command from Claude Code, Antigravity, OpenCode, or generic PreToolUse payloads."""
    tool_input: Any = payload.get("tool_input")
    if tool_input is None:
        tcall = payload.get("toolCall")
        if isinstance(tcall, dict):
            tool_input = tcall.get("args")
        elif "toolArgs" in payload:
            tool_input = payload.get("toolArgs")
    if isinstance(tool_input, str):
        try:
            tool_input = json.loads(tool_input)
        except json.JSONDecodeError:
            return tool_input
    if isinstance(tool_input, dict):
        for key in ("command", "CommandLine", "cmd", "script"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                return val
    direct = payload.get("command")
    return direct if isinstance(direct, str) else ""


def evaluate_hook_payload(
    payload: dict[str, Any],
    policy: GuardPolicy | None = None,
    *,
    hook_format: str = "generic",
) -> tuple[dict[str, Any], GuardResult]:
    """Evaluate a PreToolUse hook payload and format the response JSON."""
    cmd = extract_hook_command(payload)
    res = evaluate_command(cmd, policy=policy)
    if hook_format == "claude":
        if res.blocked:
            return (
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": res.summary_reason(),
                    }
                },
                res,
            )
        return ({}, res)

    if res.blocked:
        return ({"decision": "deny", "reason": res.summary_reason()}, res)
    return ({"decision": "allow"}, res)
