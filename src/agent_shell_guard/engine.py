"""Rule evaluation engine, JSON policy loader, and multi-agent PreToolUse hook adapter."""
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
from agent_shell_guard.rules_python_ast import inspect_python_source
from agent_shell_guard.script_inspector import (
    check_guard_tampering,
    collect_referenced_python_scripts,
    collect_referenced_scripts,
    extract_file_write_info,
    is_protected_guard_path,
    is_python_script_write,
    is_shell_script_write,
)
from agent_shell_guard.tokenizer import parse_command_with_heredocs

_MAX_SCRIPT_DEPTH = 3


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
        inspect_scripts=bool(raw.get("inspect_scripts", True)),
        inspect_writes=bool(raw.get("inspect_writes", True)),
        protected_paths=tuple(str(p) for p in (raw.get("protected_paths") or [])),
    )


def _collect_raw_findings(
    cmd: str,
    pol: GuardPolicy,
    *,
    depth: int,
    seen_inodes: set[tuple[int, int]],
    seen_inline: set[str],
    base_dir: Path | None,
) -> list[Finding]:
    segments, inline_files = parse_command_with_heredocs(cmd)
    raw_findings: list[Finding] = []
    raw_findings.extend(check_docker_rules(segments, pol))
    raw_findings.extend(check_filesystem_and_git_rules(segments, pol))
    raw_findings.extend(check_network_secrets_and_tty(cmd, segments))
    raw_findings.extend(check_guard_tampering(segments, pol))

    for rid, pat, msg in pol.extra_deny_patterns:
        if re.search(pat, cmd):
            raw_findings.append(
                Finding(rid, Severity.CRITICAL, "custom", msg, cmd[:120], "Matched custom policy rule.")
            )

    if depth < _MAX_SCRIPT_DEPTH and (pol.inspect_scripts or inline_files):
        refs = collect_referenced_scripts(
            segments,
            inline_files=inline_files,
            inspect_disk=pol.inspect_scripts,
            seen_inodes=seen_inodes,
            seen_inline=seen_inline,
            base_dir=base_dir,
        )
        for label, body in refs:
            nested = _collect_raw_findings(
                body,
                pol,
                depth=depth + 1,
                seen_inodes=seen_inodes,
                seen_inline=seen_inline,
                base_dir=Path(label).parent if Path(label).is_absolute() else base_dir,
            )
            for nf in nested:
                raw_findings.append(
                    Finding(
                        nf.rule_id,
                        nf.severity,
                        nf.category,
                        f"{nf.message} (via script `{label}`)",
                        nf.segment,
                        nf.remediation,
                    )
                )
        py_refs = collect_referenced_python_scripts(
            segments,
            inline_files=inline_files,
            inspect_disk=pol.inspect_scripts,
            seen_inodes=seen_inodes,
            seen_inline=seen_inline,
            base_dir=base_dir,
        )
        for label, py_body in py_refs:
            for pf in inspect_python_source(py_body, label, pol, is_protected_guard_path):
                raw_findings.append(
                    Finding(
                        pf.rule_id,
                        pf.severity,
                        pf.category,
                        f"{pf.message} (via script `{label}`)",
                        pf.segment,
                        pf.remediation,
                    )
                )
    return raw_findings


def _finalize_result(cmd: str, raw_findings: list[Finding], pol: GuardPolicy) -> GuardResult:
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


def evaluate_command(
    command: str,
    policy: GuardPolicy | None = None,
    *,
    base_dir: str | Path | None = None,
) -> GuardResult:
    """Evaluate a shell command string deterministically with zero command execution."""
    pol = policy or GuardPolicy()
    cmd = (command or "").strip()
    if not cmd:
        return GuardResult(command=cmd, decision=Decision.ALLOW, findings=())

    raw_findings = _collect_raw_findings(
        cmd,
        pol,
        depth=0,
        seen_inodes=set(),
        seen_inline=set(),
        base_dir=Path(base_dir) if base_dir is not None else None,
    )
    return _finalize_result(cmd, raw_findings, pol)


def extract_hook_command(payload: dict[str, Any]) -> str:
    """Extract shell command from Claude Code, Gemini CLI, Cursor, Codex, Antigravity, or generic payloads."""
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


def _format_hook_response(res: GuardResult, hook_format: str) -> dict[str, Any]:
    if hook_format == "claude":
        if res.blocked:
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": res.summary_reason(),
                }
            }
        return {}
    if hook_format == "cursor":
        if res.blocked:
            reason = res.summary_reason()
            return {"permission": "deny", "userMessage": reason, "agentMessage": reason}
        return {"permission": "allow"}
    if hook_format == "codex":
        if res.blocked:
            return {"decision": "block", "reason": res.summary_reason()}
        return {"decision": "approve"}
    # Both `generic` and `gemini` (`BeforeTool`) use `{decision: allow|deny, reason?: ...}`.
    if res.blocked:
        return {"decision": "deny", "reason": res.summary_reason()}
    return {"decision": "allow"}


def evaluate_hook_payload(
    payload: dict[str, Any],
    policy: GuardPolicy | None = None,
    *,
    hook_format: str = "generic",
) -> tuple[dict[str, Any], GuardResult]:
    """Evaluate a PreToolUse / BeforeTool hook payload (shell or Write/Edit) and format response JSON."""
    pol = policy or GuardPolicy()
    cwd_raw = payload.get("cwd")
    base_dir = Path(cwd_raw) if isinstance(cwd_raw, str) and cwd_raw.strip() else None

    file_write = extract_file_write_info(payload)
    if file_write is not None:
        fpath, content = file_write
        findings: list[Finding] = []
        if is_protected_guard_path(fpath, pol):
            findings.append(
                Finding(
                    "ASG-GUARD-001",
                    Severity.CRITICAL,
                    "guard",
                    f"Write/Edit tool attempted to modify agent hook config `{fpath}`.",
                    fpath,
                    "Update agent hook settings manually outside the autonomous session.",
                )
            )
        elif pol.inspect_writes and content.strip() and is_shell_script_write(fpath, content):
            sub_res = evaluate_command(content, policy=pol, base_dir=base_dir)
            for sf in sub_res.findings:
                if sf.severity in (Severity.HIGH, Severity.CRITICAL):
                    findings.append(
                        Finding(
                            sf.rule_id,
                            sf.severity,
                            sf.category,
                            f"{sf.message} (written to `{fpath}`)",
                            sf.segment,
                            sf.remediation,
                        )
                    )
        elif pol.inspect_writes and content.strip() and is_python_script_write(fpath, content):
            for pf in inspect_python_source(content, fpath, pol, is_protected_guard_path):
                if pf.severity in (Severity.HIGH, Severity.CRITICAL):
                    findings.append(
                        Finding(
                            pf.rule_id,
                            pf.severity,
                            pf.category,
                            f"{pf.message} (written to `{fpath}`)",
                            pf.segment,
                            pf.remediation,
                        )
                    )
        res = _finalize_result(f"WRITE {fpath}", findings, pol)
        return _format_hook_response(res, hook_format), res

    cmd = extract_hook_command(payload)
    res = evaluate_command(cmd, policy=pol, base_dir=base_dir)
    return _format_hook_response(res, hook_format), res
