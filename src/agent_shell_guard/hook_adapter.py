"""Multi-agent PreToolUse / BeforeTool hook payload extraction, evaluation, and formatting."""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_shell_guard.models import Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.rules_inline_eval import inspect_inline_code
from agent_shell_guard.rules_python_ast import inspect_python_source
from agent_shell_guard.script_inspector import (
    detect_inline_script_runtime,
    extract_file_write_info,
    is_protected_guard_path,
    is_python_script_write,
    is_shell_script_write,
)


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


def format_hook_response(res: GuardResult, hook_format: str) -> dict[str, Any]:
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
    if res.blocked:
        return {"decision": "deny", "reason": res.summary_reason()}
    return {"decision": "allow"}


def evaluate_hook_payload_impl(
    payload: dict[str, Any],
    policy: GuardPolicy | None,
    *,
    hook_format: str,
    eval_cmd_fn: Callable[..., GuardResult],
    remap_fn: Callable[[list[Finding], GuardPolicy], list[Finding]],
    finalize_fn: Callable[[str, list[Finding], GuardPolicy], GuardResult],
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
        elif pol.inspect_writes and content.strip():
            if is_shell_script_write(fpath, content):
                sub_res = eval_cmd_fn(content, policy=pol, base_dir=base_dir)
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
            elif is_python_script_write(fpath, content):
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
            elif (inline_rt := detect_inline_script_runtime(fpath, content)) is not None:
                for inf in inspect_inline_code(inline_rt, content, fpath, pol, is_protected_guard_path):
                    if inf.severity in (Severity.HIGH, Severity.CRITICAL):
                        findings.append(
                            Finding(
                                inf.rule_id,
                                inf.severity,
                                inf.category,
                                f"{inf.message} (written to `{fpath}`)",
                                inf.segment,
                                inf.remediation,
                            )
                        )
        res = finalize_fn(f"WRITE {fpath}", remap_fn(findings, pol), pol)
        return format_hook_response(res, hook_format), res

    cmd = extract_hook_command(payload)
    res = eval_cmd_fn(cmd, policy=pol, base_dir=base_dir)
    return format_hook_response(res, hook_format), res
