"""Rule evaluation engine, policy integration, and multi-agent PreToolUse hook adapter."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agent_shell_guard.models import Decision, Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.parser_budget import MAX_PARSE_DEPTH, check_command_budget, make_budget_finding
from agent_shell_guard.policy import discover_policy_path, load_policy
from agent_shell_guard.rules import (
    check_cloud_and_k8s_rules,
    check_docker_rules,
    check_filesystem_and_git_rules,
    check_network_secrets_and_tty,
    check_package_supply_chain,
    check_persistence_and_evasion,
)
from agent_shell_guard.rules_inline_eval import inspect_inline_code
from agent_shell_guard.rules_python_ast import inspect_python_source
from agent_shell_guard.script_inspector import (
    _norm_path_for_match,
    check_guard_tampering,
    collect_referenced_inline_scripts,
    collect_referenced_python_scripts,
    collect_referenced_scripts,
    extract_file_write_info,
    is_protected_guard_path,
    is_python_script_write,
    is_shell_script_write,
)
from agent_shell_guard.tokenizer import parse_command_with_budget
from agent_shell_guard.unicode_guard import inspect_and_normalize_command

_MAX_SCRIPT_DEPTH = 3


def match_allowlist(cmd: str, pol: GuardPolicy) -> str | None:
    """Return a human-readable match label if `cmd` is allowed by policy allowlist."""
    norm = cmd.strip()
    if not norm:
        return None
    for entry in pol.allowlist_commands:
        if norm == entry.strip():
            return f"command:{entry}"
    for pat in pol.allowlist_patterns:
        if re.search(pat, norm):
            return f"pattern:{pat}"
    return None


def _remap_extra_path_findings(findings: list[Finding], pol: GuardPolicy) -> list[Finding]:
    if not pol.extra_path_rules:
        return findings
    sev_map = dict(pol.extra_rule_severities)
    out: list[Finding] = []
    for f in findings:
        if f.rule_id != "ASG-GUARD-001":
            out.append(f)
            continue
        remapped: Finding | None = None
        hay = f"{f.message} {f.segment}"
        for rid, raw_pth, msg in pol.extra_path_rules:
            cnorm = _norm_path_for_match(raw_pth)
            if cnorm and (cnorm in hay or raw_pth in hay):
                sev = sev_map.get(rid, f.severity)
                remapped = Finding(rid, sev, "custom", msg, f.segment, f.remediation)
                break
        out.append(remapped if remapped is not None else f)
    return out


def _collect_raw_findings(
    cmd: str,
    pol: GuardPolicy,
    *,
    depth: int,
    seen_inodes: set[tuple[int, int]],
    seen_inline: set[str],
    base_dir: Path | None,
) -> list[Finding]:
    budget_hit = check_command_budget(cmd)
    if budget_hit is not None:
        return [budget_hit]

    raw_findings: list[Finding] = []
    uni_findings, cleaned_cmd = inspect_and_normalize_command(cmd)
    raw_findings.extend(uni_findings)

    def _run_detectors(target_cmd: str) -> tuple[list[Any], dict[str, str]]:
        segs, inl, budget_reasons = parse_command_with_budget(target_cmd, max_depth=MAX_PARSE_DEPTH)
        for reason in budget_reasons:
            raw_findings.append(make_budget_finding(reason, target_cmd))
        raw_findings.extend(check_docker_rules(segs, pol))
        raw_findings.extend(check_filesystem_and_git_rules(segs, pol))
        raw_findings.extend(check_network_secrets_and_tty(target_cmd, segs))
        raw_findings.extend(check_persistence_and_evasion(target_cmd, segs))
        raw_findings.extend(check_package_supply_chain(segs))
        raw_findings.extend(check_cloud_and_k8s_rules(segs))
        raw_findings.extend(check_guard_tampering(segs, pol, command=target_cmd))
        return segs, inl

    segments, inline_files = _run_detectors(cmd)
    if cleaned_cmd and cleaned_cmd != cmd:
        clean_segs, clean_inl = _run_detectors(cleaned_cmd)
        segments = segments or clean_segs
        inline_files = {**inline_files, **clean_inl}

    sev_map = dict(pol.extra_rule_severities)
    for rid, pat, msg in pol.extra_deny_patterns:
        if re.search(pat, cmd):
            raw_findings.append(
                Finding(
                    rid,
                    sev_map.get(rid, Severity.CRITICAL),
                    "custom",
                    msg,
                    cmd[:120],
                    "Matched custom policy rule.",
                )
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
        for inl_exe, label, inl_body in collect_referenced_inline_scripts(
            segments,
            inline_files=inline_files,
            inspect_disk=pol.inspect_scripts,
            seen_inodes=seen_inodes,
            seen_inline=seen_inline,
            base_dir=base_dir,
        ):
            for inf in inspect_inline_code(inl_exe, inl_body, label, pol, is_protected_guard_path):
                raw_findings.append(
                    Finding(
                        inf.rule_id,
                        inf.severity,
                        inf.category,
                        f"{inf.message} (via script `{label}`)",
                        inf.segment,
                        inf.remediation,
                    )
                )
    return _remap_extra_path_findings(raw_findings, pol)


def _finalize_with_trace(
    cmd: str, raw_findings: list[Finding], pol: GuardPolicy
) -> tuple[GuardResult, str | None, list[dict[str, Any]]]:
    allow_hit = match_allowlist(cmd, pol)
    filtered: list[Finding] = []
    trace: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for f in raw_findings:
        if f.rule_id in pol.disabled_rules:
            trace.append(
                {
                    "rule_id": f.rule_id,
                    "original_severity": f.severity.value,
                    "effective_severity": f.severity.value,
                    "status": "disabled",
                    "message": f.message,
                    "segment": f.segment,
                }
            )
            continue
        key = (f.rule_id, f.message)
        if key in seen:
            trace.append(
                {
                    "rule_id": f.rule_id,
                    "original_severity": f.severity.value,
                    "effective_severity": f.severity.value,
                    "status": "deduplicated",
                    "message": f.message,
                    "segment": f.segment,
                }
            )
            continue
        seen.add(key)

        eff_sev = f.severity
        status = "kept"
        if f.rule_id in pol.warn_only_rules and f.severity in (Severity.HIGH, Severity.CRITICAL):
            eff_sev = Severity.WARN
            status = "downgraded"
        elif f.rule_id in pol.block_rules and f.severity in (Severity.INFO, Severity.WARN):
            eff_sev = Severity.HIGH
            status = "elevated"

        if allow_hit is not None:
            trace.append(
                {
                    "rule_id": f.rule_id,
                    "original_severity": f.severity.value,
                    "effective_severity": eff_sev.value,
                    "status": "suppressed_by_allowlist",
                    "message": f.message,
                    "segment": f.segment,
                }
            )
            continue

        eff_finding = (
            Finding(f.rule_id, eff_sev, f.category, f.message, f.segment, f.remediation)
            if eff_sev is not f.severity
            else f
        )
        filtered.append(eff_finding)
        trace.append(
            {
                "rule_id": f.rule_id,
                "original_severity": f.severity.value,
                "effective_severity": eff_sev.value,
                "status": status,
                "message": f.message,
                "segment": f.segment,
            }
        )

    if any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in filtered):
        decision = Decision.DENY
    elif filtered:
        decision = Decision.DENY if pol.fail_on_warn else Decision.WARN
    else:
        decision = Decision.ALLOW

    return GuardResult(command=cmd, decision=decision, findings=tuple(filtered)), allow_hit, trace


def _finalize_result(cmd: str, raw_findings: list[Finding], pol: GuardPolicy) -> GuardResult:
    res, _, _ = _finalize_with_trace(cmd, raw_findings, pol)
    return res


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
        res = _finalize_result(f"WRITE {fpath}", _remap_extra_path_findings(findings, pol), pol)
        return _format_hook_response(res, hook_format), res

    cmd = extract_hook_command(payload)
    res = evaluate_command(cmd, policy=pol, base_dir=base_dir)
    return _format_hook_response(res, hook_format), res


__all__ = [
    "discover_policy_path",
    "evaluate_command",
    "evaluate_hook_payload",
    "extract_hook_command",
    "load_policy",
    "match_allowlist",
]
