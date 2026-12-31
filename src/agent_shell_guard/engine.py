"""Rule evaluation engine, policy integration, and multi-agent PreToolUse hook adapter."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from agent_shell_guard.agent_memory_persistence import check_agent_memory_persistence_command
from agent_shell_guard.covert_channel_guard import check_covert_channel
from agent_shell_guard.ephemeral_code_audit import check_self_erasing_ephemeral_exec
from agent_shell_guard.hook_adapter import (
    evaluate_hook_payload_impl,
    extract_hook_command,
)
from agent_shell_guard.models import Decision, Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.parser_budget import MAX_PARSE_DEPTH, check_command_budget, make_budget_finding
from agent_shell_guard.policy import discover_policy_path, load_policy
from agent_shell_guard.pr_build_audit import check_pr_campaign_iocs
from agent_shell_guard.process_signal_audit import check_process_signal_rules
from agent_shell_guard.rules import (
    check_cloud_and_k8s_rules,
    check_database_rules,
    check_docker_rules,
    check_filesystem_and_git_rules,
    check_network_secrets_and_tty,
    check_package_supply_chain,
    check_persistence_and_evasion,
)
from agent_shell_guard.rules_agent_identity import check_agent_identity_rules
from agent_shell_guard.rules_inline_eval import inspect_inline_code
from agent_shell_guard.rules_lolbin_wipe import check_bypass_and_lolbin_rules
from agent_shell_guard.rules_python_ast import inspect_python_source
from agent_shell_guard.rules_redteam_evasion import check_redteam_evasion_rules, normalize_bare_cr
from agent_shell_guard.rules_sandbox_escape import check_sandbox_escape_rules
from agent_shell_guard.rules_token_scope import check_token_scope_rules
from agent_shell_guard.script_inspector import (
    _norm_path_for_match,
    check_guard_tampering,
    collect_referenced_inline_scripts,
    collect_referenced_python_scripts,
    collect_referenced_scripts,
    is_protected_guard_path,
)
from agent_shell_guard.skill_supply_audit import (
    check_skill_install_command,
    check_skill_stealer_command,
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
    raw_findings.extend(check_covert_channel(cmd))
    raw_findings.extend(f for _, f in check_pr_campaign_iocs(cmd))

    def _run_detectors(target_cmd: str) -> tuple[list[Any], dict[str, str]]:
        segs, inl, budget_reasons = parse_command_with_budget(target_cmd, max_depth=MAX_PARSE_DEPTH)
        for reason in budget_reasons:
            raw_findings.append(make_budget_finding(reason, target_cmd))
        raw_findings.extend(check_docker_rules(segs, pol))
        raw_findings.extend(check_filesystem_and_git_rules(segs, pol))
        raw_findings.extend(check_network_secrets_and_tty(target_cmd, segs))
        raw_findings.extend(check_persistence_and_evasion(target_cmd, segs))
        raw_findings.extend(check_agent_memory_persistence_command(target_cmd, segs))
        raw_findings.extend(check_package_supply_chain(segs))
        raw_findings.extend(check_cloud_and_k8s_rules(segs))
        raw_findings.extend(check_database_rules(target_cmd, segs))
        raw_findings.extend(check_guard_tampering(segs, pol, command=target_cmd))
        raw_findings.extend(check_bypass_and_lolbin_rules(target_cmd, segs))
        raw_findings.extend(check_sandbox_escape_rules(target_cmd, segs))
        raw_findings.extend(check_token_scope_rules(target_cmd, segs))
        raw_findings.extend(check_agent_identity_rules(segs))
        raw_findings.extend(check_skill_install_command(segs))
        raw_findings.extend(check_skill_stealer_command(target_cmd, segs))
        raw_findings.extend(check_process_signal_rules(target_cmd, segs))
        raw_findings.extend(check_redteam_evasion_rules(target_cmd, segs))
        return segs, inl

    segments, inline_files = _run_detectors(cmd)
    cr_norm = normalize_bare_cr(cmd)
    if cr_norm != cmd:
        cr_segs, cr_inl = _run_detectors(cr_norm)
        segments = segments or cr_segs
        inline_files = {**inline_files, **cr_inl}
    if cleaned_cmd and cleaned_cmd != cmd:
        clean_segs, clean_inl = _run_detectors(cleaned_cmd)
        segments = segments or clean_segs
        inline_files = {**inline_files, **clean_inl}
    raw_findings.extend(check_self_erasing_ephemeral_exec(segments, inline_files))

    sev_map = dict(pol.extra_rule_severities)
    for rid, pat, msg in pol.extra_deny_patterns:
        if re.search(pat, cmd) or (cleaned_cmd and cleaned_cmd != cmd and re.search(pat, cleaned_cmd)):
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


def evaluate_hook_payload(
    payload: dict[str, Any],
    policy: GuardPolicy | None = None,
    *,
    hook_format: str = "generic",
) -> tuple[dict[str, Any], GuardResult]:
    """Evaluate a PreToolUse / BeforeTool hook payload (shell or Write/Edit) and format response JSON."""
    return evaluate_hook_payload_impl(
        payload,
        policy,
        hook_format=hook_format,
        eval_cmd_fn=evaluate_command,
        remap_fn=_remap_extra_path_findings,
        finalize_fn=_finalize_result,
    )


__all__ = [
    "discover_policy_path",
    "evaluate_command",
    "evaluate_hook_payload",
    "extract_hook_command",
    "load_policy",
    "match_allowlist",
]
