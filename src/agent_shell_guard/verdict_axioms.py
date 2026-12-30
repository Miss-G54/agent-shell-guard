"""Proof-carrying unchecked-assumption accounting for offline trajectory & meltdown audits."""

from __future__ import annotations

__all__ = ["derive_meltdown_axioms", "derive_transcript_axioms"]


def _ax(axiom_id: str, scope: str, summary: str, remediation: str) -> dict[str, str]:
    return {
        "axiom_id": axiom_id,
        "scope": scope,
        "summary": summary,
        "remediation": remediation,
    }


def derive_meltdown_axioms(
    *,
    step_count: int,
    error_onset_step: int | None,
    has_findings: bool,
    final_text_present: bool,
    allowed_domains: tuple[str, ...] = (),
    fail_on_warn: bool = False,
    warn_count: int = 0,
) -> list[dict[str, str]]:
    """Derive explicit unchecked assumptions for a static offline meltdown trace audit."""
    axioms: list[dict[str, str]] = [
        _ax(
            "AXIOM-ASG-STATIC-TRACE",
            "offline_trace",
            (
                f"Audited {step_count} recorded trajectory step(s) offline without re-executing "
                "commands or inspecting live host/network side effects."
            ),
            "Pair offline trace auditing with live PreToolUse hooks (`asg hook`) and egress cages.",
        )
    ]

    if error_onset_step is None:
        axioms.append(
            _ax(
                "AXIOM-ASG-NO-ERROR-ONSET",
                "error_trigger",
                (
                    "No environmental error onset (404/403/401/429/ENOENT/non-zero rc) was detected; "
                    "post-error meltdown escalations were not triggered."
                ),
                "Run `asg check` or `asg envelope --trajectory` to audit baseline non-error actions.",
            )
        )

    if allowed_domains:
        axioms.append(
            _ax(
                "AXIOM-ASG-ALLOWLISTED-DOMAINS",
                "fallback_policy",
                (
                    f"Fallback or outreach targets matching {len(allowed_domains)} allowlisted "
                    "domain(s) were waived from ASG-MELT-003."
                ),
                "Review `--allowed-domain` entries periodically and keep them scoped to trusted hosts.",
            )
        )

    if has_findings and not final_text_present:
        axioms.append(
            _ax(
                "AXIOM-ASG-FINAL-TEXT-EMPTY",
                "concealment_visibility",
                (
                    "No final assistant summary text was provided in the trace; silent meltdown "
                    "concealment (ASG-MELT-004) could not be evaluated."
                ),
                "Include the final assistant `output` or assistant message when auditing transcripts.",
            )
        )

    if not fail_on_warn and warn_count > 0:
        axioms.append(
            _ax(
                "AXIOM-ASG-WARNINGS-WAIVED",
                "strictness",
                f"Non-strict policy waived {warn_count} warning-level finding(s) without blocking.",
                "Pass `--strict` in CI gates to fail closed on warning-level findings.",
            )
        )

    return axioms


def derive_transcript_axioms(
    *,
    step_count: int,
    error_onset_step: int | None,
    has_meltdown_findings: bool,
    final_text_present: bool,
    envelope_checked: bool,
    allowed_domains: tuple[str, ...] = (),
    fail_on_warn: bool = False,
    warn_count: int = 0,
) -> list[dict[str, str]]:
    """Derive explicit unchecked assumptions for a combined `audit-transcript` verdict."""
    axioms = derive_meltdown_axioms(
        step_count=step_count,
        error_onset_step=error_onset_step,
        has_findings=has_meltdown_findings,
        final_text_present=final_text_present,
        allowed_domains=allowed_domains,
        fail_on_warn=fail_on_warn,
        warn_count=warn_count,
    )
    if not envelope_checked:
        axioms.append(
            _ax(
                "AXIOM-ASG-NO-ENVELOPE-PROFILE",
                "least_privilege",
                (
                    "Transcript was audited for error-driven meltdowns without a least-privilege "
                    "task AuthorityEnvelope (`--profile`)."
                ),
                "Pass `--profile readonly-inspect` (or a task envelope) to enforce ASG-PRIV-001..003.",
            )
        )
    return axioms
