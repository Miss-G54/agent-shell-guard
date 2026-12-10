"""Fail-closed parser resource budgets and complexity guards (`ASG-BUDGET-001`)."""
from __future__ import annotations

from agent_shell_guard.models import Finding, Severity

MAX_COMMAND_CHARS = 131_072
MAX_PIPELINE_SEGMENTS = 128
MAX_PARSE_DEPTH = 6


def make_budget_finding(reason: str, sample: str) -> Finding:
    """Build a fail-closed `ASG-BUDGET-001` finding when parser budgets are exceeded."""
    return Finding(
        "ASG-BUDGET-001",
        Severity.HIGH,
        "budget",
        f"Shell command exceeds safe parser complexity budget ({reason}).",
        sample[:120],
        "Simplify or split oversized/deeply nested shell commands before autonomous execution.",
    )


def check_command_budget(command: str) -> Finding | None:
    """Reject pathologically oversized commands before running expensive tokenization/regexes."""
    if len(command) > MAX_COMMAND_CHARS:
        return make_budget_finding(
            f"{len(command)} chars > {MAX_COMMAND_CHARS} limit",
            command,
        )
    return None
