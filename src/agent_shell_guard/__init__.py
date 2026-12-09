"""agent-shell-guard: Zero-dependency deterministic shell guard for AI coding agents."""
from __future__ import annotations

from agent_shell_guard.engine import (
    discover_policy_path,
    evaluate_command,
    evaluate_hook_payload,
    load_policy,
)
from agent_shell_guard.explain import ExplainTrace, explain_command, format_explain_text
from agent_shell_guard.models import Decision, Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.shim import render_shim, write_shim

__version__ = "0.6.0"
__all__ = [
    "Decision",
    "ExplainTrace",
    "Finding",
    "GuardPolicy",
    "GuardResult",
    "Severity",
    "__version__",
    "discover_policy_path",
    "evaluate_command",
    "evaluate_hook_payload",
    "explain_command",
    "format_explain_text",
    "load_policy",
    "render_shim",
    "write_shim",
]
