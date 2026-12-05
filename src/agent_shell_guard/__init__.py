"""agent-shell-guard: Zero-dependency deterministic shell guard for AI coding agents."""
from __future__ import annotations

from agent_shell_guard.engine import evaluate_command, evaluate_hook_payload, load_policy
from agent_shell_guard.models import Decision, Finding, GuardPolicy, GuardResult, Severity

__version__ = "0.1.0"
__all__ = [
    "Decision",
    "Finding",
    "GuardPolicy",
    "GuardResult",
    "Severity",
    "__version__",
    "evaluate_command",
    "evaluate_hook_payload",
    "load_policy",
]
