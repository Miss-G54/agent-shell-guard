"""agent-shell-guard: Zero-dependency deterministic shell guard for AI coding agents."""
from __future__ import annotations

from agent_shell_guard.engine import (
    discover_policy_path,
    evaluate_command,
    evaluate_hook_payload,
    load_policy,
)
from agent_shell_guard.explain import ExplainTrace, explain_command, format_explain_text
from agent_shell_guard.html_comment_audit import (
    audit_html_comment_injections,
    audit_html_comment_injections_located,
)
from agent_shell_guard.mcp_tools_audit import (
    build_mcp_lockfile,
    canonical_tool_digest,
    scan_mcp_file,
    scan_mcp_tools,
)
from agent_shell_guard.models import Decision, Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.repo_scanner import REPO_SURFACES, RepoFinding, RepoScanResult, scan_repo
from agent_shell_guard.shim import render_shim, write_shim
from agent_shell_guard.skill_scanner import scan_skill_path
from agent_shell_guard.strict_allowlist import (
    BUILTIN_STRICT_PROFILES,
    CI_LINT_TEST_PROFILE,
    DEFAULT_DEV_READONLY_PROFILE,
    GIT_READONLY_PROFILE,
    OPS_INSPECT_PROFILE,
    CommandAllowSpec,
    StrictAllowlistProfile,
    evaluate_dual_tier,
)
from agent_shell_guard.unicode_guard import inspect_and_normalize_command

__version__ = "0.30.0"
__all__ = [
    "BUILTIN_STRICT_PROFILES",
    "CI_LINT_TEST_PROFILE",
    "DEFAULT_DEV_READONLY_PROFILE",
    "GIT_READONLY_PROFILE",
    "OPS_INSPECT_PROFILE",
    "REPO_SURFACES",
    "CommandAllowSpec",
    "Decision",
    "ExplainTrace",
    "Finding",
    "GuardPolicy",
    "GuardResult",
    "RepoFinding",
    "RepoScanResult",
    "Severity",
    "StrictAllowlistProfile",
    "__version__",
    "audit_html_comment_injections",
    "audit_html_comment_injections_located",
    "build_mcp_lockfile",
    "canonical_tool_digest",
    "discover_policy_path",
    "evaluate_command",
    "evaluate_dual_tier",
    "evaluate_hook_payload",
    "explain_command",
    "format_explain_text",
    "inspect_and_normalize_command",
    "load_policy",
    "render_shim",
    "scan_mcp_file",
    "scan_mcp_tools",
    "scan_repo",
    "scan_skill_path",
    "write_shim",
]
