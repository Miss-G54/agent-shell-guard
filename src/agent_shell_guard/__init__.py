"""agent-shell-guard: Zero-dependency deterministic shell guard for AI coding agents."""
from __future__ import annotations

from agent_shell_guard.authority_envelope import (
    AUTHORITY_DIMENSIONS,
    BUILTIN_AUTHORITY_ENVELOPES,
    AuthorityAuditResult,
    AuthorityEnvelope,
    TrajectoryAuthorityReport,
    audit_command_authority,
    audit_mcp_call_authority,
    audit_trajectory_authority,
    classify_command_authorities,
)
from agent_shell_guard.build_toolchain_audit import (
    audit_cargo_config,
    audit_cmake_config,
    audit_js_build_config,
    audit_jvm_build_config,
)
from agent_shell_guard.devenv_supply_audit import (
    audit_devcontainer_config,
    audit_mise_config,
    audit_precommit_config,
)
from agent_shell_guard.diff_scope import (
    DiffParseError,
    DiffScope,
    FileDiff,
    filter_repo_findings_by_diff,
    parse_unified_diff,
)
from agent_shell_guard.dockerfile_audit import audit_dockerfile, is_dockerfile_filename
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
from agent_shell_guard.meltdown_audit import (
    AgentTrace,
    MeltdownFinding,
    MeltdownReport,
    TraceStep,
    TranscriptAuditReport,
    audit_meltdown_trace,
    audit_transcript,
    load_meltdown_trace,
    parse_trace_payload,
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
from agent_shell_guard.verdict_axioms import derive_meltdown_axioms, derive_transcript_axioms

__version__ = "0.44.0"
__all__ = [
    "AUTHORITY_DIMENSIONS",
    "BUILTIN_AUTHORITY_ENVELOPES",
    "BUILTIN_STRICT_PROFILES",
    "CI_LINT_TEST_PROFILE",
    "DEFAULT_DEV_READONLY_PROFILE",
    "GIT_READONLY_PROFILE",
    "OPS_INSPECT_PROFILE",
    "REPO_SURFACES",
    "AgentTrace",
    "AuthorityAuditResult",
    "AuthorityEnvelope",
    "CommandAllowSpec",
    "Decision",
    "DiffParseError",
    "DiffScope",
    "ExplainTrace",
    "FileDiff",
    "Finding",
    "GuardPolicy",
    "GuardResult",
    "MeltdownFinding",
    "MeltdownReport",
    "RepoFinding",
    "RepoScanResult",
    "Severity",
    "StrictAllowlistProfile",
    "TraceStep",
    "TrajectoryAuthorityReport",
    "TranscriptAuditReport",
    "__version__",
    "audit_cargo_config",
    "audit_cmake_config",
    "audit_command_authority",
    "audit_devcontainer_config",
    "audit_dockerfile",
    "audit_html_comment_injections",
    "audit_html_comment_injections_located",
    "audit_js_build_config",
    "audit_jvm_build_config",
    "audit_mcp_call_authority",
    "audit_meltdown_trace",
    "audit_mise_config",
    "audit_precommit_config",
    "audit_trajectory_authority",
    "audit_transcript",
    "build_mcp_lockfile",
    "canonical_tool_digest",
    "classify_command_authorities",
    "derive_meltdown_axioms",
    "derive_transcript_axioms",
    "discover_policy_path",
    "evaluate_command",
    "evaluate_dual_tier",
    "evaluate_hook_payload",
    "explain_command",
    "filter_repo_findings_by_diff",
    "format_explain_text",
    "inspect_and_normalize_command",
    "is_dockerfile_filename",
    "load_meltdown_trace",
    "load_policy",
    "parse_trace_payload",
    "parse_unified_diff",
    "render_shim",
    "scan_mcp_file",
    "scan_mcp_tools",
    "scan_repo",
    "scan_skill_path",
    "write_shim",
]
