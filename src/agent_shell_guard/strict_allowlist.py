"""Tier-2 fail-closed strict allowlist kernel (`fast judge` + `proved allowlist`).

Inspired by dual-tier formal verification: Tier-1 runs deterministic denylist rules,
while Tier-2 rejects every command not explicitly proven safe by an allowlist profile.
Zero external dependencies; deterministic sub-millisecond evaluation.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

from agent_shell_guard.models import Decision, Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.parser_budget import MAX_PARSE_DEPTH, check_command_budget
from agent_shell_guard.rules_lolbin_wipe import _SENSITIVE_ARG_RE, check_bypass_and_lolbin_rules
from agent_shell_guard.tokenizer import parse_command_with_budget
from agent_shell_guard.unicode_guard import inspect_and_normalize_command

__all__ = [
    "BUILTIN_STRICT_PROFILES",
    "CommandAllowSpec",
    "DEFAULT_DEV_READONLY_PROFILE",
    "StrictAllowlistProfile",
    "check_bypass_and_lolbin_rules",
    "check_proved_allowlist",
    "evaluate_dual_tier",
]

_SUBSHELL_RE = re.compile(r"(?:\$\(|`|\<\(|\>\()")
_VAR_EXPANSION_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]*\}|[0-9@*#?$!-])")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


@dataclass(frozen=True)
class CommandAllowSpec:
    """Declarative allowlist entry for a single executable in Tier-2 strict mode."""

    executable: str
    allowed_subcommands: frozenset[str] | None = None
    denied_flags: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class StrictAllowlistProfile:
    """Zero-heuristic fail-closed allowlist policy (Tier-2 `proved` kernel)."""

    name: str
    specs: dict[str, CommandAllowSpec]
    allowed_separators: frozenset[str] = frozenset({"", "&&", "|"})
    allow_redirections: bool = False
    allow_subshells: bool = False
    allow_var_expansion: bool = False
    block_sensitive_paths: bool = True


DEFAULT_DEV_READONLY_PROFILE = StrictAllowlistProfile(
    name="dev-readonly-ci",
    specs={
        "git": CommandAllowSpec(
            executable="git",
            allowed_subcommands=frozenset({"status", "diff", "log", "show", "rev-parse", "branch"}),
            denied_flags=frozenset(
                {
                    "-c",
                    "-C",
                    "-d",
                    "-D",
                    "-f",
                    "-m",
                    "-M",
                    "--config-env",
                    "--upload-pack",
                    "--receive-pack",
                    "--exec-path",
                    "--git-dir",
                    "--work-tree",
                    "--output",
                    "--ext-diff",
                    "--textconv",
                    "--delete",
                    "--force",
                    "--move",
                    "--copy",
                    "--set-upstream-to",
                    "--unset-upstream",
                }
            ),
        ),
        "pytest": CommandAllowSpec(
            executable="pytest",
            denied_flags=frozenset({"-o", "-p", "--override-ini", "--confcutdir", "--basetemp"}),
        ),
        "ruff": CommandAllowSpec(
            executable="ruff",
            allowed_subcommands=frozenset({"check", "format", "version"}),
            denied_flags=frozenset({"--fix", "--unsafe-fixes"}),
        ),
        "ls": CommandAllowSpec(executable="ls"),
        "wc": CommandAllowSpec(executable="wc"),
        "head": CommandAllowSpec(executable="head"),
        "tail": CommandAllowSpec(executable="tail"),
    },
)

BUILTIN_STRICT_PROFILES: dict[str, StrictAllowlistProfile] = {
    DEFAULT_DEV_READONLY_PROFILE.name: DEFAULT_DEV_READONLY_PROFILE,
}


def _match_denied_flag(arg: str, denied_flags: frozenset[str]) -> str | None:
    """Return the matched denied flag, covering `=val`, attached `-cfoo`, and bundled `-fD`."""
    if not arg.startswith("-") or arg == "-":
        return None
    flag_head = arg.split("=", 1)[0]
    if flag_head in denied_flags:
        return flag_head
    if not arg.startswith("--"):
        body = arg[1:]
        for df in denied_flags:
            if len(df) == 2 and df.startswith("-") and not df.startswith("--"):
                ch = df[1]
                if arg.startswith(df) or ch in body:
                    return df
    return None


def check_proved_allowlist(cmd: str, profile: StrictAllowlistProfile) -> list[Finding]:
    """Fail-closed Tier-2 verification: reject anything not explicitly proven allowed."""
    findings: list[Finding] = []
    if not cmd.strip():
        return findings

    budget_hit = check_command_budget(cmd)
    if budget_hit is not None:
        return [budget_hit]

    if "\n" in cmd or "\r" in cmd:
        return [
            Finding(
                "ASG-ALLOW-NEWLINE",
                Severity.CRITICAL,
                "allowlist",
                "Strict allowlist forbids multi-line / newline-delimited commands.",
                cmd[:120],
                "Submit a single-line command in strict allowlist mode.",
            )
        ]

    uni_findings, cleaned = inspect_and_normalize_command(cmd)
    if uni_findings or (cleaned and cleaned != cmd):
        return [
            Finding(
                "ASG-ALLOW-UNI",
                Severity.CRITICAL,
                "allowlist",
                "Strict allowlist rejected command with non-canonical/invisible Unicode.",
                cmd[:120],
                "Use plain ASCII commands in strict allowlist mode.",
            )
        ]

    if not profile.allow_subshells and _SUBSHELL_RE.search(cmd):
        findings.append(
            Finding(
                "ASG-ALLOW-SUBSHELL",
                Severity.CRITICAL,
                "allowlist",
                "Strict allowlist forbids command/process substitution.",
                cmd[:120],
                "Eliminate `$(...)`, backticks, and `<(...)` in allowlist mode.",
            )
        )

    if not profile.allow_var_expansion and _VAR_EXPANSION_RE.search(cmd):
        findings.append(
            Finding(
                "ASG-ALLOW-VAR",
                Severity.CRITICAL,
                "allowlist",
                "Strict allowlist forbids shell variable expansion (`$VAR` / `${VAR}`).",
                cmd[:120],
                "Pass literal paths and arguments in strict allowlist mode.",
            )
        )

    if not profile.allow_redirections and (">" in cmd or "<" in cmd or "|&" in cmd):
        findings.append(
            Finding(
                "ASG-ALLOW-REDIR",
                Severity.CRITICAL,
                "allowlist",
                "Strict allowlist forbids shell I/O redirections (`<`, `>`, `>>`, `<<<`, `|&`).",
                cmd[:120],
                "Remove all I/O redirection operators in allowlist mode.",
            )
        )

    segments, inline_files, budget_reasons = parse_command_with_budget(cmd, max_depth=MAX_PARSE_DEPTH)
    if budget_reasons or inline_files:
        findings.append(
            Finding(
                "ASG-ALLOW-PARSE",
                Severity.CRITICAL,
                "allowlist",
                f"Strict allowlist rejected complex payload ({budget_reasons or list(inline_files)}).",
                cmd[:120],
                "Use flat, non-heredoc commands in strict allowlist mode.",
            )
        )
        return findings

    if not segments:
        findings.append(
            Finding(
                "ASG-ALLOW-EMPTY",
                Severity.HIGH,
                "allowlist",
                "Strict allowlist could not parse any executable segment (fail-closed).",
                cmd[:120],
                "Provide an explicit allowlisted command.",
            )
        )
        return findings

    for seg in segments:
        if seg.is_subshell and not profile.allow_subshells:
            findings.append(
                Finding(
                    "ASG-ALLOW-SUBSHELL",
                    Severity.CRITICAL,
                    "allowlist",
                    "Strict allowlist rejected nested subshell segment.",
                    seg.raw[:120],
                    "Remove subshell nesting.",
                )
            )
            continue

        if seg.prev_sep and seg.prev_sep not in profile.allowed_separators:
            findings.append(
                Finding(
                    "ASG-ALLOW-SEP",
                    Severity.HIGH,
                    "allowlist",
                    f"Separator `{seg.prev_sep}` is not permitted by allowlist profile `{profile.name}`.",
                    seg.raw[:120],
                    f"Allowed separators: {sorted(profile.allowed_separators)}.",
                )
            )

        exe = os.path.basename(seg.executable).lower()
        first_tok = seg.tokens[0] if seg.tokens else ""
        if not first_tok or _ENV_ASSIGN_RE.match(first_tok) or os.path.basename(first_tok).lower() != exe:
            findings.append(
                Finding(
                    "ASG-ALLOW-WRAPPER",
                    Severity.CRITICAL,
                    "allowlist",
                    f"Strict allowlist forbids wrapper or env-var prefix (`{first_tok or '<empty>'}`).",
                    seg.raw[:120],
                    "Invoke allowlisted executable directly without wrappers or inline `VAR=val` prefixes.",
                )
            )
            continue

        spec = profile.specs.get(exe)
        if spec is None:
            findings.append(
                Finding(
                    "ASG-ALLOW-EXE",
                    Severity.CRITICAL,
                    "allowlist",
                    f"Executable `{exe or seg.executable}` is not in allowlist profile `{profile.name}`.",
                    seg.raw[:120],
                    f"Permitted executables: {sorted(profile.specs.keys())}.",
                )
            )
            continue

        for arg in seg.args:
            matched_flag = _match_denied_flag(arg, spec.denied_flags)
            if matched_flag is not None:
                findings.append(
                    Finding(
                        "ASG-ALLOW-FLAG",
                        Severity.CRITICAL,
                        "allowlist",
                        f"Flag `{matched_flag}` is forbidden for `{exe}` in profile `{profile.name}`.",
                        seg.raw[:120],
                        "Remove disallowed flag.",
                    )
                )
            if profile.block_sensitive_paths and _SENSITIVE_ARG_RE.search(arg):
                findings.append(
                    Finding(
                        "ASG-ALLOW-PATH",
                        Severity.CRITICAL,
                        "allowlist",
                        f"Argument `{arg}` references a protected secret/system path.",
                        seg.raw[:120],
                        "Never access credential or system auth paths.",
                    )
                )

        if spec.allowed_subcommands is not None:
            subcmd = seg.args[0] if seg.args else ""
            if subcmd not in spec.allowed_subcommands:
                findings.append(
                    Finding(
                        "ASG-ALLOW-SUBCMD",
                        Severity.CRITICAL,
                        "allowlist",
                        f"Subcommand `{subcmd or '<none>'}` for `{exe}` must be arg[0] and allowed.",
                        seg.raw[:120],
                        f"Allowed subcommands for `{exe}`: {sorted(spec.allowed_subcommands)}.",
                    )
                )

    return findings


def evaluate_dual_tier(
    cmd: str,
    *,
    policy: GuardPolicy | None = None,
    allowlist_profile: StrictAllowlistProfile | str | None = None,
) -> tuple[GuardResult, dict[str, Any]]:
    """Run Tier-1 fast judge (`evaluate_command`), then optional Tier-2 strict allowlist."""
    from agent_shell_guard.engine import evaluate_command

    t1 = evaluate_command(cmd, policy=policy)
    if t1.blocked:
        return t1, {"tier": "tier1_judge", "blocked_by": "denylist"}

    if allowlist_profile is None:
        return t1, {"tier": "tier1_judge", "blocked_by": None}

    if isinstance(allowlist_profile, str):
        prof = BUILTIN_STRICT_PROFILES.get(allowlist_profile)
        if prof is None:
            raise ValueError(f"Unknown strict allowlist profile: {allowlist_profile!r}")
    else:
        prof = allowlist_profile

    t2_findings = check_proved_allowlist(cmd, prof)
    if t2_findings:
        combined = tuple(t1.findings) + tuple(t2_findings)
        return (
            GuardResult(command=cmd, decision=Decision.DENY, findings=combined),
            {"tier": "tier2_proved_allowlist", "blocked_by": prof.name},
        )
    return t1, {"tier": "tier2_proved_allowlist", "blocked_by": None}
