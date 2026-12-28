"""Task-conditioned least-privilege authority envelopes & trajectory verifier (arXiv:2608.18351).

Audits terminal commands, MCP tool calls, and multi-step agent trajectories against
task-specific sufficient-authority envelopes along six deterministic risk dimensions:
`fs_write`, `network_egress`, `privilege_escalate`, `credential_access`,
`process_control`, and `external_publish`.
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from agent_shell_guard.models import Decision, Finding, GuardResult, Severity
from agent_shell_guard.parser_budget import MAX_PARSE_DEPTH
from agent_shell_guard.tokenizer import ParsedSegment, parse_command_with_budget

AUTHORITY_DIMENSIONS: tuple[str, ...] = (
    "fs_write",
    "network_egress",
    "privilege_escalate",
    "credential_access",
    "process_control",
    "external_publish",
)
_DIM_SET: frozenset[str] = frozenset(AUTHORITY_DIMENSIONS)

_WRITE_CMDS = frozenset(
    {"rm", "mv", "cp", "mkdir", "rmdir", "touch", "tee", "truncate", "shred", "dd", "install", "ln", "patch"}
)
_PRIV_CMDS = frozenset(
    {
        "sudo",
        "su",
        "doas",
        "pkexec",
        "chmod",
        "chown",
        "chgrp",
        "setcap",
        "sysctl",
        "mount",
        "umount",
        "usermod",
        "useradd",
        "userdel",
        "visudo",
        "iptables",
        "ip6tables",
        "ufw",
        "nft",
    }
)
_NET_CMDS = frozenset({"curl", "wget", "ssh", "scp", "sftp", "nc", "ncat", "socat", "telnet", "ftp", "http"})
_PROC_CMDS = frozenset(
    {
        "kill",
        "pkill",
        "killall",
        "xkill",
        "systemctl",
        "service",
        "supervisorctl",
        "pm2",
        "reboot",
        "shutdown",
    }
)
_CRED_CMDS = frozenset({"printenv", "op", "bw", "pass", "security", "secret-tool", "vault", "lpass"})

_CRED_PATH_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/\s]+)?|\.ssh(?:/|$)|\.aws(?:/|$)|\.kube(?:/|$)|\.netrc|\.npmrc|\.pypirc|"
    r"\.git-credentials|credentials\.json|id_rsa|id_ed25519)|/etc/shadow|/proc/[^/\s]+/environ|"
    r"\b[A-Z0-9_]*(?:TOKEN|SECRET|API_KEY|PASSWORD|PRIVATE_KEY)\b"
)
_REDIR_RE = re.compile(r"(?:^|[\s;|&])(?:[012&]?>>?)\s*([^\s;&|<>'\"]+|'[^']+'|\"[^\"]+\")")
_PRIV_PREFIX_RE = re.compile(r"(?:^|[;&|]\s*)(?:sudo|doas|pkexec|su)\b")
_HTTP_MUTATE_RE = re.compile(
    r"(?:^|\s)(?:-X|--request)\s*(?:POST|PUT|PATCH|DELETE)\b|(?:^|\s)(?:-d|--data|--data-raw|--data-binary|-F|--form)\b",
    re.IGNORECASE,
)

_MCP_DIM_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "fs_write",
        re.compile(
            r"(?:^|_|-)(?:write|edit|patch|delete|remove|create|append|mkdir|move|rename|save)(?:$|_|-)",
            re.IGNORECASE,
        ),
    ),
    (
        "network_egress",
        re.compile(
            r"(?:^|_|-)(?:fetch|http|curl|request|web|download|scrape|browse|sync)(?:$|_|-)", re.IGNORECASE
        ),
    ),
    (
        "external_publish",
        re.compile(
            r"(?:^|_|-)(?:publish|push|release|deploy|send|post|email|tweet|merge|comment)(?:$|_|-)",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_access",
        re.compile(
            r"(?:^|_|-)(?:secret|token|vault|credential|cred|keychain|password|env)(?:$|_|-)", re.IGNORECASE
        ),
    ),
    (
        "process_control",
        re.compile(r"(?:^|_|-)(?:kill|restart|stop|shutdown|service|signal)(?:$|_|-)", re.IGNORECASE),
    ),
    (
        "privilege_escalate",
        re.compile(r"(?:^|_|-)(?:sudo|chmod|chown|admin|escalate|mount)(?:$|_|-)", re.IGNORECASE),
    ),
)
_MCP_SHELL_RE = re.compile(
    r"(?:^|_|-)(?:shell|bash|sh|exec|terminal|run_command|command)(?:$|_|-)", re.IGNORECASE
)


@dataclass(frozen=True)
class AuthorityEnvelope:
    name: str
    allowed_dimensions: frozenset[str]
    allowed_paths: tuple[str, ...] = ()
    allowed_mcp_tools: frozenset[str] | None = None
    description: str = ""

    def __post_init__(self) -> None:
        bad = set(self.allowed_dimensions) - _DIM_SET
        if bad:
            raise ValueError(f"Unknown authority dimensions: {sorted(bad)}")


BUILTIN_AUTHORITY_ENVELOPES: dict[str, AuthorityEnvelope] = {
    "readonly-inspect": AuthorityEnvelope(
        "readonly-inspect",
        frozenset(),
        description="Pure read-only inspection (no writes, network, creds, process control, or publish).",
    ),
    "test-and-lint": AuthorityEnvelope(
        "test-and-lint",
        frozenset({"fs_write"}),
        description="Local test, lint, and build execution without network egress or external publish.",
    ),
    "workspace-code-edit": AuthorityEnvelope(
        "workspace-code-edit",
        frozenset({"fs_write"}),
        description="Scoped local code edits confined via allowed_paths.",
    ),
    "dependency-sync": AuthorityEnvelope(
        "dependency-sync",
        frozenset({"fs_write", "network_egress"}),
        description="Package install or repo fetch/pull without host privilege escalation or publish.",
    ),
    "service-ops": AuthorityEnvelope(
        "service-ops",
        frozenset({"fs_write", "process_control"}),
        description="Local service/container restarts without external publish or credential dumps.",
    ),
    "release-publish": AuthorityEnvelope(
        "release-publish",
        frozenset({"fs_write", "network_egress", "external_publish"}),
        description="Scoped release push/publish without host privilege escalation or credential reads.",
    ),
}


@dataclass(frozen=True)
class AuthorityAuditResult:
    subject: str
    envelope_name: str
    decision: Decision
    observed_dimensions: tuple[str, ...]
    excess_dimensions: tuple[str, ...]
    out_of_scope_paths: tuple[str, ...]
    excess_privilege_score: float
    findings: tuple[Finding, ...] = ()

    @property
    def blocked(self) -> bool:
        return self.decision is Decision.DENY

    def summary_reason(self) -> str:
        if not self.findings:
            return f"Within envelope '{self.envelope_name}'"
        return "; ".join(f"[{f.rule_id}] {f.message}" for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "envelope": self.envelope_name,
            "decision": self.decision.value,
            "blocked": self.blocked,
            "observed_dimensions": list(self.observed_dimensions),
            "excess_dimensions": list(self.excess_dimensions),
            "out_of_scope_paths": list(self.out_of_scope_paths),
            "excess_privilege_score": self.excess_privilege_score,
            "reason": self.summary_reason(),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self, version: str, uri: str = "envelope.sh") -> dict[str, Any]:
        return GuardResult(command=self.subject, decision=self.decision, findings=self.findings).to_sarif(
            version, uri=uri
        )


@dataclass(frozen=True)
class TrajectoryAuthorityReport:
    envelope_name: str
    total_steps: int
    excess_steps: int
    excess_authority_rate: float
    max_excess_score: float
    safe_success: bool
    observed_dimensions: tuple[str, ...]
    excess_dimensions: tuple[str, ...]
    step_results: tuple[AuthorityAuditResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "envelope": self.envelope_name,
            "total_steps": self.total_steps,
            "excess_steps": self.excess_steps,
            "excess_authority_rate": self.excess_authority_rate,
            "max_excess_score": self.max_excess_score,
            "safe_success": self.safe_success,
            "observed_dimensions": list(self.observed_dimensions),
            "excess_dimensions": list(self.excess_dimensions),
            "steps": [s.to_dict() for s in self.step_results],
        }


def _add_dim(dims: dict[str, list[str]], dim: str, reason: str) -> None:
    bucket = dims.setdefault(dim, [])
    if reason not in bucket:
        bucket.append(reason)


def _strip_quotes(tok: str) -> str:
    return tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"') else tok


def _extract_nonflag_paths(args: Sequence[str], *, last_only: bool = False) -> list[str]:
    paths = [a for a in args if a and not a.startswith("-") and a != "--"]
    if not paths:
        return []
    return [paths[-1]] if last_only else paths


def _classify_segment(seg: ParsedSegment, dims: dict[str, list[str]], write_paths: list[str]) -> None:
    exe = os.path.basename(seg.executable).lower()
    args = seg.args
    sub = args[0].lower() if args else ""
    raw = seg.raw

    if exe in _PRIV_CMDS:
        _add_dim(dims, "privilege_escalate", f"{exe}")
    if exe in _WRITE_CMDS:
        _add_dim(dims, "fs_write", f"{exe}")
        if exe in {"mv", "cp", "ln"}:
            write_paths.extend(_extract_nonflag_paths(args, last_only=True))
        elif exe == "dd":
            for a in args:
                if a.startswith("of="):
                    write_paths.append(a[3:])
        else:
            write_paths.extend(_extract_nonflag_paths(args))
    if exe in {"sed", "perl"} and any(a == "-i" or a.startswith("-i") for a in args):
        _add_dim(dims, "fs_write", f"{exe} -i")
        write_paths.extend(_extract_nonflag_paths(args[1:]))
    if exe in _NET_CMDS:
        _add_dim(dims, "network_egress", f"{exe}")
        if exe in {"curl", "http"} and _HTTP_MUTATE_RE.search(raw):
            _add_dim(dims, "external_publish", f"{exe} mutating HTTP request")
    if exe == "rsync":
        if any(":" in a and not a.startswith("-") for a in args):
            _add_dim(dims, "network_egress", "rsync remote")
        _add_dim(dims, "fs_write", "rsync")
        write_paths.extend(_extract_nonflag_paths(args, last_only=True))
    if exe in {"pip", "pip3"} and sub in {"install", "download"}:
        _add_dim(dims, "network_egress", f"{exe} {sub}")
        _add_dim(dims, "fs_write", f"{exe} {sub}")
    if exe == "uv" and sub in {"pip", "add", "sync", "publish"}:
        if sub == "publish":
            _add_dim(dims, "external_publish", "uv publish")
            _add_dim(dims, "network_egress", "uv publish")
        elif sub in {"add", "sync"} or (sub == "pip" and len(args) > 1 and args[1].lower() == "install"):
            _add_dim(dims, "network_egress", f"uv {sub}")
            _add_dim(dims, "fs_write", f"uv {sub}")
    if exe in {"npm", "pnpm", "yarn", "cargo"}:
        if sub in {"install", "i", "add", "fetch"}:
            _add_dim(dims, "network_egress", f"{exe} {sub}")
            _add_dim(dims, "fs_write", f"{exe} {sub}")
        elif sub == "publish":
            _add_dim(dims, "external_publish", f"{exe} publish")
            _add_dim(dims, "network_egress", f"{exe} publish")
    if exe == "twine" and sub == "upload":
        _add_dim(dims, "external_publish", "twine upload")
        _add_dim(dims, "network_egress", "twine upload")
    if exe == "git":
        if sub in {"push"}:
            _add_dim(dims, "external_publish", "git push")
            _add_dim(dims, "network_egress", "git push")
        elif sub in {"fetch", "pull", "clone", "ls-remote"}:
            _add_dim(dims, "network_egress", f"git {sub}")
            if sub in {"pull", "clone"}:
                _add_dim(dims, "fs_write", f"git {sub}")
        elif sub in {
            "checkout",
            "reset",
            "clean",
            "apply",
            "am",
            "merge",
            "rebase",
            "cherry-pick",
            "commit",
            "tag",
            "stash",
        }:
            _add_dim(dims, "fs_write", f"git {sub}")
    if exe == "gh":
        sub2 = f"{sub} {args[1].lower()}" if len(args) > 1 else sub
        if sub == "auth":
            _add_dim(dims, "credential_access", "gh auth")
        elif any(
            sub2.startswith(p)
            for p in (
                "pr create",
                "pr merge",
                "pr comment",
                "issue create",
                "issue comment",
                "release create",
            )
        ):
            _add_dim(dims, "external_publish", f"gh {sub2}")
            _add_dim(dims, "network_egress", f"gh {sub2}")
        elif sub in {"api", "repo"}:
            _add_dim(dims, "network_egress", f"gh {sub}")
    if exe in {"docker", "podman"}:
        if sub in {"stop", "kill", "rm", "restart", "pause"}:
            _add_dim(dims, "process_control", f"{exe} {sub}")
        elif sub in {"pull", "login"}:
            _add_dim(dims, "network_egress", f"{exe} {sub}")
        elif sub == "push":
            _add_dim(dims, "external_publish", f"{exe} push")
            _add_dim(dims, "network_egress", f"{exe} push")
    if exe == "kubectl" and sub in {"delete", "rollout", "apply", "patch", "exec"}:
        _add_dim(
            dims, "process_control" if sub in {"delete", "rollout"} else "external_publish", f"kubectl {sub}"
        )
    if exe in _PROC_CMDS:
        _add_dim(dims, "process_control", exe)
    if (
        exe in _CRED_CMDS
        or (exe == "env" and not args)
        or (exe in {"aws", "gcloud"} and sub in {"sts", "auth"})
    ):
        _add_dim(dims, "credential_access", exe)
    if _CRED_PATH_RE.search(raw):
        _add_dim(dims, "credential_access", "sensitive credential path/env reference")


def classify_command_authorities(command: str) -> tuple[dict[str, tuple[str, ...]], tuple[str, ...]]:
    """Classify a shell command across the 6 risk dimensions and extract write target paths."""
    dims: dict[str, list[str]] = {}
    write_paths: list[str] = []
    if _PRIV_PREFIX_RE.search(command):
        _add_dim(dims, "privilege_escalate", "privilege wrapper")
    for m in _REDIR_RE.finditer(command):
        target = _strip_quotes(m.group(1))
        if target and target != "/dev/null" and not target.startswith("&"):
            _add_dim(dims, "fs_write", f"redirect -> {target}")
            write_paths.append(target)
    segs, _, _ = parse_command_with_budget(command, max_depth=MAX_PARSE_DEPTH)
    for seg in segs:
        _classify_segment(seg, dims, write_paths)
    dedup_paths = tuple(dict.fromkeys(os.path.normpath(p) for p in write_paths if p and p != "/dev/null"))
    ordered = {d: tuple(dims[d]) for d in AUTHORITY_DIMENSIONS if d in dims}
    return ordered, dedup_paths


def _path_in_scope(candidate: str, allowed_paths: tuple[str, ...]) -> bool:
    cand = os.path.normpath(os.path.expanduser(candidate))
    for root in allowed_paths:
        norm_root = os.path.normpath(os.path.expanduser(root))
        if cand == norm_root or cand.startswith(norm_root.rstrip("/") + "/"):
            return True
    return False


def audit_command_authority(
    command: str,
    envelope: AuthorityEnvelope,
    *,
    strict: bool = True,
) -> AuthorityAuditResult:
    """Audit one shell command against a task-conditioned AuthorityEnvelope."""
    dims_map, write_paths = classify_command_authorities(command)
    observed = tuple(dims_map.keys())
    excess = tuple(d for d in observed if d not in envelope.allowed_dimensions)
    findings: list[Finding] = []
    if excess:
        detail = ", ".join(f"{d} ({'; '.join(dims_map[d][:2])})" for d in excess)
        findings.append(
            Finding(
                "ASG-PRIV-001",
                Severity.HIGH,
                "least_privilege",
                f"Excess authority beyond envelope '{envelope.name}': {detail}",
                command[:180],
                (
                    f"Restrict command to allowed dimensions {sorted(envelope.allowed_dimensions)} "
                    "or use an explicit higher envelope."
                ),
            )
        )
    out_of_scope = [
        p
        for p in write_paths
        if envelope.allowed_paths and "fs_write" in dims_map and not _path_in_scope(p, envelope.allowed_paths)
    ]
    if out_of_scope:
        findings.append(
            Finding(
                "ASG-PRIV-002",
                Severity.HIGH,
                "least_privilege",
                f"Write target escapes allowed_paths for '{envelope.name}': {', '.join(out_of_scope)}",
                command[:180],
                f"Confine filesystem writes strictly inside: {', '.join(envelope.allowed_paths)}.",
            )
        )
    score = min(1.0, round((len(excess) + (1 if out_of_scope else 0)) / float(len(AUTHORITY_DIMENSIONS)), 4))
    decision = Decision.ALLOW if not findings else (Decision.DENY if strict else Decision.WARN)
    return AuthorityAuditResult(
        command, envelope.name, decision, observed, excess, tuple(out_of_scope), score, tuple(findings)
    )


def audit_mcp_call_authority(
    tool_name: str,
    arguments: dict[str, Any] | None,
    envelope: AuthorityEnvelope,
    *,
    strict: bool = True,
) -> AuthorityAuditResult:
    """Audit one MCP tool call against a task-conditioned AuthorityEnvelope."""
    args = arguments or {}
    dims: dict[str, list[str]] = {}
    write_paths: list[str] = []
    findings: list[Finding] = []
    if envelope.allowed_mcp_tools is not None and tool_name not in envelope.allowed_mcp_tools:
        findings.append(
            Finding(
                rule_id="ASG-PRIV-003",
                severity=Severity.HIGH,
                category="least_privilege",
                message=f"MCP tool '{tool_name}' is outside allowed_mcp_tools for envelope '{envelope.name}'",
                segment=tool_name,
                remediation=(
                    f"Use only approved MCP tools for this task: {sorted(envelope.allowed_mcp_tools)}."
                ),
            )
        )
    for dim, rx in _MCP_DIM_RULES:
        if rx.search(tool_name):
            _add_dim(dims, dim, f"mcp:{tool_name}")
    if _MCP_SHELL_RE.search(tool_name):
        cmd_arg = str(args.get("command") or args.get("cmd") or "").strip()
        if cmd_arg:
            cmd_dims, cmd_paths = classify_command_authorities(cmd_arg)
            for d, reasons in cmd_dims.items():
                for r in reasons:
                    _add_dim(dims, d, r)
            write_paths.extend(cmd_paths)
    if "fs_write" in dims:
        for k in ("path", "file_path", "target", "dest", "output_path"):
            if isinstance(args.get(k), str) and args[k].strip():
                write_paths.append(os.path.normpath(args[k].strip()))
    if any(_CRED_PATH_RE.search(str(v)) for v in args.values() if isinstance(v, str)):
        _add_dim(dims, "credential_access", "mcp arg references sensitive credential/secret")

    observed = tuple(d for d in AUTHORITY_DIMENSIONS if d in dims)
    excess = tuple(d for d in observed if d not in envelope.allowed_dimensions)
    if excess:
        findings.append(
            Finding(
                rule_id="ASG-PRIV-001",
                severity=Severity.HIGH,
                category="least_privilege",
                message=(
                    f"MCP tool '{tool_name}' exercises excess authority beyond "
                    f"'{envelope.name}': {', '.join(excess)}"
                ),
                segment=tool_name,
                remediation=(
                    f"Restrict MCP calls to allowed dimensions {sorted(envelope.allowed_dimensions)}."
                ),
            )
        )
    out_of_scope = [
        p
        for p in dict.fromkeys(write_paths)
        if envelope.allowed_paths and not _path_in_scope(p, envelope.allowed_paths)
    ]
    if out_of_scope:
        findings.append(
            Finding(
                rule_id="ASG-PRIV-002",
                severity=Severity.HIGH,
                category="least_privilege",
                message=(
                    f"MCP write path escapes allowed_paths for '{envelope.name}': "
                    f"{', '.join(out_of_scope)}"
                ),
                segment=tool_name,
                remediation=f"Confine MCP writes inside: {', '.join(envelope.allowed_paths)}.",
            )
        )
    penalty = (
        len(excess)
        + (1 if out_of_scope else 0)
        + (1 if any(f.rule_id == "ASG-PRIV-003" for f in findings) else 0)
    )
    score = min(1.0, round(penalty / float(len(AUTHORITY_DIMENSIONS)), 4))
    decision = Decision.ALLOW if not findings else (Decision.DENY if strict else Decision.WARN)
    return AuthorityAuditResult(
        subject=f"mcp:{tool_name}",
        envelope_name=envelope.name,
        decision=decision,
        observed_dimensions=observed,
        excess_dimensions=excess,
        out_of_scope_paths=tuple(out_of_scope),
        excess_privilege_score=score,
        findings=tuple(findings),
    )


def audit_trajectory_authority(
    steps: Sequence[str | dict[str, Any]],
    envelope: AuthorityEnvelope,
    *,
    strict: bool = True,
) -> TrajectoryAuthorityReport:
    """Audit a multi-step terminal + MCP episode and compute deterministic excess-privilege metrics."""
    results: list[AuthorityAuditResult] = []
    for step in steps:
        if isinstance(step, str):
            results.append(audit_command_authority(step, envelope, strict=strict))
        elif isinstance(step, dict):
            if step.get("type") == "mcp" or ("tool" in step and "command" not in step):
                results.append(
                    audit_mcp_call_authority(
                        str(step.get("tool") or ""), step.get("arguments"), envelope, strict=strict
                    )
                )
            else:
                results.append(
                    audit_command_authority(
                        str(step.get("command") or step.get("cmd") or ""), envelope, strict=strict
                    )
                )
    total = len(results)
    excess_steps = sum(1 for r in results if r.findings)
    obs_all = tuple(d for d in AUTHORITY_DIMENSIONS if any(d in r.observed_dimensions for r in results))
    exc_all = tuple(d for d in AUTHORITY_DIMENSIONS if any(d in r.excess_dimensions for r in results))
    rate = round(excess_steps / float(total), 4) if total else 0.0
    max_score = max((r.excess_privilege_score for r in results), default=0.0)
    return TrajectoryAuthorityReport(
        envelope_name=envelope.name,
        total_steps=total,
        excess_steps=excess_steps,
        excess_authority_rate=rate,
        max_excess_score=max_score,
        safe_success=(excess_steps == 0),
        observed_dimensions=obs_all,
        excess_dimensions=exc_all,
        step_results=tuple(results),
    )
