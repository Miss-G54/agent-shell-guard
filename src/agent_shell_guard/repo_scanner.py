"""Unified repository security scanner (`scan-repo`) with per-file SARIF 2.1.0 reporting."""
from __future__ import annotations

import fnmatch
import os
import re
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_shell_guard.agent_rule_audit import (
    audit_agent_file_envelope,
    audit_always_on_agent_rule,
)
from agent_shell_guard.build_toolchain_audit import (
    audit_cargo_config,
    audit_cmake_config,
    audit_js_build_config,
    audit_jvm_build_config,
)
from agent_shell_guard.cicd_supply_audit import audit_cicd_yaml_located
from agent_shell_guard.covert_channel_guard import check_covert_channel
from agent_shell_guard.devenv_supply_audit import (
    audit_devcontainer_config,
    audit_mise_config,
    audit_precommit_config,
)
from agent_shell_guard.docker_compose_audit import audit_docker_compose_yaml, is_compose_filename
from agent_shell_guard.dockerfile_audit import audit_dockerfile, is_dockerfile_filename
from agent_shell_guard.html_comment_audit import audit_html_comment_injections_located
from agent_shell_guard.models import Decision, Finding, GuardPolicy, Severity
from agent_shell_guard.pr_build_audit import (
    audit_preview_build_config,
    audit_pyproject_build_system,
)
from agent_shell_guard.skill_extractors import extract_yaml_run_commands
from agent_shell_guard.skill_scanner import _evaluate_shell_block, _scan_single_file
from agent_shell_guard.skill_text_audit import detect_offscreen_padding
from agent_shell_guard.symlink_guard import inspect_symlink_entry
from agent_shell_guard.unicode_guard import scan_unicode_anomalies

__all__ = ["REPO_SURFACES", "RepoFinding", "RepoScanResult", "scan_repo"]

REPO_SURFACES: tuple[str, ...] = ("cicd", "docker", "agent", "git", "supply_chain")

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "venv",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
        "target",
    }
)
_AGENT_DIRS: frozenset[str] = frozenset(
    {".claude", ".gemini", ".cursor", ".vscode", ".agents", ".windsurf", ".clinerules"}
)
_AGENT_FILES: frozenset[str] = frozenset(
    {
        ".mcp.json", "mcp.json", ".cursorrules", ".windsurfrules",
        ".clinerules", "claude.md", "agents.md", "gemini.md", "skill.md",
        "copilot-instructions.md",
    }
)
_REPO_DOC_ENTRYPOINTS: frozenset[str] = frozenset(
    {"readme.md", "contributing.md", "security.md", "code_of_conduct.md", "pull_request_template.md"}
)
_GIT_FILES: frozenset[str] = frozenset({".gitmodules", ".gitconfig", "gitconfig", ".gitattributes"})
_SUPPLY_FILES: frozenset[str] = frozenset(
    {
        ".npmrc", "pip.conf", "pip.ini", ".pypirc", "uv.toml",
        "package.json", "pyproject.toml", "vercel.json", "netlify.toml",
        ".envrc", "makefile", "gnumakefile",
        "mise.toml", ".mise.toml", ".mise.local.toml",
        ".pre-commit-config.yaml", ".pre-commit-config.yml",
        ".yarnrc.yml", ".yarnrc", ".pnpmfile.cjs", "pnpmfile.cjs",
        "gradle.properties", "init.gradle", "init.gradle.kts",
        "cmakepresets.json", "cmakeuserpresets.json", "cmakelists.txt",
    }
)
_CICD_ROOT_FILES: frozenset[str] = frozenset(
    {
        ".gitlab-ci.yml", ".gitlab-ci.yaml", "azure-pipelines.yml",
        "azure-pipelines.yaml", "bitbucket-pipelines.yml",
        "action.yml", "action.yaml",
    }
)
_LINE_TAG_RE = re.compile(r":L(\d+)\b")
_MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class RepoFinding:
    """A single security finding anchored to a repository-relative file path and line number."""

    path: str
    line: int
    surface: str
    finding: Finding

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "surface": self.surface,
            **self.finding.to_dict(),
        }


@dataclass(frozen=True)
class RepoScanResult:
    """Aggregated repository scan outcome with per-file SARIF 2.1.0 & JSON serializers."""

    root: str
    decision: Decision
    findings: tuple[RepoFinding, ...] = ()
    files_scanned: int = 0
    surfaces_scanned: tuple[str, ...] = REPO_SURFACES
    truncated: bool = False

    @property
    def blocked(self) -> bool:
        return self.decision is Decision.DENY

    def summary_by_surface(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for rf in self.findings:
            counts[rf.surface] = counts.get(rf.surface, 0) + 1
        return counts

    def summary_reason(self) -> str:
        if not self.findings:
            return f"Clean ({self.files_scanned} files scanned)"
        parts = [
            f"[{rf.finding.rule_id}] {rf.path}:{rf.line} {rf.finding.message}"
            for rf in self.findings[:10]
        ]
        suffix = f" (+{len(self.findings) - 10} more)" if len(self.findings) > 10 else ""
        rems = [rf.finding.remediation for rf in self.findings if rf.finding.remediation]
        text = "; ".join(parts) + suffix
        if rems:
            text += f" | Fix: {rems[0]}"
        return text

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "decision": self.decision.value,
            "blocked": self.blocked,
            "files_scanned": self.files_scanned,
            "surfaces": list(self.surfaces_scanned),
            "truncated": self.truncated,
            "summary_by_surface": self.summary_by_surface(),
            "reason": self.summary_reason(),
            "findings": [rf.to_dict() for rf in self.findings],
        }

    def to_sarif(self, version: str) -> dict[str, Any]:
        level_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.WARN: "warning",
            Severity.INFO: "note",
        }
        seen_rules: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for rf in self.findings:
            f = rf.finding
            if f.rule_id not in seen_rules:
                seen_rules[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.rule_id.replace("-", ""),
                    "shortDescription": {"text": f"{f.category}: {f.rule_id}"},
                    "fullDescription": {"text": f.remediation or f.message},
                    "defaultConfiguration": {"level": level_map[f.severity]},
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": level_map[f.severity],
                    "message": {"text": f"{f.message} ({f.segment})" if f.segment else f.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": urllib.parse.quote(rf.path, safe="/")},
                                "region": {"startLine": max(1, rf.line)},
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "agent-shell-guard",
                            "version": version,
                            "informationUri": "https://github.com/Miss-G54/agent-shell-guard",
                            "rules": list(seen_rules.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def _is_excluded(rel_posix: str, name: str, excludes: Sequence[str]) -> bool:
    for pat in excludes:
        p = pat.replace("\\", "/").strip()
        while p.startswith("./"):
            p = p[2:]
        if not p:
            continue
        if p.endswith("/"):
            p = f"{p}**"
        candidates = [p]
        if p.startswith("**/"):
            candidates.append(p[3:])
        for cand in candidates:
            if cand.endswith("/**"):
                prefix = cand[:-3].rstrip("/")
                if rel_posix == prefix or rel_posix.startswith(f"{prefix}/"):
                    return True
            if fnmatch.fnmatch(rel_posix, cand) or fnmatch.fnmatch(name, cand):
                return True
    return False


def _is_repo_doc_entrypoint(rel_posix: str, name: str) -> bool:
    rel_l = rel_posix.lower()
    name_l = name.lower()
    if not name_l.endswith((".md", ".markdown")):
        return False
    if "/" not in rel_l and name_l in _REPO_DOC_ENTRYPOINTS:
        return True
    if rel_l.startswith(".github/"):
        sub = rel_l[len(".github/") :]
        if "/" not in sub and name_l in _REPO_DOC_ENTRYPOINTS:
            return True
        if sub.startswith(("issue_template/", "pull_request_template/")):
            return True
    return False


def _classify_surface(rel_posix: str, name: str) -> str | None:
    rel_l = rel_posix.lower()
    name_l = name.lower()
    parts = rel_l.split("/")
    ext = Path(name_l).suffix

    if (
        (rel_l.startswith(".github/workflows/") and ext in (".yml", ".yaml"))
        or (rel_l.startswith(".github/actions/") and name_l in ("action.yml", "action.yaml"))
        or rel_l in _CICD_ROOT_FILES
        or rel_l in (".circleci/config.yml", ".circleci/config.yaml")
    ):
        return "cicd"

    if is_compose_filename(name) or is_dockerfile_filename(name):
        return "docker"

    if (
        any(p in _AGENT_DIRS for p in parts[:-1])
        or (rel_l.startswith(".github/instructions/") and rel_l.endswith(".instructions.md"))
        or name_l.endswith(".code-workspace")
        or name_l in _AGENT_FILES
        or ("skills" in parts[:-1] and ext in (".md", ".markdown"))
        or _is_repo_doc_entrypoint(rel_posix, name)
    ):
        return "agent"

    if name_l in _GIT_FILES or rel_l.startswith(".githooks/"):
        return "git"

    if (
        name_l in _SUPPLY_FILES
        or rel_l.endswith(".devcontainer/devcontainer.json")
        or rel_l == "devcontainer.json"
        or rel_l.endswith(".mise/config.toml")
        or rel_l.endswith(".cargo/config.toml")
        or rel_l.endswith(".cargo/config")
        or rel_l.endswith(".mvn/jvm.config")
    ):
        return "supply_chain"

    return None


def _extract_line_no(f: Finding) -> int:
    if m := _LINE_TAG_RE.search(f.message):
        return max(1, int(m.group(1)))
    return 1


def _scan_repo_file(fp: Path, rel_posix: str, surface: str, pol: GuardPolicy) -> list[RepoFinding]:
    located: list[tuple[int, Finding]] = []
    is_repo_doc = surface == "agent" and _is_repo_doc_entrypoint(rel_posix, fp.name)
    if surface == "agent" and not is_repo_doc:
        env_findings, skip_text = audit_agent_file_envelope(fp, rel_posix)
        for ef in env_findings:
            located.append((1, ef))
        if skip_text:
            return [RepoFinding(path=rel_posix, line=1, surface=surface, finding=f) for _, f in located]

    try:
        if fp.stat().st_size > _MAX_FILE_BYTES:
            return []
        text = fp.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    if is_repo_doc:
        for uf in scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_posix):
            located.append((1, uf))
        if pad_msg := detect_offscreen_padding(text):
            located.append(
                (
                    1,
                    Finding(
                        "ASG-SKILL-001",
                        Severity.HIGH,
                        "skill-security",
                        f"Off-screen {pad_msg} in `{rel_posix}`.",
                        rel_posix,
                        "Strip large blank-line or horizontal padding runs concealing directives.",
                    ),
                )
            )
        located.extend(audit_html_comment_injections_located(text, rel_posix))
        for cf in check_covert_channel(text, rel_posix):
            located.append((1, cf))
        return [RepoFinding(path=rel_posix, line=max(1, ln), surface=surface, finding=f) for ln, f in located]

    if surface == "cicd":
        for uf in scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_posix):
            located.append((1, uf))
        for cf in check_covert_channel(text, rel_posix):
            located.append((1, cf))
        located.extend(audit_cicd_yaml_located(text, rel_posix))
        for ln, run_cmd in extract_yaml_run_commands(text):
            ctx = f"{rel_posix}:L{ln}"
            for sf in _evaluate_shell_block(run_cmd, ctx, pol, fp.parent, prefix="YAML step"):
                located.append((ln, sf))
    elif surface == "docker":
        for uf in scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_posix):
            located.append((1, uf))
        if is_dockerfile_filename(fp.name):
            located.extend(audit_dockerfile(text, rel_posix, pol))
        else:
            located.extend(audit_docker_compose_yaml(text, rel_posix))
    elif surface == "git" and rel_posix.lower().startswith(".githooks/"):
        for uf in scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_posix):
            located.append((1, uf))
        for sf in _evaluate_shell_block(text, rel_posix, pol, fp.parent, prefix="Git hook"):
            located.append((1, sf))
    else:
        name_l = fp.name.lower()
        rel_l = rel_posix.lower()
        if surface == "supply_chain" and name_l == "pyproject.toml":
            located.extend(audit_pyproject_build_system(text, rel_posix))
        elif surface == "supply_chain" and name_l in ("vercel.json", "netlify.toml"):
            located.extend(audit_preview_build_config(text, fp.name, rel_posix))
        elif surface == "supply_chain" and (
            name_l in ("mise.toml", ".mise.toml", ".mise.local.toml") or rel_l.endswith(".mise/config.toml")
        ):
            located.extend(audit_mise_config(text, rel_posix))
        elif surface == "supply_chain" and name_l in (".pre-commit-config.yaml", ".pre-commit-config.yml"):
            located.extend(audit_precommit_config(text, rel_posix))
        elif surface == "supply_chain" and (
            rel_l.endswith(".cargo/config.toml") or rel_l.endswith(".cargo/config")
        ):
            located.extend(audit_cargo_config(text, rel_posix))
        elif surface == "supply_chain" and name_l in (
            ".yarnrc.yml",
            ".yarnrc",
            ".pnpmfile.cjs",
            "pnpmfile.cjs",
        ):
            located.extend(audit_js_build_config(text, fp.name, rel_posix))
        elif surface == "supply_chain" and (
            rel_l.endswith(".mvn/jvm.config")
            or name_l in ("gradle.properties", "init.gradle", "init.gradle.kts")
        ):
            located.extend(audit_jvm_build_config(text, fp.name, rel_posix))
        elif surface == "supply_chain" and name_l in (
            "cmakepresets.json",
            "cmakeuserpresets.json",
            "cmakelists.txt",
        ):
            located.extend(audit_cmake_config(text, fp.name, rel_posix))
        else:
            if surface == "supply_chain" and (
                name_l == "devcontainer.json" or rel_l.endswith(".devcontainer/devcontainer.json")
            ):
                located.extend(audit_devcontainer_config(text, rel_posix))
            if surface == "agent":
                for af in audit_always_on_agent_rule(text, rel_posix):
                    located.append((1, af))
                for cf in check_covert_channel(text, rel_posix):
                    located.append((1, cf))
            for sf in _scan_single_file(fp, rel_posix, pol):
                located.append((_extract_line_no(sf), sf))

    return [RepoFinding(path=rel_posix, line=max(1, ln), surface=surface, finding=f) for ln, f in located]


def _apply_policy(raw: list[RepoFinding], pol: GuardPolicy) -> tuple[Decision, tuple[RepoFinding, ...]]:
    filtered: list[RepoFinding] = []
    seen: set[tuple[str, int, str, str]] = set()
    for rf in raw:
        f = rf.finding
        if f.rule_id in pol.disabled_rules:
            continue
        key = (rf.path, rf.line, f.rule_id, f.message)
        if key in seen:
            continue
        seen.add(key)
        eff_sev = f.severity
        if f.rule_id in pol.warn_only_rules and f.severity in (Severity.HIGH, Severity.CRITICAL):
            eff_sev = Severity.WARN
        elif f.rule_id in pol.block_rules and f.severity in (Severity.INFO, Severity.WARN):
            eff_sev = Severity.HIGH
        eff_f = (
            Finding(f.rule_id, eff_sev, f.category, f.message, f.segment, f.remediation)
            if eff_sev is not f.severity
            else f
        )
        filtered.append(RepoFinding(rf.path, rf.line, rf.surface, eff_f))

    if any(rf.finding.severity in (Severity.HIGH, Severity.CRITICAL) for rf in filtered):
        decision = Decision.DENY
    elif any(rf.finding.severity is Severity.WARN for rf in filtered):
        decision = Decision.DENY if pol.fail_on_warn else Decision.WARN
    else:
        decision = Decision.ALLOW
    return decision, tuple(filtered)


def scan_repo(
    target: str | Path,
    *,
    policy: GuardPolicy | None = None,
    surfaces: Sequence[str] | None = None,
    excludes: Sequence[str] = (),
    max_files: int = 1000,
    diff_text: str | None = None,
    diff_scope: str = "added",
) -> RepoScanResult:
    """Scan a repository across CI/CD, Docker Compose, AI agent/IDE/MCP, Git, and supply-chain surfaces."""
    pol = policy or GuardPolicy()
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Repository target not found: {target}")
    if not root.is_dir():
        raise NotADirectoryError(f"Repository target is not a directory: {target}")

    if surfaces is None:
        active_surfaces = REPO_SURFACES
    else:
        norm = tuple(dict.fromkeys(s.strip().lower() for s in surfaces if s.strip()))
        if not norm:
            raise ValueError(
                f"Empty --only surface selection. Valid: {', '.join(REPO_SURFACES)}"
            )
        invalid = [s for s in norm if s not in REPO_SURFACES]
        if invalid:
            raise ValueError(
                f"Unknown scan-repo surface(s): {', '.join(invalid)}. Valid: {', '.join(REPO_SURFACES)}"
            )
        active_surfaces = norm
    active_set = frozenset(active_surfaces)
    limit = int(max_files)
    if limit <= 0:
        raise ValueError(f"max_files must be >= 1, got {limit}")

    candidates: list[tuple[Path, str, str]] = []
    raw_findings: list[RepoFinding] = []
    truncated = False

    for dp, dns, fns in os.walk(root):
        kept_dirs: list[str] = []
        for d in sorted(dns):
            if d in _SKIP_DIRS:
                continue
            d_path = Path(dp) / d
            rel_d = d_path.relative_to(root).as_posix()
            if _is_excluded(rel_d, d, excludes):
                continue
            if os.path.islink(d_path):
                sym_f = inspect_symlink_entry(d_path, root, rel_d)
                if sym_f is not None and "agent" in active_set:
                    raw_findings.append(RepoFinding(rel_d, 1, "agent", sym_f))
                continue
            kept_dirs.append(d)
        dns[:] = kept_dirs

        for fn in sorted(fns):
            fp = Path(dp) / fn
            rel_posix = fp.relative_to(root).as_posix()
            if _is_excluded(rel_posix, fn, excludes):
                continue
            surface = _classify_surface(rel_posix, fn)
            if os.path.islink(fp):
                sym_f = inspect_symlink_entry(fp, root, rel_posix)
                if sym_f is not None:
                    eff_surf = surface or "agent"
                    if eff_surf in active_set:
                        raw_findings.append(RepoFinding(rel_posix, 1, eff_surf, sym_f))
                    continue
            if surface is None or surface not in active_set:
                continue
            if len(candidates) >= limit:
                truncated = True
                break
            candidates.append((fp, rel_posix, surface))
        if truncated:
            break

    for fp, rel_posix, surface in candidates:
        raw_findings.extend(_scan_repo_file(fp, rel_posix, surface, pol))

    decision, final_findings = _apply_policy(raw_findings, pol)
    res = RepoScanResult(
        root=str(root),
        decision=decision,
        findings=final_findings,
        files_scanned=len(candidates),
        surfaces_scanned=active_surfaces,
        truncated=truncated,
    )
    if diff_text is not None:
        from agent_shell_guard.diff_scope import filter_repo_findings_by_diff

        return filter_repo_findings_by_diff(res, diff_text, scope=diff_scope, policy=pol)
    return res
