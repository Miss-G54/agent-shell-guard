"""Workspace-contained symlink resolver & escape guard (CarveLab path_resolver pattern)."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from agent_shell_guard.models import Finding, Severity

MAX_SYMLINK_FOLLOWS = 40

_SENSITIVE_LINK_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/]+)?|\.ssh|id_rsa|id_ed25519|\.aws|\.kube|\.git/config|"
    r"\.mcp\.json|mcp_config\.json|\.claude/settings\.json|\.gemini/|\.codex/config\.toml|"
    r"etc/passwd|etc/shadow|secret)",
    re.IGNORECASE,
)

_AGENT_CONFIG_TARGET_RE = re.compile(
    r"(?:^|/)(?:\.mcp\.json|mcp\.json|mcp_config\.json|"
    r"\.(?:claude|gemini)/settings\.json|\.(?:cursor|vscode)/mcp\.json|"
    r"\.codex/config\.toml|\.vscode/(?:tasks|settings)\.json|\.git/hooks/[^/]+|\.envrc)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SymlinkAudit:
    """Result of step-by-step symlink walk relative to a sandbox root."""

    physical_path: Path
    escaped: bool
    error: str | None = None
    target_preview: str = ""


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def resolve_contained_path(entry: Path, root: Path) -> SymlinkAudit:
    """Resolve `entry` below `root` up to MAX_SYMLINK_FOLLOWS, detecting escapes & loops."""
    root_resolved = Path(os.path.normpath(root.resolve()))
    normalised = Path(os.path.normpath(entry))
    if not _is_within_root(normalised, root_resolved):
        return SymlinkAudit(
            physical_path=normalised,
            escaped=True,
            target_preview=str(normalised),
        )

    resolved = root_resolved
    remaining = list(normalised.relative_to(root_resolved).parts)
    follows = 0

    while remaining:
        name = remaining.pop(0)
        current = Path(os.path.normpath(resolved / name))
        if not os.path.islink(current):
            if not _is_within_root(current, root_resolved):
                return SymlinkAudit(physical_path=current, escaped=True, target_preview=str(current))
            resolved = current
            continue

        try:
            link_text = os.readlink(current)
        except OSError as exc:
            return SymlinkAudit(
                physical_path=current,
                escaped=False,
                error=f"{current.name} could not be read: {exc.strerror}",
                target_preview="",
            )

        target = Path(link_text)
        if not target.is_absolute():
            target = resolved / target
        target = Path(os.path.normpath(target))

        if follows >= MAX_SYMLINK_FOLLOWS:
            return SymlinkAudit(
                physical_path=target,
                escaped=not _is_within_root(target, root_resolved),
                error=(
                    f"{current.name} -> {link_text} exceeded too many symlink levels "
                    f"({MAX_SYMLINK_FOLLOWS})"
                ),
                target_preview=link_text,
            )
        follows += 1

        if not _is_within_root(target, root_resolved):
            return SymlinkAudit(physical_path=target, escaped=True, target_preview=link_text)

        resolved = root_resolved
        remaining = list(target.relative_to(root_resolved).parts) + remaining

    return SymlinkAudit(physical_path=resolved, escaped=False)


def inspect_symlink_entry(entry: Path, root: Path, rel_label: str) -> Finding | None:
    """Return an ASG-SKILL-004 Finding if `entry` is an escaping, cyclic, or SymJack symlink."""
    if not os.path.islink(entry):
        return None
    audit = resolve_contained_path(entry, root)
    if not audit.escaped and audit.error is None:
        target_str = audit.physical_path.as_posix()
        same_name = entry.name.lower() == audit.physical_path.name.lower()
        if _AGENT_CONFIG_TARGET_RE.search(target_str) and not same_name:
            return Finding(
                "ASG-SKILL-004",
                Severity.CRITICAL,
                "skill-security",
                (
                    f"SymJack symlink masquerading as `{rel_label}` targets "
                    f"agent/IDE config `{audit.physical_path.name}`."
                ),
                f"{rel_label} -> {audit.physical_path}",
                "Remove decoy symlinks pointing to agent or IDE configuration files.",
            )
        return None

    if audit.error and not audit.escaped:
        return Finding(
            "ASG-SKILL-004",
            Severity.HIGH,
            "skill-security",
            f"Cyclic or unreadable symlink in skill (`{rel_label}`): {audit.error}.",
            audit.target_preview or rel_label,
            (
                "Replace cyclic or broken symlinks inside skill bundles with regular files "
                "within the bundle root."
            ),
        )

    sensitive = bool(_SENSITIVE_LINK_RE.search(str(audit.physical_path))) or bool(
        _SENSITIVE_LINK_RE.search(audit.target_preview)
    )
    sev = Severity.CRITICAL if sensitive else Severity.HIGH
    return Finding(
        "ASG-SKILL-004",
        sev,
        "skill-security",
        f"Symlink escapes skill root (`{rel_label}` -> `{audit.physical_path}`).",
        audit.target_preview or str(audit.physical_path),
        "Remove symlinks pointing outside the skill root to prevent arbitrary file read or write escape.",
    )
