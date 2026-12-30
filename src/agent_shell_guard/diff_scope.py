"""Diff-aware PR security scoping for repository scans (zero-dependency, fail-closed)."""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from agent_shell_guard.models import Decision, GuardPolicy, Severity

if TYPE_CHECKING:
    from agent_shell_guard.repo_scanner import RepoFinding, RepoScanResult

_HUNK_RE = re.compile(
    r"^@@ -(?P<old_start>[0-9]+)(?:,(?P<old_count>[0-9]+))? "
    r"\+(?P<new_start>[0-9]+)(?:,(?P<new_count>[0-9]+))? @@(?: .*)?$"
)


class DiffParseError(ValueError):
    """Raised on malformed or unsafe unified diff input when strict=True."""


class DiffScope(str, Enum):
    """Granularity for filtering repository findings against a unified diff."""

    ADDED = "added"
    CONTEXT = "context"
    FILE = "file"


@dataclass(frozen=True)
class FileDiff:
    """Parsed unified diff metadata for a single repository-relative path."""

    old_path: str | None
    new_path: str | None
    is_rename: bool = False
    is_new: bool = False
    is_deleted: bool = False
    added_lines: frozenset[int] = frozenset()
    context_lines: frozenset[int] = frozenset()
    hunk_ranges: tuple[tuple[int, int], ...] = ()


def _normalize_diff_path(raw: str, *, strip_prefix: str = "", strict: bool = True) -> str | None:
    token = raw.split("\t", 1)[0].strip()
    if token == "/dev/null":
        return None
    if strip_prefix and token.startswith(strip_prefix):
        token = token[len(strip_prefix) :]
    token = token.replace("\\", "/").removeprefix("./")
    if not token:
        if strict:
            raise DiffParseError(f"empty diff path: {raw!r}")
        return None
    norm = posixpath.normpath(token)
    if norm == ".." or norm.startswith("../") or "/../" in norm or norm.startswith("/"):
        if strict:
            raise DiffParseError(f"path traversal in diff path: {raw!r}")
        return None
    return norm


def _finalize_file(
    result: dict[str, FileDiff],
    old_path: str | None,
    new_path: str | None,
    is_rename: bool,
    added: set[int],
    context: set[int],
    ranges: list[tuple[int, int]],
) -> None:
    if old_path is None and new_path is None:
        return
    is_new = old_path is None and new_path is not None
    is_deleted = new_path is None and old_path is not None
    key = new_path if new_path is not None else old_path
    if key is None:
        return
    rec = FileDiff(
        old_path=old_path,
        new_path=new_path,
        is_rename=is_rename,
        is_new=is_new,
        is_deleted=is_deleted,
        added_lines=frozenset(added),
        context_lines=frozenset(context),
        hunk_ranges=tuple(ranges),
    )
    prev = result.get(key)
    if prev is None or (prev.is_deleted and not rec.is_deleted):
        result[key] = rec
        return
    result[key] = FileDiff(
        old_path=rec.old_path,
        new_path=rec.new_path,
        is_rename=prev.is_rename or rec.is_rename,
        is_new=prev.is_new or rec.is_new,
        is_deleted=prev.is_deleted and rec.is_deleted,
        added_lines=prev.added_lines | rec.added_lines,
        context_lines=prev.context_lines | rec.context_lines,
        hunk_ranges=prev.hunk_ranges + rec.hunk_ranges,
    )


def parse_unified_diff(diff_text: str, *, strict: bool = True) -> dict[str, FileDiff]:
    """Parse unified diff text into normalized path -> FileDiff entries."""
    result: dict[str, FileDiff] = {}
    old_path: str | None = None
    new_path: str | None = None
    is_rename = False
    added: set[int] = set()
    context: set[int] = set()
    ranges: list[tuple[int, int]] = []
    in_hunk = False
    new_line = 0
    old_rem = 0
    new_rem = 0

    def close_hunk() -> None:
        nonlocal in_hunk
        if in_hunk and strict and (old_rem != 0 or new_rem != 0):
            raise DiffParseError(
                f"hunk line count mismatch for {new_path or old_path}: "
                f"old_rem={old_rem}, new_rem={new_rem}"
            )
        in_hunk = False

    def flush_file() -> None:
        nonlocal old_path, new_path, is_rename
        close_hunk()
        _finalize_file(result, old_path, new_path, is_rename, added, context, ranges)
        old_path = None
        new_path = None
        is_rename = False
        added.clear()
        context.clear()
        ranges.clear()

    for raw_line in diff_text.splitlines():
        line = raw_line.rstrip("\r")
        if line.startswith("diff --git "):
            flush_file()
            continue
        if in_hunk and (old_rem > 0 or new_rem > 0):
            if line == r"\ No newline at end of file":
                continue
            if line.startswith("+"):
                added.add(new_line)
                context.add(new_line)
                new_line += 1
                new_rem -= 1
                continue
            if line.startswith("-"):
                old_rem -= 1
                continue
            if line.startswith(" ") or line == "":
                context.add(new_line)
                new_line += 1
                old_rem -= 1
                new_rem -= 1
                continue
            if strict:
                raise DiffParseError(f"unexpected hunk line: {line!r}")
            close_hunk()

        if line.startswith("rename from "):
            old_path = _normalize_diff_path(line[12:], strict=strict)
            is_rename = True
        elif line.startswith("rename to "):
            new_path = _normalize_diff_path(line[10:], strict=strict)
            is_rename = True
        elif line.startswith("--- "):
            if (old_path is not None or new_path is not None) and (added or context or ranges):
                flush_file()
            old_path = _normalize_diff_path(line[4:], strip_prefix="a/", strict=strict)
        elif line.startswith("+++ "):
            new_path = _normalize_diff_path(line[4:], strip_prefix="b/", strict=strict)
        elif line.startswith("@@ "):
            close_hunk()
            match = _HUNK_RE.match(line)
            if not match:
                if strict:
                    raise DiffParseError(f"malformed hunk header: {line!r}")
                continue
            old_rem = int(match.group("old_count")) if match.group("old_count") is not None else 1
            new_start = int(match.group("new_start"))
            new_rem = int(match.group("new_count")) if match.group("new_count") is not None else 1
            new_line = new_start
            if new_rem > 0:
                ranges.append((new_start, new_start + new_rem - 1))
            in_hunk = True
        elif line.startswith("@@") and strict:
            raise DiffParseError(f"malformed hunk header: {line!r}")

    flush_file()
    return result


def _coerce_scope(scope: DiffScope | str) -> DiffScope:
    if isinstance(scope, DiffScope):
        return scope
    try:
        return DiffScope(scope.strip().lower())
    except ValueError as exc:
        valid = ", ".join(s.value for s in DiffScope)
        raise ValueError(f"Unknown diff scope {scope!r}. Valid: {valid}") from exc


def _finding_in_scope(rf: RepoFinding, fdiff: FileDiff, scope: DiffScope) -> bool:
    if fdiff.is_deleted and fdiff.new_path is None:
        return False
    if scope is DiffScope.FILE or rf.line <= 0:
        return True
    target_lines = fdiff.added_lines if scope is DiffScope.ADDED else fdiff.context_lines
    return rf.line in target_lines


def filter_repo_findings_by_diff(
    result: RepoScanResult,
    diff_text: str,
    *,
    scope: DiffScope | str = DiffScope.ADDED,
    policy: GuardPolicy | None = None,
    strict: bool = True,
) -> RepoScanResult:
    """Filter a RepoScanResult to findings intersecting a unified diff (fail-closed)."""
    from agent_shell_guard.repo_scanner import RepoScanResult as _RepoScanResult

    diff_scope = _coerce_scope(scope)
    file_diffs = parse_unified_diff(diff_text, strict=strict)
    pol = policy or GuardPolicy()

    kept: list[RepoFinding] = []
    for rf in result.findings:
        norm = _normalize_diff_path(rf.path, strict=False)
        if norm is None or rf.line < 0:
            kept.append(rf)
            continue
        fdiff = file_diffs.get(norm)
        if fdiff is None:
            continue
        if _finding_in_scope(rf, fdiff, diff_scope):
            kept.append(rf)

    if any(rf.finding.severity in (Severity.CRITICAL, Severity.HIGH) for rf in kept):
        decision = Decision.DENY
    elif any(rf.finding.severity is Severity.WARN for rf in kept):
        decision = Decision.DENY if pol.fail_on_warn else Decision.WARN
    else:
        decision = Decision.ALLOW

    return _RepoScanResult(
        root=result.root,
        decision=decision,
        findings=tuple(kept),
        files_scanned=result.files_scanned,
        surfaces_scanned=result.surfaces_scanned,
        truncated=result.truncated,
    )
