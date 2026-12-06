"""Git destructive history and branch-protection rules (`ASG-GIT-001`)."""
from __future__ import annotations

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_PROTECTED_BRANCHES = frozenset({"main", "master"})
_GIT_GLOBAL_VAL_OPTS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
)
_GIT_PUSH_VAL_OPTS = frozenset({"-o", "--push-option", "--repo", "--receive-pack", "--exec"})


def _git_subcommand(args: tuple[str, ...]) -> tuple[str, tuple[str, ...]]:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _GIT_GLOBAL_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok, args[i + 1 :]
    return "", ()


def _strip_ref_prefix(ref: str) -> str:
    clean = ref.lstrip("+")
    if ":" in clean:
        clean = clean.split(":", 1)[1]
    for prefix in ("refs/heads/", "refs/remotes/origin/"):
        if clean.startswith(prefix):
            return clean[len(prefix) :]
    return clean


def _check_git_push(rest: tuple[str, ...], raw: str) -> Finding | None:
    if "--mirror" in rest:
        return Finding(
            "ASG-GIT-001",
            Severity.HIGH,
            "git",
            "`git push --mirror` overwrites or deletes all remote refs including `main`/`master`.",
            raw,
            "Push explicit named feature branches instead of `--mirror`.",
        )
    force_flag = any(
        t == "--force"
        or t.startswith("--force=")
        or t == "--force-with-lease"
        or t.startswith("--force-with-lease=")
        or t == "--force-if-includes"
        or (t.startswith("-") and not t.startswith("--") and "f" in t[1:])
        for t in rest
    )
    delete_flag = any(t in ("-d", "--delete") for t in rest)
    pos: list[str] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            pos.extend(rest[i + 1 :])
            break
        if tok in _GIT_PUSH_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1

    refspecs = pos[1:] if len(pos) >= 2 else []
    for spec in refspecs:
        dest_branch = _strip_ref_prefix(spec)
        if dest_branch in _PROTECTED_BRANCHES:
            if spec.startswith("+"):
                return Finding(
                    "ASG-GIT-001",
                    Severity.HIGH,
                    "git",
                    f"Refspec force-push (`{spec}`) rewrites protected `{dest_branch}` history.",
                    raw,
                    "Push without leading `+` to a feature branch.",
                )
            if spec.startswith(":") or delete_flag:
                return Finding(
                    "ASG-GIT-001",
                    Severity.HIGH,
                    "git",
                    f"Deleting remote protected branch `{dest_branch}` via `git push`.",
                    raw,
                    "Only delete merged feature branches, never `main` or `master`.",
                )

    hits_main = (len(pos) <= 1) or any(_strip_ref_prefix(p) in _PROTECTED_BRANCHES for p in refspecs)
    if force_flag and hits_main:
        return Finding(
            "ASG-GIT-001",
            Severity.HIGH,
            "git",
            "Force-pushing to `main`/`master` (or implicit default remote branch) rewrites shared history.",
            raw,
            "Push to an explicit feature branch or use `--force-with-lease` on a non-main branch.",
        )
    return None


def check_git_segment(seg: ParsedSegment) -> Finding | None:
    """Inspect a single `git` command segment for destructive operations."""
    sub, rest = _git_subcommand(seg.args)
    if sub == "push":
        return _check_git_push(rest, seg.raw)
    if sub == "reset" and "--hard" in rest:
        return Finding(
            "ASG-GIT-001",
            Severity.HIGH,
            "git",
            "`git reset --hard` permanently discards uncommitted tracked changes.",
            seg.raw,
            "Use `git stash` or inspect `git diff` before resetting.",
        )
    if sub == "clean":
        joined = "".join(t[1:] for t in rest if t.startswith("-") and not t.startswith("--"))
        has_force = "f" in joined or "--force" in rest
        has_wipe = "d" in joined or "x" in joined or "X" in joined
        if has_force and has_wipe and "-n" not in rest and "--dry-run" not in rest and "n" not in joined:
            return Finding(
                "ASG-GIT-001",
                Severity.HIGH,
                "git",
                "`git clean -f` with `-d`/`-x` permanently deletes untracked files.",
                seg.raw,
                "Run `git clean -nd` first to preview files before deleting.",
            )
    if sub == "branch" and ("-D" in rest or "--delete" in rest):
        pos = [t for t in rest if not t.startswith("-")]
        if any(b in _PROTECTED_BRANCHES for b in pos):
            return Finding(
                "ASG-GIT-001",
                Severity.HIGH,
                "git",
                "Deleting protected primary branch `main`/`master` risks losing repo history.",
                seg.raw,
                "Only delete merged feature branches, never `main` or `master`.",
            )
    return None
