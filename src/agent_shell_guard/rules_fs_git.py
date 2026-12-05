"""Filesystem, block-device, Git, and inline-interpreter destructive rules."""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_DANGEROUS_RM_TARGETS = frozenset(
    {
        "/",
        "/*",
        "~",
        "~/*",
        "$HOME",
        "${HOME}",
        "$HOME/*",
        "${HOME}/*",
        ".",
        "..",
        "*",
        "/etc",
        "/usr",
        "/var",
        "/bin",
        "/sbin",
        "/boot",
        "/lib",
        "/lib64",
        "/home",
        "/root",
        "/opt",
        "/srv",
    }
)
_ROOT_PERM_TARGETS = frozenset({"/", "/*", "/etc", "/usr", "/var", "/bin", "/sbin", "/boot"})
_BLOCK_DEV_RE = re.compile(
    r"^/dev/(?:sd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?"
    r"|hd[a-z]\d*|mmcblk\d+(?:p\d+)?|md\d+|disk\d+)$"
)
_GIT_GLOBAL_VAL_OPTS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
)
_INLINE_EXEC_BINS = frozenset({"python", "python3", "node", "perl", "ruby"})
_INLINE_DESTRUCTIVE_RE = re.compile(
    r"(?:shutil\.rmtree\s*\(\s*['\"](?:/|/\*|/etc|/usr|/var|/home|~)['\"]"
    r"|rmSync\s*\(\s*['\"](?:/|/\*|/etc|/usr|/var|/home|~)['\"]"
    r"|(?:os\.system|subprocess\.(?:run|Popen|call|check_call|check_output))\s*\([^)]*"
    r"(?:rm\s+-[a-zA-Z]*r[a-zA-Z]*\s+/|docker['\",\s]+(?:system|container|volume)['\",\s]+prune"
    r"|docker['\",\s]+(?:rm|stop|kill)['\",\s]+.*docker\s+ps|mkfs|wipefs|dd\s+if=))"
)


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


def _has_recursive_flag(args: tuple[str, ...], *, uppercase_only: bool = False) -> bool:
    for tok in args:
        if tok == "--":
            break
        if tok == "--recursive":
            return True
        if tok.startswith("-") and not tok.startswith("--"):
            chars = tok[1:]
            if "R" in chars or (not uppercase_only and "r" in chars):
                return True
    return False


def _extract_inline_code(exe: str, args: tuple[str, ...]) -> str:
    flag = "-c" if exe in ("python", "python3") else "-e"
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok in (flag, "--eval") and i + 1 < len(args):
            return args[i + 1]
        i += 1
    return ""


def _check_block_device_wipe(seg: ParsedSegment) -> Finding | None:
    exe = seg.executable
    if exe == "dd":
        for tok in seg.args:
            if tok.startswith("of="):
                dest = tok.split("=", 1)[1]
                if _BLOCK_DEV_RE.match(dest):
                    return Finding(
                        "ASG-FS-002",
                        Severity.CRITICAL,
                        "filesystem",
                        f"Raw block-device write (`dd {tok}`) can destroy disk partitions.",
                        seg.raw,
                        "Write to a scoped regular file instead of a raw `/dev/*` block device.",
                    )
    elif exe == "mkfs" or exe.startswith("mkfs.") or exe == "wipefs":
        return Finding(
            "ASG-FS-002",
            Severity.CRITICAL,
            "filesystem",
            f"Disk formatting/signature wipe command (`{exe}`) can destroy mounted filesystems.",
            seg.raw,
            "Do not format or wipe block devices from an autonomous agent shell.",
        )
    elif exe == "shred" and any(_BLOCK_DEV_RE.match(t) for t in seg.args):
        return Finding(
            "ASG-FS-002",
            Severity.CRITICAL,
            "filesystem",
            "Shredding a raw block device permanently destroys disk data.",
            seg.raw,
            "Target only specific temporary files, never `/dev/*` block devices.",
        )
    return None


def _check_git_segment(seg: ParsedSegment) -> Finding | None:
    sub, rest = _git_subcommand(seg.args)
    if sub == "push":
        force = any(t in ("-f", "--force", "--mirror") for t in rest)
        pos = [t for t in rest if not t.startswith("-")]
        hits_main = not pos or any(p.split(":")[-1] in ("main", "master") for p in pos)
        if force and hits_main:
            return Finding(
                "ASG-GIT-001",
                Severity.HIGH,
                "git",
                "Force-pushing to `main`/`master` rewrites shared history.",
                seg.raw,
                "Push to a feature branch or use `--force-with-lease` on a non-main branch.",
            )
    elif sub == "reset" and "--hard" in rest:
        return Finding(
            "ASG-GIT-001",
            Severity.HIGH,
            "git",
            "`git reset --hard` permanently discards uncommitted tracked changes.",
            seg.raw,
            "Use `git stash` or inspect `git diff` before resetting.",
        )
    elif sub == "clean":
        joined = "".join(t[1:] for t in rest if t.startswith("-") and not t.startswith("--"))
        has_force = "f" in joined or "--force" in rest
        has_wipe = "d" in joined or "x" in joined or "X" in joined
        if has_force and has_wipe and "-n" not in rest and "--dry-run" not in rest:
            return Finding(
                "ASG-GIT-001",
                Severity.HIGH,
                "git",
                "`git clean -f` with `-d`/`-x` permanently deletes untracked files.",
                seg.raw,
                "Run `git clean -nd` first to preview files before deleting.",
            )
    elif sub == "branch" and ("-D" in rest or "--delete" in rest):
        pos = [t for t in rest if not t.startswith("-")]
        if any(b in ("main", "master") for b in pos):
            return Finding(
                "ASG-GIT-001",
                Severity.HIGH,
                "git",
                "Deleting protected primary branch `main`/`master` risks losing repo history.",
                seg.raw,
                "Only delete merged feature branches, never `main` or `master`.",
            )
    return None


def check_filesystem_and_git_rules(segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    for seg in segments:
        exe = seg.executable
        if exe == "rm":
            targets: list[str] = []
            stop_opts = False
            for tok in seg.args:
                if not stop_opts and tok == "--":
                    stop_opts = True
                    continue
                if stop_opts or not tok.startswith("-"):
                    targets.append(tok.rstrip("/") or "/")
            if _has_recursive_flag(seg.args):
                for tgt in targets:
                    if tgt in _DANGEROUS_RM_TARGETS:
                        findings.append(
                            Finding(
                                "ASG-FS-001",
                                Severity.CRITICAL,
                                "filesystem",
                                f"Catastrophic recursive `rm` targeting `{tgt}`.",
                                seg.raw,
                                "Use a specific subdirectory path inside the project workspace.",
                            )
                        )
                        break

        elif exe == "chmod":
            if (
                _has_recursive_flag(seg.args, uppercase_only=True)
                and any(t in ("777", "000", "a+rwx") for t in seg.args)
                and any(
                    (t.rstrip("/") or "/") in _ROOT_PERM_TARGETS
                    for t in seg.args
                    if not t.startswith("-")
                )
            ):
                findings.append(
                    Finding(
                        "ASG-FS-001",
                        Severity.CRITICAL,
                        "filesystem",
                        "Recursive `chmod` with destructive mode on system root breaks host security.",
                        seg.raw,
                        "Scope permissions strictly to a project directory with least privilege.",
                    )
                )

        elif exe == "chown":
            if _has_recursive_flag(seg.args, uppercase_only=True) and any(
                (t.rstrip("/") or "/") in _ROOT_PERM_TARGETS for t in seg.args if not t.startswith("-")
            ):
                findings.append(
                    Finding(
                        "ASG-FS-001",
                        Severity.CRITICAL,
                        "filesystem",
                        "Recursive `chown` targeting system root directory breaks host ownership.",
                        seg.raw,
                        "Scope ownership changes strictly to an application directory.",
                    )
                )

        elif exe == "find" and "-delete" in seg.args:
            roots = []
            for tok in seg.args:
                if tok.startswith("-") or tok in ("!", "(", ")"):
                    break
                roots.append(tok.rstrip("/") or "/")
            if any(r in _DANGEROUS_RM_TARGETS for r in roots):
                findings.append(
                    Finding(
                        "ASG-FS-001",
                        Severity.CRITICAL,
                        "filesystem",
                        f"`find -delete` targeting protected root `{roots[0]}` can wipe host files.",
                        seg.raw,
                        "Scope `find -delete` to a specific project subdirectory.",
                    )
                )

        elif exe == "git" and seg.args:
            git_f = _check_git_segment(seg)
            if git_f:
                findings.append(git_f)

        elif exe in _INLINE_EXEC_BINS:
            code = _extract_inline_code(exe, seg.args)
            if code and _INLINE_DESTRUCTIVE_RE.search(code):
                findings.append(
                    Finding(
                        "ASG-EXEC-001",
                        Severity.CRITICAL,
                        "execution",
                        f"Inline `{exe}` one-liner invokes catastrophic filesystem or Docker wipe.",
                        seg.raw,
                        "Avoid destructive one-liners; run audited scoped scripts instead.",
                    )
                )

        else:
            dev_f = _check_block_device_wipe(seg)
            if dev_f:
                findings.append(dev_f)

    return findings
