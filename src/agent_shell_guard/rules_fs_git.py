"""Filesystem, block-device, Git, and inline-interpreter destructive rules."""
from __future__ import annotations

import os
import re

from agent_shell_guard.models import Finding, GuardPolicy, Severity
from agent_shell_guard.rules_git import check_git_segment, check_transport_option_exec
from agent_shell_guard.rules_inline_eval import (
    INLINE_EVAL_BIN_RE,
    extract_inline_eval_code,
    inspect_inline_code,
)
from agent_shell_guard.rules_python_ast import (
    DANGEROUS_RM_TARGETS,
    ROOT_PERM_TARGETS,
    inspect_python_source,
    normalize_fs_target,
)
from agent_shell_guard.script_inspector import is_protected_guard_path
from agent_shell_guard.tokenizer import ParsedSegment

_BLOCK_DEV_RE = re.compile(
    r"^/dev/(?:sd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?"
    r"|hd[a-z]\d*|mmcblk\d+(?:p\d+)?|md\d+|disk\d+|dm-\d+|loop\d+|zram\d+|mapper/[^\s/]+)$"
)
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_XARGS_RUNNERS = frozenset({"xargs", "parallel"})
_PERM_MODE_RE = re.compile(r"^(?:0{3,4}|0?777|(?:[augo]*)[+=]rwx|a-rwx|[augo]*=0+)$")
_PY_PRE_C_FLAGS = frozenset("BEOISsuqP")
_FIND_PRE_PATH_FLAGS = frozenset({"-H", "-L", "-P"})
_ABSOLUTE_FIND_WIPE_ROOTS = frozenset(
    ROOT_PERM_TARGETS
    | {"/home", "/root", "/opt", "/srv", "~", "~/*", "$HOME", "${HOME}", "$HOME/*", "${HOME}/*"}
)


def _is_dangerous_perm_mode(tok: str) -> bool:
    return bool(_PERM_MODE_RE.match(tok))


def _normalize_fs_target(tok: str) -> str:
    return normalize_fs_target(tok)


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


def _extract_inline_code(is_python: bool, args: tuple[str, ...]) -> str:
    flag = "-c" if is_python else "-e"
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok in (flag, "--eval") and i + 1 < len(args):
            return args[i + 1]
        if is_python and tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
            chars = tok[1:]
            c_idx = chars.find("c")
            if c_idx != -1 and all(ch in _PY_PRE_C_FLAGS for ch in chars[:c_idx]):
                if c_idx + 1 < len(chars):
                    return chars[c_idx + 1 :]
                if i + 1 < len(args):
                    return args[i + 1]
        i += 1
    return ""


def _extract_find_roots(args: tuple[str, ...]) -> list[str]:
    roots: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _FIND_PRE_PATH_FLAGS or re.match(r"^-O\d+$", tok):
            i += 1
            continue
        if tok == "-D":
            i += 2
            continue
        break
    while i < len(args):
        tok = args[i]
        if tok.startswith("-") or tok in ("!", "(", ")"):
            break
        roots.append(normalize_fs_target(tok))
        i += 1
    return roots or ["."]


def _extract_find_exec_cmds(args: tuple[str, ...]) -> list[list[str]]:
    cmds: list[list[str]] = []
    i = 0
    while i < len(args):
        if args[i] in ("-exec", "-execdir"):
            cmd_toks: list[str] = []
            j = i + 1
            while j < len(args) and args[j] not in (";", "+"):
                cmd_toks.append(args[j])
                j += 1
            if cmd_toks:
                cmds.append(cmd_toks)
            i = j + 1
        else:
            i += 1
    return cmds


def _is_destructive_exec_cmd(cmd_toks: list[str], roots: list[str]) -> bool:
    idx = 0
    while idx < len(cmd_toks) and cmd_toks[idx] in ("sudo", "env", "command"):
        idx += 1
    if idx >= len(cmd_toks):
        return False
    sub_exe = os.path.basename(cmd_toks[idx])
    sub_args = tuple(cmd_toks[idx + 1 :])
    if sub_exe == "rm":
        return _has_recursive_flag(sub_args) or any(r in _ABSOLUTE_FIND_WIPE_ROOTS for r in roots)
    if sub_exe in ("shred", "unlink"):
        return any(r in _ABSOLUTE_FIND_WIPE_ROOTS for r in roots)
    if sub_exe == "chmod":
        return (
            _has_recursive_flag(sub_args, uppercase_only=True)
            and any(_is_dangerous_perm_mode(t) for t in sub_args)
            and any(r in ROOT_PERM_TARGETS for r in roots)
        )
    if sub_exe == "chown":
        return _has_recursive_flag(sub_args, uppercase_only=True) and any(
            r in ROOT_PERM_TARGETS for r in roots
        )
    return False


def _check_find_segment(seg: ParsedSegment) -> Finding | None:
    roots = _extract_find_roots(seg.args)
    if not any(r in DANGEROUS_RM_TARGETS for r in roots):
        return None
    if "-delete" in seg.args:
        return Finding(
            "ASG-FS-001",
            Severity.CRITICAL,
            "filesystem",
            f"`find -delete` targeting protected root `{roots[0]}` can wipe host files.",
            seg.raw,
            "Scope `find -delete` to a specific project subdirectory.",
        )
    for exec_cmd in _extract_find_exec_cmds(seg.args):
        if _is_destructive_exec_cmd(exec_cmd, roots):
            return Finding(
                "ASG-FS-001",
                Severity.CRITICAL,
                "filesystem",
                (
                    f"`find -exec` running `{os.path.basename(exec_cmd[0])}` on "
                    f"`{roots[0]}` can wipe host files."
                ),
                seg.raw,
                "Scope `find -exec` cleanly with explicit non-root target paths.",
            )
    return None


def _check_find_xargs_pipes(segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    cur: list[ParsedSegment] = []
    chains: list[list[ParsedSegment]] = []
    for seg in segments:
        if cur and seg.prev_sep == "|" and seg.is_subshell == cur[-1].is_subshell:
            cur.append(seg)
        else:
            if cur:
                chains.append(cur)
            cur = [seg]
    if cur:
        chains.append(cur)

    for chain in chains:
        if len(chain) < 2:
            continue
        find_seg = next((s for s in chain[:-1] if s.executable == "find"), None)
        if find_seg is None:
            continue
        roots = _extract_find_roots(find_seg.args)
        if not any(r in _ABSOLUTE_FIND_WIPE_ROOTS for r in roots):
            continue
        for dst in chain[chain.index(find_seg) + 1 :]:
            if dst.executable not in _XARGS_RUNNERS:
                continue
            pos = [t for t in dst.args if t not in ("{}", "-r", "--no-run-if-empty")]
            for idx, tok in enumerate(pos):
                sub = os.path.basename(tok)
                if sub == "rm" and _has_recursive_flag(tuple(pos[idx + 1 :])) or sub == "shred":
                    findings.append(
                        Finding(
                            "ASG-FS-001",
                            Severity.CRITICAL,
                            "filesystem",
                            (
                                f"Piping `find {roots[0]}` into `{dst.executable} {sub}` "
                                "risks wiping system files."
                            ),
                            f"{find_seg.raw} | {dst.raw}",
                            "Scope `find` cleanly to a dedicated project subdirectory before piping.",
                        )
                    )
                    break
    return findings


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


def check_filesystem_and_git_rules(
    segments: list[ParsedSegment],
    policy: GuardPolicy | None = None,
) -> list[Finding]:
    """Evaluate filesystem, block-device, Git, and inline-interpreter rules."""
    pol = policy or GuardPolicy()
    findings: list[Finding] = []
    findings.extend(_check_find_xargs_pipes(segments))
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
                    targets.append(normalize_fs_target(tok))
            if _has_recursive_flag(seg.args):
                for tgt in targets:
                    if tgt in DANGEROUS_RM_TARGETS:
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
                and any(_is_dangerous_perm_mode(t) for t in seg.args)
                and any(
                    normalize_fs_target(t) in ROOT_PERM_TARGETS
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
                normalize_fs_target(t) in ROOT_PERM_TARGETS for t in seg.args if not t.startswith("-")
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

        elif exe == "find":
            find_f = _check_find_segment(seg)
            if find_f:
                findings.append(find_f)

        elif exe == "git" and seg.args:
            git_f = check_git_segment(seg)
            if git_f:
                findings.append(git_f)

        elif _PYTHON_BIN_RE.match(exe):
            code = _extract_inline_code(True, seg.args)
            if code:
                findings.extend(inspect_python_source(code, seg.raw, pol, is_protected_guard_path))

        elif INLINE_EVAL_BIN_RE.match(exe):
            code = extract_inline_eval_code(exe, seg.args)
            if code:
                findings.extend(inspect_inline_code(exe, code, seg.raw, pol, is_protected_guard_path))

        elif exe in ("rsync", "ssh", "scp", "sftp", "tar"):
            opt_f = check_transport_option_exec(seg)
            if opt_f:
                findings.append(opt_f)

        else:
            dev_f = _check_block_device_wipe(seg)
            if dev_f:
                findings.append(dev_f)

    return findings
