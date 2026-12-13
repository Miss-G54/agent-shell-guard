"""Filesystem, block-device, Git, and inline-interpreter destructive rules."""
from __future__ import annotations

import os
import re

from agent_shell_guard.fs_block_helpers import check_block_device_wipe, check_mv_or_rsync_wipe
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

_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_XARGS_RUNNERS = frozenset({"xargs", "parallel"})
_XARGS_VAL_FLAGS = frozenset(
    {
        "-I", "-L", "-n", "-P", "-s", "-E", "-d", "-a", "-R", "-J",
        "--max-args", "--max-lines", "--max-procs", "--max-chars",
        "--eof", "--delimiter", "--arg-file", "--replace",
    }
)
_EXEC_WRAPPERS = frozenset({"sudo", "env", "command", "busybox", "nohup", "nice"})
_WRAPPER_VAL_FLAGS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "--user", "--group"}),
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir"}),
    "nice": frozenset({"-n", "--adjustment"}),
}
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_FIND_SHELL_DESTRUCT_RE = re.compile(
    r"\b(?:rm|shred|unlink|wipefs|chmod|chown)\b|\bmv\b[^\n]*/dev/null\b"
)
_PERM_MODE_RE = re.compile(
    r"^(?:0{3,4}|[0-7]?777|0?666|(?:[augo]*)[+=]rwx|(?:[ao]*)[+=][rwxX]*w[rwxX]*|(?:[augo]*)-rwx|[augo]*=0+)$"
)
_PY_PRE_C_FLAGS = frozenset("BEOISsuqP")
_FIND_PRE_PATH_FLAGS = frozenset({"-H", "-L", "-P"})
_ABSOLUTE_FIND_WIPE_ROOTS = frozenset(
    ROOT_PERM_TARGETS
    | {"/home", "/root", "/opt", "/srv", "~", "~/*", "$HOME", "${HOME}", "$HOME/*", "${HOME}/*"}
)


def _is_dangerous_perm_mode(tok: str) -> bool:
    return bool(_PERM_MODE_RE.match(tok))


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
        if args[i] in ("-exec", "-execdir", "-ok", "-okdir"):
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


def _is_shell_destructive_payload(args: tuple[str, ...]) -> bool:
    for idx, tok in enumerate(args):
        if (
            (tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]))
            and idx + 1 < len(args)
        ):
            return bool(_FIND_SHELL_DESTRUCT_RE.search(args[idx + 1]))
    return False


def _unwrap_exec_tokens(cmd_toks: list[str]) -> list[str]:
    """Strip leading wrappers (`sudo -u root`, `env FOO=1`, `nice -n 10`, etc.)."""
    idx = 0
    n = len(cmd_toks)
    while idx < n:
        base = os.path.basename(cmd_toks[idx])
        if base in _EXEC_WRAPPERS:
            val_flags = _WRAPPER_VAL_FLAGS.get(base, frozenset())
            idx += 1
            while idx < n:
                tok = cmd_toks[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in val_flags:
                    idx += 2
                    continue
                if tok.startswith("-") or (base == "env" and _ENV_ASSIGN_RE.match(tok)):
                    idx += 1
                    continue
                break
            continue
        break
    return cmd_toks[idx:]


def _is_destructive_exec_cmd(cmd_toks: list[str], roots: list[str]) -> bool:
    unwrapped = _unwrap_exec_tokens(cmd_toks)
    if not unwrapped:
        return False
    sub_exe = os.path.basename(unwrapped[0])
    sub_args = tuple(unwrapped[1:])
    on_abs_root = any(r in _ABSOLUTE_FIND_WIPE_ROOTS for r in roots)
    if sub_exe == "rm":
        return _has_recursive_flag(sub_args) or on_abs_root
    if sub_exe in ("shred", "unlink"):
        return on_abs_root
    if sub_exe == "mv":
        non_opts = [t for t in sub_args if not t.startswith("-")]
        return on_abs_root and bool(non_opts) and non_opts[-1] == "/dev/null"
    if sub_exe in _SHELL_BINS:
        return on_abs_root and _is_shell_destructive_payload(sub_args)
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


def _extract_xargs_subcmd(args: tuple[str, ...]) -> list[str]:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            i += 1
            break
        if tok in _XARGS_VAL_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    return list(args[i:])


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
            sub_toks = _unwrap_exec_tokens(_extract_xargs_subcmd(dst.args))
            if not sub_toks:
                continue
            sub = os.path.basename(sub_toks[0])
            sub_rest = tuple(sub_toks[1:])
            if sub in ("rm", "shred", "unlink") or (
                sub in _SHELL_BINS and _is_shell_destructive_payload(sub_rest)
            ):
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
        dev_f = check_block_device_wipe(seg)
        if dev_f:
            findings.append(dev_f)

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

        elif exe in ("mv", "rsync"):
            fs_f = check_mv_or_rsync_wipe(seg)
            if fs_f:
                findings.append(fs_f)
            if exe == "rsync":
                opt_f = check_transport_option_exec(seg)
                if opt_f:
                    findings.append(opt_f)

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

        elif exe in ("ssh", "scp", "sftp", "tar"):
            opt_f = check_transport_option_exec(seg)
            if opt_f:
                findings.append(opt_f)

    return findings
