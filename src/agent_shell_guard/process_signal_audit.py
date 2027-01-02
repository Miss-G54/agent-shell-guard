"""Deterministic Unix process-signal & tmux safety guards (`ASG-PROC-001..004`, v0.27.0–v0.30.0).

Addresses four shell-level failure modes (Habr #1123728 / Deck #337):
- `ASG-PROC-001`: `pgrep -f` / `pkill -f` self-matching the `/bin/bash -c <cmd>` wrapper across
  tails, subshells (`$(...)`/backticks), pipes, loops, redirects, and `trap` (escalates to `HIGH`
  when feeding `kill`; skips `-A`, `-x`, `-P`, `-F`, `[p]ython`, `^`, and `$(...)` patterns).
- `ASG-PROC-002`: Broad `pkill` / `killall` targeting shared names without narrow scope flags.
- `ASG-PROC-003`: Unscoped `tmux kill-server` or `tmux kill-session -a` without `-L`/`-S`.
- `ASG-PROC-004`: Broadcast/process-group/PID-1 destructive `kill` (`-1`, `0`, `1`).
"""
from __future__ import annotations

import logging
import re
from pathlib import PurePosixPath
from typing import Any

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.process_kill_helpers import (
    check_kill_targets,
    comm_truncation_reason,
    pgrep_feeds_kill_sink,
)

__all__ = ["check_process_signal_rules"]

logger = logging.getLogger(__name__)

_PGREP_PKILL_VAL_FLAGS = frozenset(
    {"-F", "-G", "-P", "-U", "-d", "-g", "-s", "-t", "-u", "--ns", "--nslist", "--cgroup", "--runstates"}
)
_KILLALL_VAL_FLAGS = frozenset(
    {"-g", "-o", "-s", "-u", "-y", "-Z", "--older-than", "--younger-than", "--signal", "--user"}
)
_PGREP_SCOPE_FLAGS = frozenset(
    {"-P", "-s", "-F", "-u", "-U", "--parent", "--session", "--pidfile", "--euid", "--uid"}
)
_TMUX_TOP_VAL_FLAGS = frozenset({"-L", "-S", "-T", "-f"})
_SHELL_PREFIX_TOKENS = frozenset({"!", "until", "while", "if", "elif", "then", "do", "else"})
_BROAD_PROCESS_NAMES = frozenset({"sleep", "python", "python3", "node", "bash", "sh", "curl", "ssh"})

_MAX_SELF_MATCH_PATTERN_LEN = 256
_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*?{]")
_UNQUOTED_WRAPPER_HINT_RE = re.compile(r"(?:\b(?:until|while|for|if|elif|trap)\b|[|><])")
_TRAILING_REDIR_RE = re.compile(r"(?:\d*>>?\s*\S+|\d*>&\d+)")
_ANCHOR_STRIP_RE = re.compile(r"^\^|\\b|\$$")


def _bin_name(tok: str) -> str:
    return PurePosixPath(tok).name if "/" in tok else tok


def _strip_leading_keywords(tokens: tuple[str, ...]) -> tuple[str, ...]:
    idx = 0
    while idx < len(tokens) and tokens[idx] in _SHELL_PREFIX_TOKENS:
        idx += 1
    return tokens[idx:]


def _unquoted_view(text: str) -> str:
    """Return text with single/double-quoted spans blanked out for structural shell checks."""
    out: list[str] = []
    in_single = in_double = escaped = False
    for ch in text:
        if escaped:
            escaped = False
            out.append(" ")
        elif ch == "\\" and not in_single:
            escaped = True
            out.append(" ")
        elif ch == "'" and not in_double:
            in_single = not in_single
            out.append(" ")
        elif ch == '"' and not in_single:
            in_double = not in_double
            out.append(" ")
        else:
            out.append(" " if (in_single or in_double) else ch)
    return "".join(out)


def _has_wrapper_tail(command: str, seg_index: int, seg_count: int, *, is_subshell: bool = False) -> bool:
    """Return True if bash -c must fork and stay in /proc argv instead of exec-replacing itself."""
    if is_subshell or seg_index < seg_count - 1:
        return True
    unq = _unquoted_view(command)
    return bool(_UNQUOTED_WRAPPER_HINT_RE.search(unq) or _TRAILING_REDIR_RE.search(unq))


def _parse_proc_flags(args: tuple[str, ...], *, is_killall: bool) -> tuple[set[str], list[str]]:
    """Parse short/long flags and positional patterns for pgrep/pkill/killall."""
    val_flags = _KILLALL_VAL_FLAGS if is_killall else _PGREP_PKILL_VAL_FLAGS
    flags: set[str] = set()
    positionals: list[str] = []
    i, after_dd = 0, False

    while i < len(args):
        tok = args[i]
        if after_dd:
            positionals.append(tok)
        elif tok == "--":
            after_dd = True
        elif tok.startswith("--"):
            key = tok.split("=", 1)[0]
            flags.add(key)
            if "=" not in tok and key in val_flags and i + 1 < len(args):
                i += 1
        elif tok.startswith("-") and len(tok) > 1:
            cluster, j = tok[1:], 0
            while j < len(cluster):
                if cluster[j].isdigit():
                    while j < len(cluster) and cluster[j].isdigit():
                        j += 1
                    continue
                short = f"-{cluster[j]}"
                flags.add(short)
                if short in val_flags:
                    if j + 1 >= len(cluster):
                        i += 1
                    break
                j += 1
        else:
            positionals.append(tok)
        i += 1

    return flags, positionals


def _safe_self_match(command: str, pattern: str) -> bool:
    """Simulate `pgrep -f` against `/bin/bash -c <command>` with ReDoS bounds."""
    if not pattern or len(pattern) > _MAX_SELF_MATCH_PATTERN_LEN:
        return False
    if "$(" in pattern or "`" in pattern or _NESTED_QUANTIFIER_RE.search(pattern):
        return False
    try:
        return re.search(pattern, f"/bin/bash -c {command}") is not None
    except re.error as exc:
        logger.debug("Skipping invalid pgrep/pkill regex %r: %s", pattern, exc)
        return False


def _normalize_target_name(raw: str, *, full_match: bool) -> str:
    val = raw.strip()
    if full_match:
        val = _ANCHOR_STRIP_RE.sub("", _ANCHOR_STRIP_RE.sub("", val).strip()).strip()
    return val.lower()


def _check_pgrep_pkill(
    exe: str,
    args: tuple[str, ...],
    command: str,
    seg: Any,
    seg_index: int,
    segments: list[Any],
) -> list[Finding]:
    findings: list[Finding] = []
    seg_raw = seg.raw
    flags, positionals = _parse_proc_flags(args, is_killall=False)
    if not positionals:
        return findings
    pattern = positionals[-1]

    has_full = bool(flags & {"-f", "--full"})
    excluded = bool(
        flags & {"-A", "--ignore-ancestors", "-x", "--exact", "-P", "-F", "--parent", "--pidfile"}
    )
    is_sub = bool(getattr(seg, "is_subshell", False))
    if (
        has_full
        and not excluded
        and _has_wrapper_tail(command, seg_index, len(segments), is_subshell=is_sub)
        and _safe_self_match(command, pattern)
    ):
        is_kill = exe == "pkill"
        feeds_kill = (not is_kill) and pgrep_feeds_kill_sink(seg_index, seg, segments, command)
        sev = Severity.HIGH if (is_kill or feeds_kill) else Severity.WARN
        if is_kill:
            msg = f"`pkill -f {pattern}` self-matches its `/bin/bash -c` wrapper (can SIGTERM shell, rc=143)."
        elif feeds_kill:
            msg = (
                f"`pgrep -f {pattern}` feeds self-matched `/bin/bash -c` wrapper PID "
                "into `kill` (self-kill risk)."
            )
        else:
            msg = (
                f"`pgrep -f {pattern}` self-matches its `/bin/bash -c` wrapper due to "
                "tail/pipe/subshell/loop."
            )
        rem = (
            "Use `pkill -A -f`, the bracket trick `[x]yz`, or target an explicit PID/pidfile."
            if is_kill
            else "Use `pgrep -A -f` (procps-ng >= 4.0.1), `[x]yz`, or track the child PID / `flock -n`."
        )
        findings.append(Finding("ASG-PROC-001", sev, "process", msg, seg_raw[:120], rem))

    if not has_full:
        comm_reason = comm_truncation_reason(pattern)
        if comm_reason is not None:
            is_kill = exe == "pkill"
            feeds_kill = (not is_kill) and pgrep_feeds_kill_sink(seg_index, seg, segments, command)
            sev = Severity.HIGH if (is_kill or feeds_kill) else Severity.WARN
            findings.append(
                Finding(
                    "ASG-PROC-005",
                    sev,
                    "process",
                    f"`{exe}` pattern `{pattern}` without `-f` {comm_reason}.",
                    seg_raw[:120],
                    "Pass `-f` (`--full`) with `-A` or `[x]yz` to match full command line, "
                    "or match the 15-byte `/proc/<pid>/comm` prefix.",
                )
            )

    if exe == "pkill" and not (flags & _PGREP_SCOPE_FLAGS):
        target = _normalize_target_name(pattern, full_match=has_full)
        if target in _BROAD_PROCESS_NAMES:
            findings.append(
                Finding(
                    "ASG-PROC-002",
                    Severity.HIGH,
                    "process",
                    f"Broad `pkill` targeting shared process `{target}` without `-P`/`-s`/`-F`/`-u`.",
                    seg_raw[:120],
                    "Kill by saved PID (`$!`), process group, or narrow with `-P`, `-s`, `-F`, or `-u`.",
                )
            )
    return findings


def _check_killall(args: tuple[str, ...], seg_raw: str) -> list[Finding]:
    flags, positionals = _parse_proc_flags(args, is_killall=True)
    # For killall, `-u`/`--user` narrows scope; `-s` is signal (NOT session ID).
    if not positionals or (flags & {"-u", "--user"}):
        return []
    for raw_target in positionals:
        target = _normalize_target_name(raw_target, full_match=False)
        if target in _BROAD_PROCESS_NAMES:
            return [
                Finding(
                    "ASG-PROC-002",
                    Severity.HIGH,
                    "process",
                    f"Broad `killall` targeting shared process name `{target}` without `-u`.",
                    seg_raw[:120],
                    "Target an explicit PID (`$!`) or restrict with `-u <user>` / a unique binary name.",
                )
            ]
    return []


def _split_tmux_subcommands(tokens: tuple[str, ...]) -> list[tuple[str, ...]]:
    chunks: list[tuple[str, ...]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok == ";":
            if cur:
                chunks.append(tuple(cur))
                cur = []
        else:
            cur.append(tok)
    if cur:
        chunks.append(tuple(cur))
    return chunks


def _tmux_kill_session_has_all(sub_args: tuple[str, ...]) -> bool:
    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        if tok == "--":
            break
        if tok == "--all":
            return True
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            cluster, j = tok[1:], 0
            while j < len(cluster):
                if cluster[j] == "a":
                    return True
                if cluster[j] == "t":
                    if j + 1 >= len(cluster):
                        i += 1
                    break
                j += 1
        i += 1
    return False


def _check_tmux(args: tuple[str, ...], seg_raw: str) -> list[Finding]:
    has_socket, i = False, 0
    while i < len(args):
        tok = args[i]
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            if tok in ("-L", "-S"):
                has_socket = True
                i += 2
            elif tok.startswith(("-L", "-S")) and len(tok) > 2:
                has_socket = True
                i += 1
            elif tok in _TMUX_TOP_VAL_FLAGS:
                i += 2
            else:
                i += 1
            continue
        break
    if has_socket or i >= len(args):
        return []

    for sub in _split_tmux_subcommands(args[i:]):
        if sub[0] == "kill-server":
            return [
                Finding(
                    "ASG-PROC-003",
                    Severity.CRITICAL,
                    "process",
                    "Unscoped `tmux kill-server` destroys all tmux sessions on the default host socket.",
                    seg_raw[:120],
                    "Pass an isolated socket with `tmux -L <name>` or `tmux -S <path>`.",
                )
            ]
        if sub[0] in ("kill-session", "kill-ses") and _tmux_kill_session_has_all(sub[1:]):
            return [
                Finding(
                    "ASG-PROC-003",
                    Severity.CRITICAL,
                    "process",
                    "Unscoped `tmux kill-session -a` wipes other sessions on the default host socket.",
                    seg_raw[:120],
                    "Pass an isolated socket (`-L`/`-S`) or target a single session with `-t <name>`.",
                )
            ]
    return []


def check_process_signal_rules(command: str, segments: list[Any]) -> list[Finding]:
    """Evaluate `ASG-PROC-001..004` across parsed command segments."""
    findings: list[Finding] = []
    for idx, seg in enumerate(segments):
        raw_toks = (seg.executable, *seg.args) if seg.executable else tuple(seg.tokens)
        toks = _strip_leading_keywords(raw_toks)
        if not toks:
            continue
        exe, args = _bin_name(toks[0]), toks[1:]
        if exe in ("pgrep", "pkill"):
            findings.extend(_check_pgrep_pkill(exe, args, command, seg, idx, segments))
        elif exe == "kill":
            findings.extend(check_kill_targets(args, seg.raw))
        elif exe == "killall":
            findings.extend(_check_killall(args, seg.raw))
        elif exe == "tmux":
            findings.extend(_check_tmux(args, seg.raw))
    return findings
