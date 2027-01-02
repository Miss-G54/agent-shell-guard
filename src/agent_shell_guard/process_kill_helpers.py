"""Helper detectors for `kill` targets (`ASG-PROC-004`) and `pgrep -f` kill sinks (`ASG-PROC-001`)."""
from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

from agent_shell_guard.models import Finding, Severity

__all__ = [
    "check_kill_targets",
    "comm_truncation_reason",
    "parse_kill_invocation",
    "pgrep_feeds_kill_sink",
]

_SHELL_PREFIX_TOKENS = frozenset({"!", "until", "while", "if", "elif", "then", "do", "else"})
_KILL_SIG_RE = re.compile(r"^(?:SIG)?[A-Za-z][A-Za-z0-9+-]*$")
_VAR_PGREP_ASSIGN_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*=(?:\"\$\(|\$\(|`)\s*pgrep\b")
_XARGS_KILL_VAL_FLAGS = frozenset({"-L", "-n", "-P", "-s", "-E", "-d", "-a", "-R", "-J", "-I"})
_DANGEROUS_KILL_TARGETS = frozenset({"-1", "0", "-0", "1"})
_LINUX_TASK_COMM_MAX_BYTES = 15
_BRACE_QUANT_RE = re.compile(r"\{(\d+)(?:,\d*)?\}")
_ZERO_WIDTH_ESCAPES = frozenset({"b", "B", "A", "Z", "<", ">"})
_CLASS_SHORTHAND_ESCAPES = frozenset({"d", "D", "w", "W", "s", "S"})


def _bin_name(tok: str) -> str:
    return PurePosixPath(tok).name if "/" in tok else tok


def _strip_leading_keywords(tokens: tuple[str, ...]) -> tuple[str, ...]:
    idx = 0
    while idx < len(tokens) and tokens[idx] in _SHELL_PREFIX_TOKENS:
        idx += 1
    return tokens[idx:]


def parse_kill_invocation(args: tuple[str, ...]) -> tuple[bool, list[str]]:
    """Return `(is_destructive, pid_targets)` for POSIX/util-linux `kill`."""
    sig_seen = False
    is_zero_sig = False
    after_dd = False
    targets: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if after_dd:
            targets.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if not targets and tok in ("-l", "-L", "--list", "--table"):
            return False, []
        if not targets and tok in ("-s", "-n", "--signal"):
            sig_seen = True
            if i + 1 < len(args):
                is_zero_sig = args[i + 1].strip().upper() in ("0", "SIGNULL", "NULL")
                i += 2
            else:
                i += 1
            continue
        if not targets and tok.startswith("--signal="):
            sig_seen = True
            is_zero_sig = tok.split("=", 1)[1].strip().upper() in ("0", "SIGNULL", "NULL")
            i += 1
            continue
        if not targets and tok in ("-q", "--queue", "--timeout"):
            i += 2
            continue
        if not targets and (tok.startswith("--queue=") or tok in ("-a", "--all", "-p", "--pid", "--verbose")):
            i += 1
            continue
        if not targets and not sig_seen and tok.startswith("-") and len(tok) > 1:
            spec = tok[1:]
            if spec.isdigit() or _KILL_SIG_RE.match(spec):
                sig_seen = True
                is_zero_sig = spec == "0" or spec.upper() in ("SIGNULL", "NULL")
                i += 1
                continue
        targets.append(tok)
        i += 1
    return (not is_zero_sig), targets


def _xargs_invokes_destructive_kill(args: tuple[str, ...]) -> bool:
    """Return True if `xargs` or `parallel` wraps a destructive `kill` invocation."""
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            i += 1
            break
        if tok.startswith("--"):
            if "=" not in tok and tok in ("--max-args", "--max-lines", "--max-procs", "--replace"):
                i += 2
            else:
                i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            i += 2 if tok in _XARGS_KILL_VAL_FLAGS else 1
            continue
        break
    if i >= len(args) or _bin_name(args[i]) != "kill":
        return False
    destructive, _ = parse_kill_invocation(args[i + 1 :])
    return destructive


def pgrep_feeds_kill_sink(seg_index: int, seg: Any, segments: list[Any], command: str) -> bool:
    """Return True when a self-matching `pgrep -f` feeds PIDs directly into destructive `kill`."""
    if getattr(seg, "is_subshell", False):
        has_var_assign = bool(_VAR_PGREP_ASSIGN_RE.search(command))
        for other in segments:
            otoks = _strip_leading_keywords(
                (other.executable, *other.args) if other.executable else tuple(other.tokens)
            )
            if not otoks or _bin_name(otoks[0]) != "kill":
                continue
            destructive, _ = parse_kill_invocation(otoks[1:])
            if not destructive:
                continue
            oraw = getattr(other, "raw", "")
            if "pgrep" in oraw or (has_var_assign and "$" in oraw):
                return True
    in_pipe = False
    for j in range(seg_index + 1, len(segments)):
        nxt = segments[j]
        sep = getattr(nxt, "prev_sep", "")
        if sep in ("|", "|&"):
            in_pipe = True
        elif not in_pipe:
            break
        ntoks = _strip_leading_keywords(
            (nxt.executable, *nxt.args) if nxt.executable else tuple(nxt.tokens)
        )
        if not ntoks:
            continue
        nexe, nargs = _bin_name(ntoks[0]), ntoks[1:]
        if nexe in ("xargs", "parallel") and _xargs_invokes_destructive_kill(nargs):
            return True
        if nexe == "kill":
            destructive, _ = parse_kill_invocation(nargs)
            if destructive:
                return True
        if sep not in ("|", "|&") and nexe not in ("read", "do", "while"):
            break
    return False


def check_kill_targets(args: tuple[str, ...], seg_raw: str) -> list[Finding]:
    """Block destructive `kill` targeting broadcast `-1`, process group `0`, or PID `1`."""
    destructive, targets = parse_kill_invocation(args)
    if not destructive or not targets:
        return []
    for raw_t in targets:
        t = raw_t.strip()
        if t not in _DANGEROUS_KILL_TARGETS:
            continue
        if t == "-1":
            desc = "Broadcast `kill ... -1` signals every process owned by the current user/root."
        elif t in ("0", "-0"):
            desc = "Process-group `kill ... 0` signals the entire current process group (self-kill risk)."
        else:
            desc = "PID-1 `kill ... 1` signals container/system init and terminates the runtime."
        return [
            Finding(
                "ASG-PROC-004",
                Severity.CRITICAL,
                "process",
                desc,
                seg_raw[:120],
                "Target an explicit non-init PID (`$!`, pidfile) or use `kill -0` for liveness checks.",
            )
        ]
    return []


def _skip_char_class(text: str, start: int) -> int | None:
    """Return index right after closing `]` of a `[...]` class, or None if unclosed."""
    n = len(text)
    i = start + 1
    if i < n and text[i] == "^":
        i += 1
    if i < n and text[i] == "]":
        i += 1
    while i < n:
        if text[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if text[i] == "]":
            return i + 1
        i += 1
    return None


def _strip_outer_anchors(pattern: str) -> str:
    core = pattern
    while core.startswith("^"):
        core = core[1:]
    while core.endswith("$"):
        bs = 0
        k = len(core) - 2
        while k >= 0 and core[k] == "\\":
            bs += 1
            k -= 1
        if bs % 2 == 1:
            break
        core = core[:-1]
    return core


def comm_truncation_reason(pattern: str) -> str | None:
    """Return explanation if `pgrep`/`pkill` pattern cannot match Linux `/proc/<pid>/comm` without `-f`."""
    if not pattern:
        return None
    if "/" in pattern:
        return "contains '/' path separator (Linux /proc/<pid>/comm stores basename only; requires -f)"

    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "[":
            nxt = _skip_char_class(pattern, i)
            if nxt is None:
                return None
            i = nxt
            continue
        if ch in (" ", "\t"):
            return (
                "contains argv whitespace without -f "
                "(/proc/<pid>/comm matches process name only, not arguments)"
            )
        i += 1

    core = _strip_outer_anchors(pattern)
    if not core:
        return None

    # Conservative zero-FP guard: skip alternations, sub-groups, or runtime shell vars.
    i, n = 0, len(core)
    while i < n:
        ch = core[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "[":
            nxt = _skip_char_class(core, i)
            if nxt is None:
                return None
            i = nxt
            continue
        if ch in ("|", "(", "$"):
            return None
        i += 1

    min_bytes = 0
    i, n = 0, len(core)
    while i < n:
        ch = core[i]
        if ch == "[":
            nxt = _skip_char_class(core, i)
            if nxt is None:
                return None
            atom_bytes = 1
            i = nxt
        elif ch == "\\" and i + 1 < n:
            esc = core[i + 1]
            i += 2
            if esc in _ZERO_WIDTH_ESCAPES:
                continue
            atom_bytes = 1 if esc in _CLASS_SHORTHAND_ESCAPES else len(esc.encode("utf-8"))
        elif ch == ".":
            atom_bytes = 1
            i += 1
        elif ch in ("^", "$"):
            i += 1
            continue
        else:
            atom_bytes = len(ch.encode("utf-8"))
            i += 1

        min_repeat = 1
        if i < n:
            q = core[i]
            if q in ("?", "*"):
                min_repeat = 0
                i += 1
                if i < n and core[i] == "?":
                    i += 1
            elif q == "+":
                min_repeat = 1
                i += 1
                if i < n and core[i] == "?":
                    i += 1
            elif q == "{":
                m = _BRACE_QUANT_RE.match(core, i)
                if m is not None:
                    min_repeat = int(m.group(1))
                    i = m.end()
                    if i < n and core[i] == "?":
                        i += 1
        min_bytes += atom_bytes * min_repeat

    if min_bytes > _LINUX_TASK_COMM_MAX_BYTES:
        return (
            f"requires >= {min_bytes} bytes, exceeding Linux TASK_COMM_LEN "
            "(15-byte /proc/<pid>/comm limit; silently matches 0 processes without -f)"
        )
    return None
