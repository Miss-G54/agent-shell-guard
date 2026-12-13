"""Deterministic shell command segmenter, wrapper stripper, and subshell extractor."""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass

from agent_shell_guard.deobfuscate import (
    decode_ansi_c_quotes,
    expand_ifs_and_simple_vars,
    extract_heredocs,
)
from agent_shell_guard.parser_budget import MAX_PARSE_DEPTH, MAX_PIPELINE_SEGMENTS

_WRAPPER_BINS = frozenset(
    {
        "sudo",
        "doas",
        "env",
        "command",
        "builtin",
        "nohup",
        "setsid",
        "nice",
        "ionice",
        "stdbuf",
        "strace",
        "ltrace",
        "unshare",
        "chroot",
        "taskset",
        "chrt",
        "flock",
        "caffeinate",
        "time",
        "exec",
    }
)
_WRAPPER_VAL_OPTS = frozenset(
    {"-u", "--user", "-g", "--group", "-C", "-n", "-t", "-k", "-s", "-i", "-o", "-e", "-c", "-p", "-S", "-R"}
)
_CONTROL_PREFIXES = frozenset({"do", "then", "else", "elif", "!", "{", "}"})
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SHELL_C_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})


@dataclass(frozen=True)
class ParsedSegment:
    raw: str
    tokens: tuple[str, ...]
    executable: str
    args: tuple[str, ...]
    is_subshell: bool = False
    prev_sep: str = ""


def _unwrap_group(segment: str) -> str:
    """Strip one balanced outer shell grouping layer `( ... )` or `{ ...; }`."""
    cur = segment.strip()
    if len(cur) < 2:
        return cur
    if cur[0] == "(" and cur[-1] == ")":
        depth = 0
        in_s = False
        in_d = False
        balanced = True
        for idx, ch in enumerate(cur):
            if ch == "'" and not in_d:
                in_s = not in_s
            elif ch == '"' and not in_s:
                in_d = not in_d
            elif not in_s and not in_d:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0 and idx < len(cur) - 1:
                        balanced = False
                        break
        if balanced and depth == 0:
            return cur[1:-1].strip()
    if cur.startswith("{") and cur.endswith("}") and (len(cur) > 2 and cur[1] in " \t\n"):
        return cur[1:-1].strip().rstrip(";").strip()
    return cur


def extract_subshells(
    command: str,
    max_depth: int = MAX_PARSE_DEPTH,
    *,
    budget_hits: list[str] | None = None,
) -> list[str]:
    """Extract nested `$(...)`, `<(...)`, `>(...)`, and backtick subshell payloads without execution."""
    found: list[str] = []
    if not command:
        return found

    in_single = False
    in_double = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "\\" and not in_single and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single and ch in ("$", "<", ">") and i + 1 < n and command[i + 1] == "(":
            depth = 1
            start = i + 2
            j = start
            sub_s = False
            sub_d = False
            while j < n and depth > 0:
                c = command[j]
                if c == "\\" and not sub_s and j + 1 < n:
                    j += 2
                    continue
                if c == "'" and not sub_d:
                    sub_s = not sub_s
                elif c == '"' and not sub_s:
                    sub_d = not sub_d
                elif not sub_s and not sub_d:
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            if depth == 0:
                inner = command[start : j - 1].strip()
                if inner:
                    if max_depth <= 0:
                        if budget_hits is not None:
                            budget_hits.append(f"subshell nesting exceeds depth {MAX_PARSE_DEPTH}")
                        return found
                    found.append(inner)
                    found.extend(extract_subshells(inner, max_depth - 1, budget_hits=budget_hits))
                i = j
                continue
        if not in_single and ch == "`":
            j = i + 1
            while j < n:
                if command[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if command[j] == "`":
                    break
                j += 1
            if j < n:
                inner = command[i + 1 : j].strip()
                if inner:
                    if max_depth <= 0:
                        if budget_hits is not None:
                            budget_hits.append(f"backtick nesting exceeds depth {MAX_PARSE_DEPTH}")
                        return found
                    found.append(inner)
                i = j + 1
                continue
        i += 1
    return found


def split_pipeline_with_seps(command: str) -> list[tuple[str, str]]:
    """Split a shell command on unquoted control/pipeline separators, preserving each preceding separator."""
    if not command:
        return []
    segments: list[tuple[str, str]] = []
    buf: list[str] = []
    pending_sep = ""
    in_single = False
    in_double = False
    paren_depth = 0
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if ch == "\\" and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch == "(":
                paren_depth += 1
            elif ch == ")" and paren_depth > 0:
                paren_depth -= 1
            elif paren_depth == 0:
                two = command[i : i + 2]
                if two in ("&&", "||"):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append((pending_sep, seg))
                    buf = []
                    pending_sep = two
                    i += 2
                    continue
                if two == ">|":
                    buf.append(two)
                    i += 2
                    continue
                if two == "|&":
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append((pending_sep, seg))
                    buf = []
                    pending_sep = "|"
                    i += 2
                    continue
                if ch in (";", "|", "\n"):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append((pending_sep, seg))
                    buf = []
                    pending_sep = ch
                    i += 1
                    continue
        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append((pending_sep, tail))
    return segments


def split_pipeline_segments(command: str) -> list[str]:
    """Split a shell command on unquoted control/pipeline separators (`&&`, `||`, `;`, `|`, `\\n`)."""
    return [seg for _, seg in split_pipeline_with_seps(command)]


def _safe_shlex_split(segment: str) -> list[str]:
    try:
        return shlex.split(segment, comments=False, posix=True)
    except ValueError:
        return segment.split()


def strip_wrappers(tokens: list[str]) -> tuple[str, tuple[str, ...]]:
    """Strip leading shell keywords, env assignments, and wrapper binaries."""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok in _CONTROL_PREFIXES or _ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = os.path.basename(tok)
        if base in _WRAPPER_BINS:
            next_idx = idx + 1
            while next_idx < n and (
                tokens[next_idx].startswith("-") or (base == "env" and _ASSIGN_RE.match(tokens[next_idx]))
            ):
                opt = tokens[next_idx]
                if opt == "--":
                    next_idx += 1
                    break
                next_idx += 2 if opt in _WRAPPER_VAL_OPTS else 1
            if base in ("chroot", "flock") and next_idx < n:
                next_idx += 1  # skip rootdir or lockfile
            if next_idx >= n:
                return base, tuple(tokens[idx + 1 :])
            idx = next_idx
            continue
        if base == "timeout":
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                opt = tokens[idx]
                idx += 2 if opt in _WRAPPER_VAL_OPTS else 1
            if idx < n:
                idx += 1  # skip duration argument
            continue
        break
    if idx >= n:
        return "", ()
    return os.path.basename(tokens[idx]), tuple(tokens[idx + 1 :])


def _extract_shell_c_payload(exe: str, args: tuple[str, ...]) -> str | None:
    if exe == "eval" and args:
        return " ".join(args)
    if exe not in _SHELL_C_BINS:
        return None
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "<<<":
            return args[i + 1] if i + 1 < len(args) else None
        if tok.startswith("<<<") and len(tok) > 3:
            return tok[3:]
        if tok == "--":
            break
        if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
            return args[i + 1] if i + 1 < len(args) else None
        i += 1
    return None


def _extend_nested_segments(
    parsed: list[ParsedSegment],
    inner_segs: list[ParsedSegment],
    *,
    is_subshell: bool,
    max_segments: int,
    budget_hits: list[str] | None,
    keep_sep: str = "",
) -> bool:
    for inner in inner_segs:
        if len(parsed) >= max_segments:
            if budget_hits is not None:
                budget_hits.append(f"segment count exceeds {max_segments}")
            return False
        parsed.append(
            ParsedSegment(
                raw=inner.raw,
                tokens=inner.tokens,
                executable=inner.executable,
                args=inner.args,
                is_subshell=is_subshell or inner.is_subshell,
                prev_sep=inner.prev_sep or keep_sep,
            )
        )
    return True


def _append_segment_and_nested(
    parsed: list[ParsedSegment],
    raw: str,
    sep: str,
    *,
    is_subshell: bool,
    max_depth: int,
    max_segments: int,
    budget_hits: list[str] | None,
) -> None:
    if len(parsed) >= max_segments:
        if budget_hits is not None:
            budget_hits.append(f"segment count exceeds {max_segments}")
        return

    unwrapped = _unwrap_group(raw)
    if unwrapped != raw.strip():
        if max_depth <= 1:
            if budget_hits is not None:
                budget_hits.append(f"group nesting exceeds depth {MAX_PARSE_DEPTH}")
            return
        inner_segs, _, inner_hits = parse_command_with_budget(
            unwrapped, max_depth=max_depth - 1, max_segments=max_segments - len(parsed)
        )
        if budget_hits is not None:
            budget_hits.extend(inner_hits)
        _extend_nested_segments(
            parsed,
            inner_segs,
            is_subshell=is_subshell,
            max_segments=max_segments,
            budget_hits=budget_hits,
            keep_sep=sep,
        )
        return

    toks = _safe_shlex_split(unwrapped)
    while toks and toks[-1] == "}":
        toks.pop()
    exe, args = strip_wrappers(toks)
    parsed.append(
        ParsedSegment(
            raw=unwrapped,
            tokens=tuple(toks),
            executable=exe,
            args=args,
            is_subshell=is_subshell,
            prev_sep=sep,
        )
    )
    nested = _extract_shell_c_payload(exe, args)
    if nested:
        if max_depth <= 1:
            if budget_hits is not None:
                budget_hits.append(f"shell `-c`/`eval` nesting exceeds depth {MAX_PARSE_DEPTH}")
            return
        inner_segs, _, inner_hits = parse_command_with_budget(
            nested, max_depth=max_depth - 1, max_segments=max_segments - len(parsed)
        )
        if budget_hits is not None:
            budget_hits.extend(inner_hits)
        _extend_nested_segments(
            parsed,
            inner_segs,
            is_subshell=True,
            max_segments=max_segments,
            budget_hits=budget_hits,
        )


def parse_command_with_budget(
    command: str,
    max_depth: int = MAX_PARSE_DEPTH,
    *,
    max_segments: int = MAX_PIPELINE_SEGMENTS,
) -> tuple[list[ParsedSegment], dict[str, str], list[str]]:
    """Parse a shell string into segments, inline heredoc bodies, and budget-exceeded reasons."""
    parsed: list[ParsedSegment] = []
    budget_hits: list[str] = []
    if not command:
        return parsed, {}, budget_hits
    if max_depth <= 0:
        return parsed, {}, [f"nesting exceeds depth {MAX_PARSE_DEPTH}"]

    hd = extract_heredocs(command)
    normalized = expand_ifs_and_simple_vars(decode_ansi_c_quotes(hd.stripped_command))

    for sep, raw in split_pipeline_with_seps(normalized):
        _append_segment_and_nested(
            parsed,
            raw,
            sep,
            is_subshell=False,
            max_depth=max_depth,
            max_segments=max_segments,
            budget_hits=budget_hits,
        )
        if budget_hits:
            return parsed, hd.inline_files, budget_hits

    for sub in extract_subshells(normalized, max_depth=max_depth - 1, budget_hits=budget_hits):
        if budget_hits:
            return parsed, hd.inline_files, budget_hits
        for sep, raw in split_pipeline_with_seps(sub):
            _append_segment_and_nested(
                parsed,
                raw,
                sep,
                is_subshell=True,
                max_depth=max_depth,
                max_segments=max_segments,
                budget_hits=budget_hits,
            )
            if budget_hits:
                return parsed, hd.inline_files, budget_hits

    for body in hd.exec_bodies:
        if max_depth <= 1:
            budget_hits.append(f"heredoc nesting exceeds depth {MAX_PARSE_DEPTH}")
            return parsed, hd.inline_files, budget_hits
        inner_segs, _, inner_hits = parse_command_with_budget(
            body, max_depth=max_depth - 1, max_segments=max_segments - len(parsed)
        )
        budget_hits.extend(inner_hits)
        if not _extend_nested_segments(
            parsed, inner_segs, is_subshell=True, max_segments=max_segments, budget_hits=budget_hits
        ) or budget_hits:
            return parsed, hd.inline_files, budget_hits

    return parsed, hd.inline_files, budget_hits


def parse_command_with_heredocs(
    command: str, max_depth: int = MAX_PARSE_DEPTH
) -> tuple[list[ParsedSegment], dict[str, str]]:
    """Parse a shell string into segments plus inline heredoc-redirected script bodies."""
    parsed, inline_files, _ = parse_command_with_budget(command, max_depth=max_depth)
    return parsed, inline_files


def parse_command(command: str, max_depth: int = MAX_PARSE_DEPTH) -> list[ParsedSegment]:
    """Parse a shell string into top-level, subshell, `sh -c`/`eval`/`<<<`, and heredoc segments."""
    segments, _ = parse_command_with_heredocs(command, max_depth=max_depth)
    return segments
