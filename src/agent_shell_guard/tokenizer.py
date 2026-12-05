"""Deterministic shell command segmenter, wrapper stripper, and subshell extractor."""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass

_SHELL_SEP_RE = re.compile(r"\s*(?:&&|\|\||[;\n|])\s*")
_WRAPPER_BINS = frozenset({"sudo", "env", "command", "nohup", "nice", "ionice", "time", "exec"})
_WRAPPER_VAL_OPTS = frozenset({"-u", "--user", "-g", "--group", "-C", "-n", "-t", "-k", "-s"})
_CONTROL_PREFIXES = frozenset({"do", "then", "else", "elif", "!", "{"})
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")


@dataclass(frozen=True)
class ParsedSegment:
    raw: str
    tokens: tuple[str, ...]
    executable: str
    args: tuple[str, ...]
    is_subshell: bool = False
    prev_sep: str = ""


def extract_subshells(command: str, max_depth: int = 4) -> list[str]:
    """Extract nested `$(...)` and backtick subshell payloads without executing anything."""
    found: list[str] = []
    if not command or max_depth <= 0:
        return found

    # Extract $(...) with balanced parenthesis tracking while respecting single quotes.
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
                    found.append(inner)
                    found.extend(extract_subshells(inner, max_depth - 1))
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
    """Strip leading shell keywords, env assignments, and wrapper binaries (`sudo`, `env`, `timeout`)."""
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
                next_idx += 2 if opt in _WRAPPER_VAL_OPTS else 1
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


_SHELL_C_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})


def _extract_shell_c_payload(exe: str, args: tuple[str, ...]) -> str | None:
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
            if i + 1 < len(args):
                return args[i + 1]
            return None
        if not tok.startswith("-"):
            # Keep scanning for a trailing here-string (`sh script <<< ...` or `bash <<< ...`)
            i += 1
            continue
        i += 1
    return None


def parse_command(command: str, max_depth: int = 4) -> list[ParsedSegment]:
    """Parse a shell string into top-level segments plus subshell and `sh -c`/`<<<` nested segments."""
    parsed: list[ParsedSegment] = []
    if not command or max_depth <= 0:
        return parsed

    for sep, raw in split_pipeline_with_seps(command):
        toks = _safe_shlex_split(raw)
        exe, args = strip_wrappers(toks)
        parsed.append(
            ParsedSegment(
                raw=raw,
                tokens=tuple(toks),
                executable=exe,
                args=args,
                is_subshell=False,
                prev_sep=sep,
            )
        )
        nested = _extract_shell_c_payload(exe, args)
        if nested:
            for inner in parse_command(nested, max_depth - 1):
                parsed.append(
                    ParsedSegment(
                        raw=inner.raw,
                        tokens=inner.tokens,
                        executable=inner.executable,
                        args=inner.args,
                        is_subshell=True,
                        prev_sep=inner.prev_sep,
                    )
                )

    for sub in extract_subshells(command, max_depth=max_depth):
        for sep, raw in split_pipeline_with_seps(sub):
            toks = _safe_shlex_split(raw)
            exe, args = strip_wrappers(toks)
            parsed.append(
                ParsedSegment(
                    raw=raw,
                    tokens=tuple(toks),
                    executable=exe,
                    args=args,
                    is_subshell=True,
                    prev_sep=sep,
                )
            )
            nested = _extract_shell_c_payload(exe, args)
            if nested:
                for inner in parse_command(nested, max_depth - 1):
                    parsed.append(
                        ParsedSegment(
                            raw=inner.raw,
                            tokens=inner.tokens,
                            executable=inner.executable,
                            args=inner.args,
                            is_subshell=True,
                            prev_sep=inner.prev_sep,
                        )
                    )
    return parsed
