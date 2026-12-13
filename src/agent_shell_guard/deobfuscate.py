"""Deterministic shell de-obfuscation, variable folding, and heredoc extraction."""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass

_SIMPLE_ESCAPE_MAP = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}

_HEREDOC_START_RE = re.compile(r"<<(-?)\s*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([A-Za-z_][A-Za-z0-9_.-]*))")
_HEREDOC_SHELL_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:(?:sudo|env|command|nohup|setsid|doas)\s+)*"
    r"(?:[\w./-]+/)?(?:sh|bash|zsh|dash|ksh|ash)\b"
)
_HEREDOC_PYTHON_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:(?:sudo|env|command|nohup|setsid|doas)\s+)*"
    r"(?:[\w./-]+/)?python(?:\d+(?:\.\d+)*)?\b"
)
_HEREDOC_INLINE_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:(?:sudo|env|command|nohup|setsid|doas)\s+)*"
    r"(?:[\w./-]+/)?(node|nodejs|bun|deno|tsx|ts-node|perl(?:\d+(?:\.\d+)*)?|ruby(?:\d+(?:\.\d+)*)?)\b"
)
_HEREDOC_REDIR_RE = re.compile(
    r"(?:>>?|>\||\btee\s+(?:(?:-a|--append)\s+)?)\s*['\"]?([^\s'\"|;&<>]+)['\"]?"
)
_LITERAL_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_DECL_PREFIXES = frozenset({"export", "local", "readonly", "declare", "typeset"})
_RESERVED_VARS = frozenset({"HOME", "PATH", "USER", "PWD", "OLDPWD", "SHELL", "IFS", "TERM", "TMPDIR"})
_IFS_RE = re.compile(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])")
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_PARAM_DEFAULT_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?[-=])([^$`{}]{1,64})\}")
_MAX_FOLDED_VARS = 24


@dataclass(frozen=True)
class HeredocResult:
    stripped_command: str
    exec_bodies: tuple[str, ...]
    inline_files: dict[str, str]


def _unescape_ansi_c(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = raw[i + 1]
        if nxt in _SIMPLE_ESCAPE_MAP:
            out.append(_SIMPLE_ESCAPE_MAP[nxt])
            i += 2
        elif nxt == "x":
            hex_part = raw[i + 2 : i + 4]
            m = re.match(r"^[0-9A-Fa-f]{1,2}", hex_part)
            if m:
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
            else:
                out.append("\\x")
                i += 2
        elif nxt in ("u", "U"):
            width = 4 if nxt == "u" else 8
            m = re.match(rf"^[0-9A-Fa-f]{{1,{width}}}", raw[i + 2 : i + 2 + width])
            if m:
                cp = int(m.group(0), 16)
                out.append(chr(cp) if 0 <= cp <= 0x10FFFF else "")
                i += 2 + len(m.group(0))
            else:
                out.append("\\" + nxt)
                i += 2
        elif nxt in "01234567":
            m = re.match(r"^[0-7]{1,3}", raw[i + 1 : i + 4])
            val = int(m.group(0), 8) if m else 0
            out.append(chr(val & 0xFF))
            i += 1 + (len(m.group(0)) if m else 1)
        elif nxt == "c" and i + 2 < n:
            ctrl_ch = raw[i + 2]
            out.append(chr(ord(ctrl_ch.upper()) & 0x1F))
            i += 3
        else:
            out.append(nxt)
            i += 2
    return "".join(out)


def decode_ansi_c_quotes(command: str) -> str:
    """Decode unquoted Bash ANSI-C literals ($'\\x72\\x6d') into single-quoted literals."""
    if "$'" not in command:
        return command
    out: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "\\" and not in_single and i + 1 < n:
            out.append(command[i : i + 2])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            out.append(ch)
            i += 1
            continue
        if not in_single and not in_double and ch == "$" and i + 1 < n and command[i + 1] == "'":
            j = i + 2
            while j < n:
                if command[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if command[j] == "'":
                    break
                j += 1
            if j < n:
                decoded = _unescape_ansi_c(command[i + 2 : j])
                out.append(shlex.quote(decoded))
                i = j + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _replace_outside_single_quotes(text: str, replacer) -> str:
    out: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and not in_single and i + 1 < n:
            buf.append(text[i : i + 2])
            i += 2
            continue
        if ch == "'" and not in_double:
            if not in_single:
                if buf:
                    out.append(replacer("".join(buf), False))
                    buf = []
                in_single = True
                out.append(ch)
            else:
                in_single = False
                out.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            if buf:
                out.append(replacer("".join(buf), in_double))
                buf = []
            in_double = not in_double
            out.append(ch)
            i += 1
            continue
        if in_single:
            out.append(ch)
        else:
            buf.append(ch)
        i += 1
    if buf:
        out.append(replacer("".join(buf), in_double))
    return "".join(out)


def _subst_known_vars(chunk: str, env: dict[str, str]) -> str:
    def _one_default(match: re.Match[str]) -> str:
        key, op, default = match.group(1), match.group(2), match.group(3)
        if key in _RESERVED_VARS:
            return match.group(0)
        if key in env and (env[key] or not op.startswith(":")):
            return env[key]
        return default

    res = _PARAM_DEFAULT_RE.sub(_one_default, chunk)
    if not env:
        return res

    def _one_var(match: re.Match[str]) -> str:
        key = match.group(1) or match.group(2)
        return env.get(key, match.group(0))

    return _VAR_REF_RE.sub(_one_var, res)


def expand_ifs_and_simple_vars(command: str) -> str:
    """Expand unquoted $IFS/${IFS} to spaces, fold chained literal vars, and resolve ${var:-def}."""
    if "$" not in command:
        return command

    def _ifs_sub(chunk: str, in_double: bool) -> str:
        if in_double or "IFS" not in chunk:
            return chunk
        return _IFS_RE.sub(" ", chunk)

    expanded = _replace_outside_single_quotes(command, _ifs_sub)

    env: dict[str, str] = {}
    for piece in re.split(r"[;\n]|&&|\|\|", expanded):
        part = piece.strip()
        if not part:
            continue
        try:
            toks = shlex.split(part, posix=True)
        except ValueError:
            toks = part.split()
        idx = 0
        has_decl = bool(toks and toks[0] in _DECL_PREFIXES)
        if has_decl:
            idx = 1
            while idx < len(toks) and toks[idx].startswith("-"):
                idx += 1
        for tok in toks[idx:]:
            m = _LITERAL_ASSIGN_RE.match(tok)
            if not m:
                break
            name, val = m.group(1), m.group(2)
            if name in _RESERVED_VARS or "`" in val:
                continue
            if "$" in val:
                val = _subst_known_vars(val, env)
            if "$" in val:
                continue
            if len(val) <= 128 and len(env) < _MAX_FOLDED_VARS:
                env[name] = val

    if not env and not _PARAM_DEFAULT_RE.search(expanded):
        return expanded

    return _replace_outside_single_quotes(expanded, lambda chunk, _d: _subst_known_vars(chunk, env))


def extract_heredocs(command: str) -> HeredocResult:
    """Strip multiline heredoc bodies and collect executable or script-redirected payloads."""
    if "<<" not in command or "\n" not in command:
        return HeredocResult(command, (), {})

    lines = command.splitlines()
    kept_lines: list[str] = []
    exec_bodies: list[str] = []
    inline_files: dict[str, str] = {}

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        kept_lines.append(line)
        cleaned_for_match = line.replace("<<<", "   ")
        matches = list(_HEREDOC_START_RE.finditer(cleaned_for_match))
        i += 1
        if not matches:
            continue
        is_shell = bool(_HEREDOC_SHELL_RE.search(line))
        is_python = bool(_HEREDOC_PYTHON_RE.search(cleaned_for_match))
        inline_m = None if (is_shell or is_python) else _HEREDOC_INLINE_RE.search(cleaned_for_match)
        redir_targets = [m.group(1) for m in _HEREDOC_REDIR_RE.finditer(cleaned_for_match)]

        for m in matches:
            strip_tabs = m.group(1) == "-"
            delim = m.group(2) or m.group(3) or m.group(4) or ""
            body_lines: list[str] = []
            while i < n:
                cur = lines[i]
                i += 1
                cmp_line = cur.lstrip("\t") if strip_tabs else cur
                if cmp_line.strip() == delim:
                    break
                body_lines.append(cur.lstrip("\t") if strip_tabs else cur)
            body = "\n".join(body_lines).strip()
            if not body:
                continue
            if is_shell:
                exec_bodies.append(body)
            elif is_python:
                inline_files[f"<heredoc:python:{len(inline_files)}>.py"] = body
            elif inline_m is not None:
                inline_files[f"<heredoc:inline:{inline_m.group(1)}:{len(inline_files)}>"] = body
            for tgt in redir_targets:
                inline_files[tgt] = body
                inline_files[os.path.basename(tgt)] = body

    return HeredocResult("\n".join(kept_lines), tuple(exec_bodies), inline_files)
