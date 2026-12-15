"""Clean-room extraction of secondary shell payloads (`trap`, `find`, `parallel`, `alias`, pipe-fed)."""
from __future__ import annotations

import re
import shlex
from collections.abc import Sequence
from typing import Any

from agent_shell_guard.wrapper_strip import _SHELL_C_BINS, safe_shlex_split

_ALIAS_DEF_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]*)=(.*)$")
_PROCSUB_TRIGGER_RE = re.compile(r"(?:^|\s)(?:\.|source|--rcfile=?|--init-file=?)\s*<\(")
_SHELL_VAL_OPTS = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
_XARGS_SIMPLE_VAL_OPTS = frozenset(
    {
        "-L", "-n", "-P", "-s", "-E", "-d", "-a", "-R", "-J",
        "--max-args", "--max-lines", "--max-procs", "--max-chars",
        "--eof", "--delimiter", "--arg-file",
    }
)
_PARALLEL_VAL_OPTS = frozenset(
    {
        "-j", "--jobs", "-n", "-N", "--max-args", "-L", "-I", "-d", "--delimiter",
        "-E", "--eof", "-S", "--sshlogin", "--slf", "--arg-file", "--results",
        "--workdir", "--tagstring", "--block", "--recstart", "--recend",
    }
)


def _split_top_level_seq(command: str) -> list[tuple[str, str]]:
    """Split shell string on unquoted `;`, `\\n`, `&&`, `||` preserving delimiters."""
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    pending = ""
    in_s = False
    in_d = False
    depth = 0
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "\\" and not in_s and i + 1 < n:
            buf.append(command[i : i + 2])
            i += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif depth == 0:
                two = command[i : i + 2]
                if two in ("&&", "||"):
                    parts.append((pending, "".join(buf)))
                    buf = []
                    pending = two
                    i += 2
                    continue
                if ch in (";", "\n"):
                    parts.append((pending, "".join(buf)))
                    buf = []
                    pending = ch
                    i += 1
                    continue
        buf.append(ch)
        i += 1
    parts.append((pending, "".join(buf)))
    return parts


def expand_inline_aliases(command: str) -> str:
    """Expand inline `alias name='value'` commands for subsequent segments."""
    if "alias" not in command:
        return command
    aliases: dict[str, str] = {}
    rebuilt: list[str] = []
    changed = False
    for sep, chunk in _split_top_level_seq(command):
        if sep:
            rebuilt.append(sep)
        stripped = chunk.lstrip()
        lead_ws = chunk[: len(chunk) - len(stripped)]
        toks = safe_shlex_split(stripped) if stripped else []
        if toks and toks[0] == "alias":
            for tok in toks[1:]:
                if tok.startswith("-"):
                    continue
                m = _ALIAS_DEF_RE.match(tok)
                if m and len(m.group(2)) <= 128 and len(aliases) < 24:
                    aliases[m.group(1)] = m.group(2)
            rebuilt.append(chunk)
            continue
        if toks and aliases and toks[0] in aliases:
            tail = stripped[len(toks[0]) :]
            rebuilt.append(f"{lead_ws}{aliases[toks[0]]}{tail}")
            changed = True
            continue
        rebuilt.append(chunk)
    return "".join(rebuilt) if changed else command


def _extract_emitter_text(exe: str, args: Sequence[str]) -> str:
    """Reconstruct text emitted on stdout by `echo` or `printf`."""
    exe_l = exe.lower()
    if exe_l == "echo":
        i = 0
        while (
            i < len(args)
            and args[i].startswith("-")
            and len(args[i]) > 1
            and set(args[i][1:]).issubset({"n", "e", "E"})
        ):
            i += 1
        return " ".join(args[i:])
    if exe_l == "printf":
        pos: list[str] = []
        i = 0
        while i < len(args):
            if args[i] == "-v":
                i += 2
                continue
            if args[i] == "--":
                pos.extend(args[i + 1 :])
                break
            pos.append(args[i])
            i += 1
        if not pos:
            return ""
        raw = pos[0] if len(pos) == 1 else " ".join(pos[1:])
        return raw.replace("\\n", "\n")
    return ""


def _extract_triggered_procsubs(raw: str) -> list[str]:
    """Extract balanced `<(...)` payloads fed into `source`/`.` or `--rcfile`/`--init-file`."""
    if "<(" not in raw:
        return []
    out: list[str] = []
    for m in _PROCSUB_TRIGGER_RE.finditer(raw):
        start = m.end()
        depth = 1
        j = start
        in_s = False
        in_d = False
        n = len(raw)
        while j < n and depth > 0:
            ch = raw[j]
            if ch == "\\" and not in_s and j + 1 < n:
                j += 2
                continue
            if ch == "'" and not in_d:
                in_s = not in_s
            elif ch == '"' and not in_s:
                in_d = not in_d
            elif not in_s and not in_d:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            j += 1
        if depth == 0:
            inner = raw[start : j - 1].strip()
            toks = safe_shlex_split(inner)
            if toks and toks[0].lower() in ("echo", "printf"):
                emitted = _extract_emitter_text(toks[0], toks[1:])
                if emitted:
                    out.append(emitted)
            elif inner:
                out.append(inner)
    return out


def _extract_trap_payloads(args: tuple[str, ...]) -> list[str]:
    pos: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            pos.extend(args[i + 1 :])
            break
        if tok in ("-p", "-l"):
            return []
        if tok.startswith("-") and len(tok) > 1:
            i += 1
            continue
        pos.append(tok)
        i += 1
    if len(pos) >= 2 and pos[0] not in ("", "-"):
        return [pos[0]]
    return []


def _extract_parallel_payloads(args: tuple[str, ...]) -> list[str]:
    if ":::" not in args:
        return []
    sep_idx = args.index(":::")
    i = 0
    cmd_toks: list[str] = []
    while i < sep_idx:
        tok = args[i]
        if tok == "--":
            cmd_toks.extend(args[i + 1 : sep_idx])
            break
        if tok in _PARALLEL_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        cmd_toks = list(args[i:sep_idx])
        break
    vals = [v for v in args[sep_idx + 1 :] if v and v != ":::"][:8]
    if not vals:
        return []
    if not cmd_toks:
        return vals
    tmpl = (
        cmd_toks[0]
        if len(cmd_toks) == 1 and any(c.isspace() for c in cmd_toks[0])
        else shlex.join(cmd_toks)
    )
    if "{}" in tmpl:
        return [tmpl.replace("{}", v) for v in vals]
    return [tmpl]


def extract_extra_payloads(exe: str, args: tuple[str, ...], raw: str = "") -> list[str]:
    """Extract secondary commands from `source`/`.`, `--rcfile`, `trap`, `find -exec`, `parallel`."""
    exe_l = exe.lower()
    if exe_l in ("source", "."):
        out: list[str] = []
        for i, tok in enumerate(args):
            if tok == "<<<" and i + 1 < len(args):
                out.append(args[i + 1])
            elif tok.startswith("<<<") and len(tok) > 3:
                out.append(tok[3:])
        out.extend(_extract_triggered_procsubs(raw))
        return out
    if exe_l in _SHELL_C_BINS:
        return _extract_triggered_procsubs(raw)
    if exe_l == "trap":
        return _extract_trap_payloads(args)
    if exe_l == "find":
        cmds: list[str] = []
        i = 0
        while i < len(args):
            if args[i] in ("-exec", "-execdir", "-ok", "-okdir"):
                j = i + 1
                toks: list[str] = []
                while j < len(args) and args[j] not in (";", "+"):
                    toks.append(args[j])
                    j += 1
                if toks:
                    cmds.append(shlex.join(toks))
                i = j + 1
            else:
                i += 1
        return cmds
    if exe_l == "parallel":
        return _extract_parallel_payloads(args)
    return []


def _is_stdin_shell(args: tuple[str, ...]) -> bool:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            i += 1
            break
        if tok == "-c" or tok.startswith("--command"):
            return False
        if tok in _SHELL_VAL_OPTS:
            i += 2
            continue
        if tok in ("-", "/dev/stdin"):
            return True
        if tok.startswith("-"):
            if not tok.startswith("--") and "c" in tok[1:]:
                return False
            i += 1
            continue
        return False
    return i >= len(args) or args[i] in ("-", "/dev/stdin")


def _substitute_xargs_pipe(emitted: str, args: tuple[str, ...]) -> list[str]:
    rep: str | None = None
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            i += 1
            break
        if tok == "-I" and i + 1 < len(args):
            rep = args[i + 1]
            i += 2
            continue
        if tok.startswith("-I") and len(tok) > 2:
            rep = tok[2:]
            i += 1
            continue
        if tok == "--replace" and i + 1 < len(args):
            rep = args[i + 1]
            i += 2
            continue
        if tok in ("-i", "--replace"):
            rep = "{}"
            i += 1
            continue
        if tok.startswith("--replace="):
            rep = tok.split("=", 1)[1] or "{}"
            i += 1
            continue
        if tok in _XARGS_SIMPLE_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    if rep is None or i >= len(args):
        return []
    val = emitted.strip()
    if not val:
        return []
    sub_toks = [t.replace(rep, val) for t in args[i:]]
    return [shlex.join(sub_toks)]


def extract_pipe_fed_payloads(segments: Sequence[Any]) -> list[str]:
    """Extract payloads piped from `echo`/`printf` into stdin shells or `xargs -I` templates."""
    extra: list[str] = []
    for idx in range(len(segments) - 1):
        src, dst = segments[idx], segments[idx + 1]
        if dst.prev_sep != "|" or dst.is_subshell != src.is_subshell:
            continue
        if src.executable.lower() not in ("echo", "printf"):
            continue
        emitted = _extract_emitter_text(src.executable, src.args)
        if not emitted.strip():
            continue
        dst_exe = dst.executable.lower()
        if dst_exe in _SHELL_C_BINS and _is_stdin_shell(dst.args):
            extra.append(emitted)
        elif dst_exe == "xargs":
            extra.extend(_substitute_xargs_pipe(emitted, dst.args))
    return extra
