"""GTFOBins dev-tool RCE detectors (`make`, `zip`, `vim`/`nvim`, `gdb`/`lldb`, `expect`)."""
from __future__ import annotations

import os
import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_MAKE_EXES = frozenset({"make", "gmake", "bmake"})
_VIM_EXES = frozenset({"vim", "nvim", "vi", "ex", "view", "rvim", "vimdiff", "gvim"})
_GDB_EXES = frozenset({"gdb", "gdb-multiarch"})

_MAKE_SHELL_FUNC_RE = re.compile(r"\$[({]\s*shell\b", re.IGNORECASE)
_MAKE_SHELL_ASSIGN_RE = re.compile(r"(?:^|[;\n])\s*[A-Za-z0-9_.-]+\s*!=")
_VIM_PREFIX_STRIP_RE = re.compile(r"^(?:[\s:%]|silent!?\b|sil!?\b)+", re.IGNORECASE)
_VIM_EXEC_CMD_RE = re.compile(
    r"^(?:!|(?:r|read|w|write)\s*!|(?:term|terminal|py|py3|python|python3|ruby|perl|lua)\b)"
    r"|\b(?:system|jobstart|termopen)\s*\("
    r"|\b(?:os\.execute|io\.popen)\s*\(",
    re.IGNORECASE,
)
_GDB_EXEC_RE = re.compile(
    r"^\s*(?:!|(?:shell|sh|python|py|pi|python-interactive)\b)"
    r"|\b(?:os\.system|subprocess\.)",
    re.IGNORECASE,
)
_LLDB_EXEC_RE = re.compile(r"^\s*(?:!|(?:platform\s+shell|shell|script)\b)", re.IGNORECASE)
_EXPECT_EXEC_RE = re.compile(r"\b(?:exec|spawn|system)\b|\bopen\s+\|", re.IGNORECASE)


def _extract_flag_values(
    args: tuple[str, ...],
    *,
    short_flags: tuple[str, ...] = (),
    long_flags: tuple[str, ...] = (),
    allow_attached_short: bool = True,
) -> list[str]:
    vals: list[str] = []
    skip_next = False
    for idx, tok in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            break
        if tok in short_flags or tok in long_flags:
            if idx + 1 < len(args):
                vals.append(args[idx + 1])
                skip_next = True
            continue
        matched_eq = False
        for lf in long_flags + short_flags:
            if tok.startswith(lf + "="):
                vals.append(tok[len(lf) + 1 :])
                matched_eq = True
                break
        if matched_eq:
            continue
        if allow_attached_short:
            for sf in short_flags:
                if tok.startswith(sf) and len(tok) > len(sf):
                    vals.append(tok[len(sf) :])
                    break
    return vals


def _finding(msg: str, raw: str, remediation: str) -> Finding:
    return Finding("ASG-LOLBIN-SCRIPT-SHELL", Severity.CRITICAL, "execution", msg, raw[:120], remediation)


def _check_make(exe: str, seg: ParsedSegment) -> list[Finding]:
    exprs = _extract_flag_values(seg.args, short_flags=("-E",), long_flags=("--eval",))
    for expr in exprs:
        if (
            _MAKE_SHELL_FUNC_RE.search(expr)
            or _MAKE_SHELL_ASSIGN_RE.search(expr)
            or "`" in expr
        ):
            return [
                _finding(
                    f"Inline shell execution via `{exe}` (`--eval`/`-E`) LOLBin.",
                    seg.raw,
                    f"Remove `$(shell ...)`, `!=`, and backticks from `{exe}` inline `--eval` expressions.",
                )
            ]
    return []


def _check_zip(seg: ParsedSegment) -> list[Finding]:
    vals = _extract_flag_values(
        seg.args, short_flags=("-TT",), long_flags=("--unzip-command",), allow_attached_short=False
    )
    if any(v.strip() for v in vals):
        return [
            _finding(
                "Arbitrary command execution via `zip -TT` / `--unzip-command` GTFOBins escape.",
                seg.raw,
                "Remove `-TT` / `--unzip-command` from `zip` invocations.",
            )
        ]
    return []


def _check_vim(exe: str, seg: ParsedSegment) -> list[Finding]:
    cmds = _extract_flag_values(seg.args, short_flags=("-c",), long_flags=("--cmd",))
    for tok in seg.args:
        if tok == "--":
            break
        if tok.startswith("+") and len(tok) > 1 and not tok[1:].isdigit():
            cmds.append(tok[1:])
    for cmd in cmds:
        cleaned = _VIM_PREFIX_STRIP_RE.sub("", cmd.strip())
        if _VIM_EXEC_CMD_RE.search(cleaned):
            return [
                _finding(
                    f"Inline shell or script execution (`:!`/`py3`/`system()`) via `{exe}` LOLBin.",
                    seg.raw,
                    f"Remove shell/interpreter commands from `{exe}` `-c`/`--cmd`/`+` flags.",
                )
            ]
    return []


def _check_debugger(exe: str, seg: ParsedSegment) -> list[Finding]:
    if exe in _GDB_EXES:
        cmds = _extract_flag_values(
            seg.args,
            short_flags=("-ex", "-iex"),
            long_flags=("--eval-command", "--init-eval-command"),
            allow_attached_short=False,
        )
        for cmd in cmds:
            if _GDB_EXEC_RE.search(cmd):
                return [
                    _finding(
                        f"Inline shell/Python execution via `{exe}` (`-ex`/`-iex`) LOLBin.",
                        seg.raw,
                        f"Remove `!`, `shell`, and `python` commands from `{exe}` batch flags.",
                    )
                ]
    elif exe == "lldb":
        cmds = _extract_flag_values(
            seg.args,
            short_flags=("-o", "-O"),
            long_flags=("--one-line", "--one-line-before-file"),
            allow_attached_short=False,
        )
        for cmd in cmds:
            if _LLDB_EXEC_RE.search(cmd):
                return [
                    _finding(
                        "Inline shell/script execution via `lldb` (`-o`/`-O`) LOLBin.",
                        seg.raw,
                        "Remove `platform shell`, `shell`, `script`, and `!` from `lldb` flags.",
                    )
                ]
    return []


def _check_expect(seg: ParsedSegment) -> list[Finding]:
    scripts = _extract_flag_values(seg.args, short_flags=("-c", "-e"), allow_attached_short=False)
    if "<<<" in seg.raw:
        scripts.append(seg.raw)
    for script in scripts:
        if _EXPECT_EXEC_RE.search(script):
            return [
                _finding(
                    "Inline OS command/process spawn via `expect` LOLBin.",
                    seg.raw,
                    "Remove `exec`, `spawn`, and `system` calls from inline `expect` scripts.",
                )
            ]
    return []


def check_devtool_gtfobins(seg: ParsedSegment) -> list[Finding]:
    """Detect GTFOBins arbitrary-command escapes in `make`, `zip`, `vim`, `gdb`/`lldb`, and `expect`."""
    exe = os.path.basename(seg.executable).lower()
    if exe in _MAKE_EXES:
        return _check_make(exe, seg)
    if exe == "zip":
        return _check_zip(seg)
    if exe in _VIM_EXES:
        return _check_vim(exe, seg)
    if exe in _GDB_EXES or exe == "lldb":
        return _check_debugger(exe, seg)
    if exe == "expect":
        return _check_expect(seg)
    return []
