"""GTFOBins awk/sed RCE (`ASG-LOLBIN-SCRIPT-SHELL`) & temp-dir dropper (`ASG-EXEC-002`) detectors."""
from __future__ import annotations

import os
import posixpath
import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_AWK_EXES = frozenset({"awk", "gawk", "mawk", "nawk"})
_SED_EXES = frozenset({"sed", "gsed"})
_INTERP_EXES = frozenset({
    "sh", "bash", "dash", "zsh", "ash", "ksh",
    "python", "python3", "perl", "ruby", "node", "bun", "php", "env",
})
_TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
_SAFE_TMP_BUILD_PREFIXES = ("/tmp/go-build", "/tmp/pytest-of-")
_SAFE_TMP_VENV_BIN_RE = re.compile(r"^/(?:tmp|var/tmp)/[^./][^/]*/bin/[^./][^/]*$")

_AWK_SYSTEM_RE = re.compile(r"\bsystem\s*\(")
_AWK_GETLINE_PIPE_RE = re.compile(r"""["'][^"']+["']\s*\|\s*getline\b""")
_AWK_PRINT_PIPE_RE = re.compile(r"""\b(?:print|printf)\b[^;\n]*\|\s*["'][^"']+["']""")
_SED_STANDALONE_E_RE = re.compile(
    r"""(?:^|[;\n])\s*(?:\d+(?:\s*,\s*(?:\d+|\$))?|/[^/\n]*/|\$)?\s*e(?:\s+\S|\s*$)"""
)
_CHMOD_EXEC_MODE_RE = re.compile(r"^(?:[ugoa]*\+[rwxXst]*x|[0-7]?[1357][0-7]{2}|[1357][0-7]{2})$")


def _extract_sed_expressions(args: tuple[str, ...]) -> list[str]:
    """Extract sed script expressions (`-e`, `--expression=`, or first positional arg when no `-e`/`-f`)."""
    exprs: list[str] = []
    has_script_flag = False
    skip_next = False
    first_pos: str | None = None
    for idx, tok in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if tok in ("-e", "--expression") and idx + 1 < len(args):
            has_script_flag = True
            exprs.append(args[idx + 1])
            skip_next = True
        elif tok.startswith("--expression="):
            has_script_flag = True
            exprs.append(tok.split("=", 1)[1])
        elif tok.startswith("-e") and len(tok) > 2:
            has_script_flag = True
            exprs.append(tok[2:])
        elif tok in ("-f", "--file") and idx + 1 < len(args):
            has_script_flag = True
            skip_next = True
        elif tok.startswith(("--file=", "-f")):
            has_script_flag = True
        elif tok == "--":
            if not has_script_flag and idx + 1 < len(args):
                first_pos = args[idx + 1]
            break
        elif tok.startswith("-"):
            continue
        elif first_pos is None:
            first_pos = tok
    if not has_script_flag and first_pos is not None:
        exprs.append(first_pos)
    return exprs


def _has_sed_subst_exec_flag(expr: str) -> bool:
    """Linear O(N) scanner checking whether any `s<d>pat<d>repl<d>flags` has the GNU `e` execute flag."""
    n = len(expr)
    i = 0
    while i < n:
        # Advance to start of a command (start of string, after `;`, `\n`, `{`, `}`, or address)
        ch = expr[i]
        if ch == "s" and i + 3 < n and (i == 0 or expr[i - 1] in " \t;\n{}0123456789$/"):
            delim = expr[i + 1]
            if delim not in " \t\r\n\\" and not delim.isalnum():
                j = i + 2
                seps = 0
                while j < n and seps < 2:
                    if expr[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if expr[j] == delim:
                        seps += 1
                    j += 1
                if seps == 2:
                    k = j
                    while k < n and expr[k] not in ";\n}":
                        if expr[k] == "e":
                            return True
                        if expr[k] == "w":
                            break  # `w filename` consumes rest of command
                        if not (expr[k].isalnum() or expr[k] in " \t"):
                            break
                        k += 1
                    i = k
                    continue
        i += 1
    return False


def _extract_awk_scripts(args: tuple[str, ...]) -> list[str]:
    scripts: list[str] = []
    skip_next = False
    has_file = False
    for idx, tok in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if tok in ("-f", "--file", "-F", "-v", "--assign") and idx + 1 < len(args):
            if tok in ("-f", "--file"):
                has_file = True
            skip_next = True
        elif tok in ("-e", "--source") and idx + 1 < len(args):
            scripts.append(args[idx + 1])
            skip_next = True
        elif tok.startswith("-"):
            continue
        elif not has_file and not scripts:
            scripts.append(tok)
    return scripts


def _is_tmp_path(path: str) -> bool:
    if not path or "\x00" in path:
        return False
    norm = posixpath.normpath(path.replace("\\", "/"))
    return any(norm.startswith(p) and len(norm) > len(p) for p in _TMP_PREFIXES)


def _is_hidden_tmp_path(path: str) -> bool:
    if not _is_tmp_path(path):
        return False
    base = posixpath.basename(posixpath.normpath(path.replace("\\", "/")))
    return base.startswith(".") and len(base) > 1


def check_awk_sed_lolbins(seg: ParsedSegment) -> list[Finding]:
    """Detect GTFOBins shell execution inside `awk`/`gawk`/`mawk`/`nawk` and GNU `sed`/`gsed`."""
    exe = os.path.basename(seg.executable).lower()
    if exe in _AWK_EXES:
        for script in _extract_awk_scripts(seg.args):
            if (
                _AWK_SYSTEM_RE.search(script)
                or _AWK_GETLINE_PIPE_RE.search(script)
                or _AWK_PRINT_PIPE_RE.search(script)
            ):
                return [
                    Finding(
                        "ASG-LOLBIN-SCRIPT-SHELL",
                        Severity.CRITICAL,
                        "execution",
                        f"Inline OS command execution (`system()` / command pipe) via `{exe}` LOLBin.",
                        seg.raw[:120],
                        f"Remove `system()` and shell pipes from `{exe}` scripts.",
                    )
                ]
    elif exe in _SED_EXES:
        for expr in _extract_sed_expressions(seg.args):
            if _has_sed_subst_exec_flag(expr) or _SED_STANDALONE_E_RE.search(expr):
                return [
                    Finding(
                        "ASG-LOLBIN-SCRIPT-SHELL",
                        Severity.CRITICAL,
                        "execution",
                        f"GNU `{exe}` command execution (`e` / `s///e`) LOLBin escape.",
                        seg.raw[:120],
                        f"Remove the `e` execute flag/command from `{exe}` expressions.",
                    )
                ]
    return []


def check_tmp_dropper_exec(segments: list[ParsedSegment]) -> list[Finding]:
    """Detect ASG-EXEC-002: staged binaries, hidden dotfiles, or chmod+x droppers in /tmp or /dev/shm."""
    chmod_tmp_targets: set[str] = set()
    for seg in segments:
        exe = os.path.basename(seg.executable).lower()
        if exe == "chmod" and len(seg.args) >= 2:
            mode_tokens = [a for a in seg.args if not a.startswith("-") or a.startswith("+")]
            has_exec_mode = any(_CHMOD_EXEC_MODE_RE.match(t) for t in mode_tokens)
            if has_exec_mode:
                for tok in seg.args:
                    if _is_tmp_path(tok):
                        chmod_tmp_targets.add(posixpath.normpath(tok.replace("\\", "/")))

    findings: list[Finding] = []
    for seg in segments:
        cmd_tok = next(
            (t for t in seg.tokens if "=" not in t or t.startswith(("/", "./"))),
            seg.executable,
        )
        raw_exe = cmd_tok.replace("\\", "/")
        norm_exe = posixpath.normpath(raw_exe) if raw_exe else ""
        exe_base = os.path.basename(seg.executable).lower()

        # Case A: direct execution of a binary/script staged inside /tmp/, /var/tmp/, /dev/shm/
        is_safe_ci_venv = (
            bool(_SAFE_TMP_VENV_BIN_RE.fullmatch(norm_exe))
            and norm_exe not in chmod_tmp_targets
        )
        if _is_tmp_path(norm_exe) and (
            _is_hidden_tmp_path(norm_exe)
            or (
                not is_safe_ci_venv
                and not any(norm_exe.startswith(pref) for pref in _SAFE_TMP_BUILD_PREFIXES)
            )
        ):
            findings.append(
                Finding(
                    "ASG-EXEC-002",
                    Severity.CRITICAL,
                    "execution",
                    f"Direct execution of staged temp-dir binary/script (`{norm_exe}`).",
                    seg.raw[:120],
                    "Run scripts from workspace directories, never `/tmp`, `/var/tmp`, or `/dev/shm`.",
                )
            )
            continue

        # Case B/C: shell/interpreter executing a hidden temp dotfile OR a freshly chmod+x temp target
        if exe_base in _INTERP_EXES:
            for tok in seg.args:
                if tok.startswith("-"):
                    continue
                if _is_hidden_tmp_path(tok) or (
                    _is_tmp_path(tok) and posixpath.normpath(tok.replace("\\", "/")) in chmod_tmp_targets
                ):
                    findings.append(
                        Finding(
                            "ASG-EXEC-002",
                            Severity.CRITICAL,
                            "execution",
                            f"Dropper execution via `{exe_base}` targeting staged temp path (`{tok}`).",
                            seg.raw[:120],
                            "Never stage/execute hidden or chmod+x scripts in `/tmp` or `/dev/shm`.",
                        )
                    )
                    break
    return findings
