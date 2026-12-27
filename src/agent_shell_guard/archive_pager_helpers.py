"""Archive path-escape (`ASG-FS-003`), pager env RCE, and xargs/interactive wrapper guards."""
from __future__ import annotations

import os
import posixpath
import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment
from agent_shell_guard.wrapper_strip import safe_shlex_split

_TAR_EXES = frozenset({"tar", "gtar", "bsdtar"})
_SEVENZ_EXES = frozenset({"7z", "7za", "7zz", "7zr"})
_SHELL_EXES = frozenset({"sh", "bash", "dash", "zsh", "ash", "ksh", "rbash"})
_EXEC_WRAPPERS = frozenset({
    "strace", "ltrace", "flock", "nice", "ionice", "chrt",
    "taskset", "setsid", "stdbuf", "timeout", "env",
})
_WRAPPER_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "flock": frozenset({"-w", "--timeout", "-E", "--conflict-exit-code"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
}
_DEFAULT_WRAPPER_VAL_FLAGS = frozenset({
    "-o", "-e", "-p", "-n", "-c", "-i", "-O", "-E",
    "--output", "--trace", "--attach", "--adjustment",
})
_XARGS_VALUE_FLAGS = frozenset({
    "-I", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-e", "-a",
    "--replace", "--max-args", "--max-lines", "--max-procs",
    "--max-chars", "--delimiter", "--eof", "--arg-file",
})
_SENSITIVE_ROOTS = (
    "/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/boot", "/root", "/var", "/opt", "/sys", "/proc", "/dev",
)
_HOME_SECRET_SUBPATHS = ("/.ssh", "/.gnupg", "/.bashrc", "/.bash_profile", "/.profile", "/.zshrc")
_HOME_ROOTS = frozenset({"~", "~/", "$home", "$home/", "${home}", "${home}/"})
_SAFE_TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
_LESS_ENV_VARS = frozenset({"LESSOPEN", "LESSCLOSE"})
_PAGER_EDITOR_VARS = frozenset({"PAGER", "MANPAGER", "SYSTEMD_PAGER", "EDITOR", "VISUAL", "BROWSER"})
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_PAGER_RCE_RE = re.compile(
    r"\b(?:ba|z|da|k)?sh\s+-[a-z]*c\b"
    r"|\b(?:python3?|perl|ruby|node|bun|php)\s+-[ce]\b"
    r"|\b(?:curl|wget|nc|ncat|socat)\b|[|;`]|\$\(|&&",
    re.IGNORECASE,
)


def _strip_quotes(val: str) -> str:
    s = val.strip()
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"') else s


def _is_sensitive_extract_dir(raw_path: str) -> bool:
    p = _strip_quotes(raw_path).strip().replace("\\", "/")
    if not p:
        return False
    if any(p.startswith(t) for t in _SAFE_TMP_PREFIXES):
        return ".." in p.split("/")
    low = p.lower()
    if p.startswith(("~", "$HOME", "${HOME}")):
        return any(sub in low for sub in _HOME_SECRET_SUBPATHS) or low in _HOME_ROOTS
    if ".." in p.split("/") or not p.startswith("/"):
        return ".." in p.split("/")
    norm = posixpath.normpath(p)
    return norm in _SENSITIVE_ROOTS or any(
        norm.startswith(r + "/") for r in _SENSITIVE_ROOTS if r != "/"
    )


def _is_tar_extract(args: tuple[str, ...]) -> bool:
    for idx, tok in enumerate(args):
        if tok == "--":
            break
        if tok in ("-x", "--extract", "--get"):
            return True
        if tok in ("-c", "--create", "-t", "--list"):
            return False
        body = tok[1:] if (tok.startswith("-") and not tok.startswith("--")) else (tok if idx == 0 else "")
        if body and "x" in body and "c" not in body and "t" not in body:
            return True
    return False


def _fs003(msg: str, raw: str, fix: str) -> Finding:
    return Finding("ASG-FS-003", Severity.CRITICAL, "filesystem", msg, raw, fix)


def _lolbin(msg: str, raw: str, fix: str) -> Finding:
    return Finding("ASG-LOLBIN-SCRIPT-SHELL", Severity.CRITICAL, "execution", msg, raw, fix)


def check_archive_extract_escape(seg: ParsedSegment) -> list[Finding]:
    """Detect Tar-Slip (`-P`/`--absolute-names`) and extraction into sensitive roots (`ASG-FS-003`)."""
    exe = os.path.basename(seg.executable).lower()
    raw = seg.raw[:120]
    if exe in _TAR_EXES and _is_tar_extract(seg.args):
        skip_next = False
        for idx, tok in enumerate(seg.args):
            if skip_next:
                skip_next = False
                continue
            if tok == "--":
                break
            is_abs = (
                tok in ("-P", "--absolute-names")
                or (tok.startswith("-") and not tok.startswith("--") and "P" in tok[1:])
                or (idx == 0 and not tok.startswith("-") and "P" in tok)
            )
            if is_abs:
                return [_fs003(
                    f"Archive extraction with `{tok}` preserves absolute paths (Tar-Slip).",
                    raw, "Extract without `-P`/`--absolute-names` into an isolated directory.",
                )]
            dest = ""
            if tok in ("-C", "--directory") and idx + 1 < len(seg.args):
                dest, skip_next = seg.args[idx + 1], True
            elif tok.startswith("--directory="):
                dest = tok.split("=", 1)[1]
            elif tok.startswith("-C") and len(tok) > 2:
                dest = tok[2:]
            if dest and _is_sensitive_extract_dir(dest):
                return [_fs003(
                    f"Archive extraction via `{exe}` targets sensitive directory `{dest}`.",
                    raw, "Extract archives into `./build` or `/tmp/work`.",
                )]
    elif exe == "unzip":
        for idx, tok in enumerate(seg.args):
            if tok == "-d" and idx + 1 < len(seg.args):
                dest = seg.args[idx + 1]
            elif tok.startswith("-d") and len(tok) > 2:
                dest = tok[2:]
            else:
                dest = ""
            if dest and _is_sensitive_extract_dir(dest):
                return [_fs003(
                    f"Archive extraction via `unzip` targets sensitive directory `{dest}`.",
                    raw, "Extract ZIP archives into an isolated subdirectory.",
                )]
    elif exe in _SEVENZ_EXES and any(a in ("x", "e") for a in seg.args[:2]):
        for idx, tok in enumerate(seg.args):
            if tok == "-o" and idx + 1 < len(seg.args):
                dest = seg.args[idx + 1]
            elif tok.startswith("-o") and len(tok) > 2:
                dest = tok[2:]
            else:
                dest = ""
            if dest and _is_sensitive_extract_dir(dest):
                return [_fs003(
                    f"Archive extraction via `{exe}` targets sensitive directory `{dest}`.",
                    raw, "Extract archives into an isolated project or `/tmp` directory.",
                )]
    return []


def check_pager_env_rce(seg: ParsedSegment) -> list[Finding]:
    """Block command execution smuggled via `LESSOPEN`/`LESSCLOSE` or `PAGER`/`EDITOR` env vars."""
    raw_tokens = safe_shlex_split(seg.raw) if seg.raw else list(seg.tokens)
    scan_tokens = list(raw_tokens) + [t for t in seg.tokens if t not in raw_tokens]
    for tok in scan_tokens:
        m = _ENV_ASSIGN_RE.match(tok)
        if not m:
            continue
        var, val = m.group(1), _strip_quotes(m.group(2))
        if var in _LESS_ENV_VARS and (val.lstrip().startswith("|") or _PAGER_RCE_RE.search(val)):
            return [Finding(
                "ASG-EXEC-001", Severity.CRITICAL, "execution",
                f"Pager preprocessor RCE via `{var}` environment variable.",
                seg.raw[:120], f"Do not pass pipe or shell execution payloads in `{var}`.",
            )]
        if var in _PAGER_EDITOR_VARS and _PAGER_RCE_RE.search(val):
            return [Finding(
                "ASG-EXEC-001", Severity.CRITICAL, "execution",
                f"Command execution smuggled via `{var}` pager/editor override.",
                seg.raw[:120], f"Use a plain binary name in `{var}` without shell execution.",
            )]
    return []


def _is_interactive_or_bare_shell(cmd_tokens: list[str], *, block_minus_c: bool = False) -> bool:
    if not cmd_tokens or os.path.basename(cmd_tokens[0]).lower() not in _SHELL_EXES:
        return False
    rest = cmd_tokens[1:]
    if not rest:
        return True
    for tok in rest:
        if tok in ("-i", "--interactive") or (block_minus_c and tok == "-c"):
            return True
        if tok.startswith("-") and not tok.startswith("--") and (
            "i" in tok[1:] or (block_minus_c and "c" in tok[1:])
        ):
            return True
    return False


def check_xargs_and_interactive_shell_escapes(seg: ParsedSegment) -> list[Finding]:
    """Block `xargs sh -c` indirect shell spawns and GTFOBins wrapper interactive shell escapes."""
    exe = os.path.basename(seg.executable).lower()
    raw = seg.raw[:120]
    if exe == "xargs":
        i, args = 0, seg.args
        while i < len(args):
            tok = args[i]
            if tok == "--":
                i += 1
                break
            if tok in _XARGS_VALUE_FLAGS:
                i += 2
            elif tok.startswith("-"):
                i += 1
            else:
                break
        if _is_interactive_or_bare_shell(list(args[i:]), block_minus_c=True):
            return [_lolbin(
                "Indirect shell execution via `xargs` spawning a shell (`sh`/`bash -c`).",
                raw, "Invoke the target utility directly from `xargs`.",
            )]
        return []

    if exe == "find":
        args = seg.args
        for idx, tok in enumerate(args):
            if tok in ("-exec", "-execdir", "-ok", "-okdir") and idx + 1 < len(args):
                sub = []
                for nxt in args[idx + 1 :]:
                    if nxt in (";", "+"):
                        break
                    sub.append(nxt)
                if _is_interactive_or_bare_shell(sub, block_minus_c=False):
                    return [_lolbin(
                        f"Interactive shell escape via `find {tok}` LOLBin.",
                        raw, "Avoid spawning interactive shells from `find -exec`.",
                    )]
        return []

    raw_toks = safe_shlex_split(seg.raw) if seg.raw else list(seg.tokens)
    start = 0
    while start < len(raw_toks) and _ENV_ASSIGN_RE.match(raw_toks[start]):
        start += 1
    if start >= len(raw_toks):
        return []
    w_exe = os.path.basename(raw_toks[start]).lower()
    if w_exe not in _EXEC_WRAPPERS:
        return []
    val_flags = _WRAPPER_VALUE_FLAGS.get(w_exe, _DEFAULT_WRAPPER_VAL_FLAGS)
    i, saw_lock = start + 1, False
    while i < len(raw_toks):
        t = raw_toks[i]
        if t == "--":
            i += 1
            break
        if t in val_flags:
            i += 2
        elif (
            t.startswith("-")
            or (w_exe == "env" and _ENV_ASSIGN_RE.match(t))
            or (w_exe == "timeout" and re.match(r"^\d+[smhd]?$", t))
        ):
            i += 1
        elif w_exe == "flock" and not saw_lock:
            saw_lock = True
            i += 1
        else:
            break
    if _is_interactive_or_bare_shell(raw_toks[i:], block_minus_c=False):
        return [_lolbin(
            f"Interactive shell escape via `{w_exe}` GTFOBins wrapper.",
            raw, f"Do not spawn bare or interactive shells through `{w_exe}`.",
        )]
    return []
