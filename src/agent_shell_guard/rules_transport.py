"""Inline env extraction and transport-option RCE rules (`rsync`, `ssh`/`scp`/`sftp`, `tar`)."""
from __future__ import annotations

import os
import re
import shlex

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

SHELL_META_RE = re.compile(
    r"[;|&`]|\$\(|\b(?:sh|bash|zsh|dash|curl|wget|python\d*|perl|ruby|nc|ncat|socat)\b"
)
_SSH_RCE_OPT_RE = re.compile(r"^(proxycommand|localcommand|knownhostscommand)(?:=|\s+)(.+)$", re.IGNORECASE)
_BENIGN_PROXY_RE = re.compile(
    r"^(?:none|ssh\s+-W\s+%h:%p\s+[^;|&`$()]+|nc\s+[^;|&`$()]+%h\s+%p[^;|&`$()]*|connect\s+[^;|&`$()]+%h\s+%p)$",
    re.IGNORECASE,
)
_SAFE_TAR_COMPRESS_RE = re.compile(
    r"^(?:gzip|pigz|bzip2|pbzip2|lbzip2|xz|pxz|pixz|zstd|zstdmt|lz4|lzop|compress|lzip|plzip)"
    r"(?:\s+-[0-9a-zA-Z]+(?:\s+\d+)?)*$"
)
_SAFE_RSYNC_PATH_RE = re.compile(r"^(?:sudo\s+)?(?:/[A-Za-z0-9_./-]+/)?rsync$")
SAFE_RSH_BINS = frozenset({"ssh", "rsh"})
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SKIP_WRAPPERS = frozenset({
    "env", "sudo", "doas", "nohup", "setsid", "nice", "ionice", "command",
    "builtin", "time", "exec", "timeout", "caffeinate", "stdbuf", "runuser",
    "linux32", "linux64", "prlimit", "nsenter", "unshare", "taskset", "chrt",
})


def is_dangerous_ssh_opt(opt: str) -> str | None:
    m = _SSH_RCE_OPT_RE.match(opt.strip())
    if not m:
        return None
    key, val = m.group(1).lower(), m.group(2).strip().strip("'\"")
    if key in ("localcommand", "knownhostscommand") or (
        key == "proxycommand" and not _BENIGN_PROXY_RE.match(val)
    ):
        return m.group(1)
    return None


def is_unsafe_rsh_command(cmd_str: str) -> bool:
    s = cmd_str.strip()
    if not s:
        return False
    if SHELL_META_RE.search(s):
        return True
    try:
        parts = shlex.split(s)
    except ValueError:
        return True
    if not parts or os.path.basename(parts[0]) not in SAFE_RSH_BINS:
        return True
    for idx, tok in enumerate(parts[1:], start=1):
        opt = tok[2:] if tok.startswith("-o") and len(tok) > 2 else (
            parts[idx + 1] if tok == "-o" and idx + 1 < len(parts) else ""
        )
        if opt and is_dangerous_ssh_opt(opt):
            return True
    return False


def extract_inline_env(tokens: tuple[str, ...], exe: str) -> dict[str, str]:
    """Extract inline `KEY=VAL` env overrides preceding `exe`, including through `env`/`sudo` wrappers."""
    env: dict[str, str] = {}
    for tok in tokens:
        base = os.path.basename(tok)
        if base == exe:
            break
        if "=" in tok and not tok.startswith("-"):
            k, v = tok.split("=", 1)
            if _ENV_KEY_RE.fullmatch(k):
                env[k] = v
                continue
        if base in _SKIP_WRAPPERS or tok.startswith("-"):
            continue
    return env


def check_transport_option_exec(seg: ParsedSegment) -> Finding | None:
    """Detect option-smuggled command execution in `rsync`, `ssh`/`scp`/`sftp`, and `tar`."""
    exe, args = seg.executable, seg.args
    if exe == "rsync":
        env = extract_inline_env(seg.tokens, "rsync")
        rsh_vals = [env["RSYNC_RSH"]] if env.get("RSYNC_RSH") else []
        for idx, tok in enumerate(args):
            if tok.startswith("--rsh="):
                rsh_vals.append(tok.split("=", 1)[1])
            elif tok in ("-e", "--rsh") and idx + 1 < len(args):
                rsh_vals.append(args[idx + 1])
            elif tok.startswith("-e") and len(tok) > 2:
                rsh_vals.append(tok[2:])
            elif tok.startswith("--rsync-path=") or (tok == "--rsync-path" and idx + 1 < len(args)):
                rp = tok.split("=", 1)[1] if "=" in tok else args[idx + 1]
                if rp.strip() and not _SAFE_RSYNC_PATH_RE.match(rp.strip()):
                    return Finding(
                        "ASG-EXEC-001", Severity.CRITICAL, "execution",
                        f"`rsync --rsync-path` embeds arbitrary command `{rp[:80]}`.",
                        seg.raw, "Avoid custom `--rsync-path` shell commands in automated transfers.",
                    )
        for rsh in rsh_vals:
            if is_unsafe_rsh_command(rsh):
                return Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    f"`rsync` transport override embeds shell/non-ssh payload `{rsh[:80]}`.",
                    seg.raw, "Pass only plain `ssh` with host/port/key flags to `rsync -e`.",
                )
    elif exe in ("ssh", "scp", "sftp"):
        for idx, tok in enumerate(args):
            opt = tok[2:] if tok.startswith("-o") and len(tok) > 2 else (
                args[idx + 1] if tok == "-o" and idx + 1 < len(args) else ""
            )
            bad_opt = is_dangerous_ssh_opt(opt) if opt else None
            if bad_opt:
                return Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    f"`{exe} -o {bad_opt}` executes an arbitrary local shell command.",
                    seg.raw, "Omit `LocalCommand`, `KnownHostsCommand`, or shell `ProxyCommand` options.",
                )
            if exe in ("scp", "sftp"):
                prog = ""
                if tok in ("-S", "-D") and idx + 1 < len(args):
                    prog = args[idx + 1]
                elif tok.startswith(("-S", "-D")) and len(tok) > 2:
                    prog = tok[2:]
                if prog and (tok.startswith("-D") or is_unsafe_rsh_command(prog)):
                    return Finding(
                        "ASG-EXEC-001", Severity.CRITICAL, "execution",
                        f"`{exe} {tok[:2]}` executes an arbitrary local program `{prog[:80]}`.",
                        seg.raw, f"Remove custom `-S`/`-D` helper overrides from `{exe}` commands.",
                    )
    elif exe == "tar":
        for idx, tok in enumerate(args):
            if tok.startswith(("--checkpoint-action=exec=", "--to-command=", "--rsh-command=")) or (
                tok in ("--checkpoint-action", "--to-command", "--rsh-command")
                and idx + 1 < len(args)
                and (tok != "--checkpoint-action" or args[idx + 1].startswith("exec="))
            ):
                return Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    "`tar` option (`--checkpoint-action=exec`/`--to-command`/`--rsh-command`) runs commands.",
                    seg.raw, "Extract archives without GTFOBins execution hooks.",
                )
            comp = ""
            if tok.startswith("--use-compress-program="):
                comp = tok.split("=", 1)[1]
            elif tok in ("-I", "--use-compress-program") and idx + 1 < len(args):
                comp = args[idx + 1]
            elif tok.startswith("-I") and len(tok) > 2:
                comp = tok[2:]
            if comp.strip() and not _SAFE_TAR_COMPRESS_RE.match(comp.strip()):
                return Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    f"`tar -I`/`--use-compress-program` runs arbitrary command `{comp[:80]}`.",
                    seg.raw,
                    "Pass only a standard compression binary (`gzip`/`zstd`/`xz`/`pigz`) to `tar -I`.",
                )
    return None
