"""Network pipe-to-shell, secret exfiltration, and headless TTY hang rules."""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_NET_CLIENTS = frozenset({"curl", "wget"})
_NET_SINKS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "scp"})
_SHELL_INTERPRETERS = frozenset(
    {"sh", "bash", "zsh", "dash", "fish", "ksh", "python", "python3", "perl", "ruby", "node"}
)
_SUBSHELL_EXEC_BINS = _SHELL_INTERPRETERS | frozenset({"eval", "source", "."})
_SECRET_PATH_RE = re.compile(
    r"(?:^|[\s=@:'\"/])(?:\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|id_ed25519|\.ssh/"
    r"|\.aws/credentials|/etc/shadow|\.netrc|\.pgpass)(?:$|[\s'\":])"
)
_INTERACTIVE_BINS = frozenset({"vim", "vi", "nvim", "nano", "less", "more", "htop", "watch"})


def check_network_secrets_and_tty(command: str, segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    top = [s for s in segments if not s.is_subshell]
    sub_has_net_client = any(s.is_subshell and s.executable in _NET_CLIENTS for s in segments)

    # Check exact pipe relations (`|`) between adjacent segments (no false positives across `&&`/`;`)
    for i in range(len(segments) - 1):
        cur, nxt = segments[i], segments[i + 1]
        if nxt.prev_sep != "|" or cur.is_subshell != nxt.is_subshell:
            continue
        if cur.executable in _NET_CLIENTS and nxt.executable in _SHELL_INTERPRETERS:
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    f"Piping `{cur.executable}` into `{nxt.executable}` runs unverified remote code.",
                    f"{cur.raw} | {nxt.raw}",
                    "Download the script, verify its SHA-256 checksum, inspect it, then execute.",
                )
            )
        if (
            cur.executable == "base64"
            and any(t in ("-d", "--decode", "-D") for t in cur.args)
            and nxt.executable in _SHELL_INTERPRETERS
        ):
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    f"Piping decoded base64 into `{nxt.executable}` executes obfuscated payloads.",
                    f"{cur.raw} | {nxt.raw}",
                    "Decode to a file and inspect plain text before executing.",
                )
            )
        if cur.executable in ("env", "printenv") and nxt.executable in _NET_SINKS:
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    f"Piping `{cur.executable}` to `{nxt.executable}` risks leaking environment secrets.",
                    f"{cur.raw} | {nxt.raw}",
                    "Never stream raw environment variables to external network commands.",
                )
            )

    if sub_has_net_client:
        for seg in top:
            if seg.executable in _SUBSHELL_EXEC_BINS:
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        f"Executing remote output via `{seg.executable}` subshell/process substitution.",
                        seg.raw,
                        "Download, verify checksum, and inspect before executing.",
                    )
                )

    for seg in segments:
        if seg.executable in _NET_SINKS and _SECRET_PATH_RE.search(seg.raw):
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    f"Network command `{seg.executable}` references sensitive credential file path.",
                    seg.raw,
                    "Remove credential file references from outbound network calls.",
                )
            )
        if seg.executable in _INTERACTIVE_BINS:
            findings.append(
                Finding(
                    "ASG-TTY-001",
                    Severity.WARN,
                    "tty",
                    f"Interactive tool `{seg.executable}` may hang a headless agent terminal.",
                    seg.raw,
                    "Use non-interactive alternatives (`cat`, `head`, `sed`, `ps`) instead.",
                )
            )
        elif seg.executable == "top" and not any(t in ("-b", "--batch") for t in seg.args):
            findings.append(
                Finding(
                    "ASG-TTY-001",
                    Severity.WARN,
                    "tty",
                    "`top` without `-b` (batch mode) hangs headless shells.",
                    seg.raw,
                    "Use `top -b -n 1` or `ps aux`.",
                )
            )
    return findings
