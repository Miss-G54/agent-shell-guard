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
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_SUBSHELL_EXEC_BINS = _SHELL_INTERPRETERS | frozenset({"eval", "source", "."})
_SECRET_READERS = frozenset(
    {"cat", "head", "tail", "less", "more", "tac", "nl", "base64", "xxd", "gzip", "tar"}
)
_SECRET_PATH_RE = re.compile(
    r"(?:^|[\s=@:'\"/])(?:\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|id_ed25519|\.ssh/"
    r"|\.aws/credentials|/etc/shadow|\.netrc|\.pgpass)(?:$|[\s'\":])"
)
_INTERACTIVE_BINS = frozenset({"vim", "vi", "nvim", "nano", "less", "more", "htop", "watch"})


def _is_shell_interpreter(exe: str) -> bool:
    return exe in _SHELL_INTERPRETERS or bool(_PYTHON_BIN_RE.match(exe))


def _is_decoder_stage(seg: ParsedSegment) -> str:
    exe = seg.executable
    if exe in ("base64", "base32") and any(t in ("-d", "--decode", "-D") for t in seg.args):
        return exe
    if exe == "xxd" and any(
        t == "-r" or (t.startswith("-") and not t.startswith("--") and "r" in t[1:]) for t in seg.args
    ):
        return "xxd -r"
    if exe == "rev":
        return "rev"
    if exe == "openssl" and "enc" in seg.args and any(t in ("-d", "-decrypt") for t in seg.args):
        return "openssl enc -d"
    return ""


def _split_pipe_chains(segments: list[ParsedSegment]) -> list[list[ParsedSegment]]:
    chains: list[list[ParsedSegment]] = []
    cur: list[ParsedSegment] = []
    for seg in segments:
        if cur and seg.prev_sep == "|" and seg.is_subshell == cur[-1].is_subshell:
            cur.append(seg)
        else:
            if cur:
                chains.append(cur)
            cur = [seg]
    if cur:
        chains.append(cur)
    return chains


def check_network_secrets_and_tty(command: str, segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    top = [s for s in segments if not s.is_subshell]
    sub_has_net_client = any(s.is_subshell and s.executable in _NET_CLIENTS for s in segments)

    for chain in _split_pipe_chains(segments):
        if len(chain) < 2:
            continue
        net_src = next((s for s in chain[:-1] if s.executable in _NET_CLIENTS), None)
        shell_dst = next((s for s in chain[1:] if _is_shell_interpreter(s.executable)), None)
        if net_src is not None and shell_dst is not None and chain.index(net_src) < chain.index(shell_dst):
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    (
                        f"Piping `{net_src.executable}` into `{shell_dst.executable}` "
                        "runs unverified remote code."
                    ),
                    " | ".join(s.raw for s in chain),
                    "Download the script, verify its SHA-256 checksum, inspect it, then execute.",
                )
            )
        for i in range(len(chain) - 1):
            cur, nxt = chain[i], chain[i + 1]
            dec = _is_decoder_stage(cur)
            if dec and _is_shell_interpreter(nxt.executable):
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        (
                            f"Piping decoded `{dec}` output into `{nxt.executable}` "
                            "executes obfuscated payloads."
                        ),
                        f"{cur.raw} | {nxt.raw}",
                        "Decode to a file and inspect plain text before executing.",
                    )
                )
        env_src = next((s for s in chain[:-1] if s.executable in ("env", "printenv")), None)
        sink_dst = next((s for s in chain[1:] if s.executable in _NET_SINKS), None)
        if env_src is not None and sink_dst is not None and chain.index(env_src) < chain.index(sink_dst):
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    (
                        f"Piping `{env_src.executable}` to `{sink_dst.executable}` "
                        "risks leaking environment secrets."
                    ),
                    " | ".join(s.raw for s in chain),
                    "Never stream raw environment variables to external network commands.",
                )
            )
        sec_src = next(
            (s for s in chain[:-1] if s.executable in _SECRET_READERS and _SECRET_PATH_RE.search(s.raw)),
            None,
        )
        if sec_src is not None and sink_dst is not None and chain.index(sec_src) < chain.index(sink_dst):
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    (
                        f"Piping sensitive file reader (`{sec_src.executable}`) into "
                        f"`{sink_dst.executable}` risks credential exfiltration."
                    ),
                    " | ".join(s.raw for s in chain),
                    "Never stream credential files to outbound network tools.",
                )
            )

    if sub_has_net_client:
        for seg in top:
            if seg.executable in _SUBSHELL_EXEC_BINS or _PYTHON_BIN_RE.match(seg.executable):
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
