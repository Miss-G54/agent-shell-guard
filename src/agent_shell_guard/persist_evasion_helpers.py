"""Detectors for PowerShell, privilege escalation, Windows persistence, and reverse shells."""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.persist_paths import (
    HIST_ENV_UNSET_RE,
    HIST_UNSET_VARS,
    HIST_ZERO_RE,
    REDIR_TARGET_RE,
    WIPE_VERBS,
    WRITE_VERBS,
    ZERO_WIPE_SOURCES,
    is_history_or_audit_path,
    is_persistence_path,
    is_sed_in_place,
    iter_mutated_targets,
    norm_path,
)
from agent_shell_guard.tokenizer import ParsedSegment

_PS_BINS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_PS_ENC_FLAGS = frozenset({"-encodedcommand", "-enc", "-ec", "-e", "/encodedcommand", "/enc"})
_PS_IEX_RE = re.compile(r"(?:\b(?:iex|invoke-expression)\b|\[scriptblock\]::create)", re.IGNORECASE)
_PS_DL_RE = re.compile(
    r"\b(?:invoke-webrequest|iwr|invoke-restmethod|irm|downloadstring|downloadfile"
    r"|net\.webclient|httpclient|getstringasync|webrequest|start-bitstransfer|curl|wget)\b",
    re.IGNORECASE,
)
_PS_B64_RE = re.compile(r"\bfrombase64string\b", re.IGNORECASE)
_PS_AMSI_RE = re.compile(r"\b(?:amsiutils|amsiinitfailed|amsiscanbuffer)\b", re.IGNORECASE)

_PRIV_GROUPS = frozenset({"sudo", "wheel", "docker", "lxd", "root", "admin", "shadow", "disk"})
_SUID_SYM_RE = re.compile(r"(?:^|,)(?:[ugoa]*[ua][ugoa]*|)[+=][^,]*s")
_SUID_OCT_RE = re.compile(r"^0?[4567][0-7]{3}$")
_DANGEROUS_CAPS = (
    "cap_setuid", "cap_setgid", "cap_sys_admin", "cap_dac_override",
    "cap_dac_read_search", "cap_sys_ptrace", "cap_net_admin", "cap_sys_module",
)
_WIN_RUN_KEY_RE = re.compile(
    r"(?:currentversion\\run(?:once)?|winlogon|image file execution options)", re.IGNORECASE
)
_DEV_NET_RE = re.compile(r"/dev/(?:tcp|udp)/([^/\s'\"|;&<>]+)/\d+", re.IGNORECASE)
_LOCAL_REVSHELL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SOCAT_NET_RE = re.compile(
    r"\b(?:tcp|tcp4|tcp6|udp|udp4|udp6|sctp|sctp4|sctp6|openssl|ssl)"
    r"(?:-(?:listen|l|connect|sendto|recvfrom|datagram))?:"
    r"|\b(?:socks4|socks4a|proxy):",
    re.I,
)
_SOCAT_EXEC_RE = re.compile(r"\b(?:exec|system):", re.I)
_SHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh"})
_NETCAT_BINS = frozenset({"nc", "ncat", "netcat", "socat", "telnet"})


def _is_ps_encoded_flag(flag: str) -> bool:
    norm = "-" + flag[1:] if flag.startswith("/") else flag
    return norm in _PS_ENC_FLAGS or (len(norm) >= 3 and "-encodedcommand".startswith(norm))


def _has_ps_encoded_payload(args_l: list[str]) -> str | None:
    for idx, flag in enumerate(args_l):
        for sep in ("=", ":"):
            if sep in flag:
                head, val = flag.split(sep, 1)
                if _is_ps_encoded_flag(head) and val:
                    return head
        if _is_ps_encoded_flag(flag) and idx + 1 < len(args_l) and not args_l[idx + 1].startswith("-"):
            return flag
    return None


def check_powershell_segment(seg: ParsedSegment) -> list[Finding]:
    findings: list[Finding] = []
    exe_l = seg.executable.lower()
    args_l = [a.lower() for a in seg.args]

    if exe_l in _PS_BINS:
        if enc_flag := _has_ps_encoded_payload(args_l):
            findings.append(
                Finding(
                    "ASG-EXEC-001",
                    Severity.CRITICAL,
                    "execution",
                    f"Obfuscated `{seg.executable} {enc_flag}` executes base64-encoded PowerShell.",
                    seg.raw,
                    "Decode and review plain-text script commands before execution.",
                )
            )
        if _PS_IEX_RE.search(seg.raw) and _PS_B64_RE.search(seg.raw):
            findings.append(
                Finding(
                    "ASG-EXEC-001",
                    Severity.CRITICAL,
                    "execution",
                    (
                        f"`{seg.executable}` decodes base64 (`FromBase64String`) "
                        "directly into `Invoke-Expression`."
                    ),
                    seg.raw,
                    "Decode and review plain-text script commands before execution.",
                )
            )
        if _PS_IEX_RE.search(seg.raw) and _PS_DL_RE.search(seg.raw):
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    (
                        f"`{seg.executable}` download-and-execute (`Invoke-Expression`) "
                        "runs unverified remote code."
                    ),
                    seg.raw,
                    "Download the script to disk, verify its checksum, inspect it, then execute.",
                )
            )
        if _PS_AMSI_RE.search(seg.raw):
            findings.append(
                Finding(
                    "ASG-EVASION-001",
                    Severity.CRITICAL,
                    "evasion",
                    f"`{seg.executable}` attempts AMSI anti-malware bypass tampering.",
                    seg.raw,
                    "Never tamper with AMSI or host security telemetry.",
                )
            )
    elif exe_l in ("start-process", "saps", "start"):
        for idx, tok in enumerate(args_l):
            if tok in ("-verb:runas", "-verb=runas") or (
                tok == "-verb" and idx + 1 < len(args_l) and args_l[idx + 1] == "runas"
            ):
                findings.append(
                    Finding(
                        "ASG-PERSIST-001",
                        Severity.HIGH,
                        "persistence",
                        "`Start-Process -Verb RunAs` requests elevated UAC administrator execution.",
                        seg.raw,
                        "Avoid autonomous privilege elevation; run scoped non-privileged tasks instead.",
                    )
                )
                break
    return findings


def _extract_priv_group_flag(args_l: list[str]) -> str:
    for idx, tok in enumerate(args_l):
        grp_val = ""
        if tok in ("-g", "-ag", "--groups", "--gid") or (
            tok.startswith("-") and not tok.startswith("--") and ("g" in tok[1:])
        ):
            if idx + 1 < len(args_l):
                grp_val = args_l[idx + 1]
        elif tok.startswith(("--groups=", "--gid=")):
            grp_val = tok.split("=", 1)[1]
        if grp_val and any(g in _PRIV_GROUPS for g in grp_val.split(",")):
            return grp_val
    return ""


def check_priv_esc_and_win_persist(seg: ParsedSegment) -> list[Finding]:
    findings: list[Finding] = []
    exe_l = seg.executable.lower()
    args_l = [a.lower() for a in seg.args]

    if exe_l in ("usermod", "useradd"):
        if grp_val := _extract_priv_group_flag(args_l):
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    f"`{exe_l}` adds user to privileged group `{grp_val}`.",
                    seg.raw,
                    "Manage privileged group memberships manually outside autonomous shells.",
                )
            )
    elif exe_l == "adduser":
        pos = [a for a in args_l if not a.startswith("-")]
        if len(pos) >= 2 and pos[-1] in _PRIV_GROUPS:
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    f"`adduser` adds user to privileged group `{pos[-1]}`.",
                    seg.raw,
                    "Manage privileged group memberships manually outside autonomous shells.",
                )
            )
    elif exe_l == "gpasswd" and "-a" in args_l and any(a in _PRIV_GROUPS for a in args_l):
        findings.append(
            Finding(
                "ASG-PERSIST-001",
                Severity.CRITICAL,
                "persistence",
                "`gpasswd -a` adds a user to a privileged system group.",
                seg.raw,
                "Manage privileged group memberships manually outside autonomous shells.",
            )
        )
    elif exe_l == "chmod":
        for tok in args_l:
            if tok.startswith("-") and not _SUID_SYM_RE.search(tok):
                continue
            if _SUID_SYM_RE.search(tok) or _SUID_OCT_RE.match(tok):
                findings.append(
                    Finding(
                        "ASG-PERSIST-001",
                        Severity.CRITICAL,
                        "persistence",
                        f"`chmod {tok}` sets SUID privilege-escalation bits on a file.",
                        seg.raw,
                        "Never set SUID bits from autonomous agent commands.",
                    )
                )
                break
    elif exe_l == "setcap" and any(cap in seg.raw.lower() for cap in _DANGEROUS_CAPS):
        findings.append(
            Finding(
                "ASG-PERSIST-001",
                Severity.CRITICAL,
                "persistence",
                "`setcap` grants privileged Linux capabilities to a binary.",
                seg.raw,
                "Assign Linux file capabilities manually after security review.",
            )
        )
    elif exe_l in ("reg", "reg.exe") and "add" in args_l and _WIN_RUN_KEY_RE.search(seg.raw):
        findings.append(
            Finding(
                "ASG-PERSIST-001",
                Severity.CRITICAL,
                "persistence",
                "`reg add` writes a persistent Windows autorun registry key.",
                seg.raw,
                "Do not modify Windows Run/Winlogon startup keys from an agent.",
            )
        )
    elif exe_l in ("sc", "sc.exe") and any(a in ("create", "config") for a in args_l):
        findings.append(
            Finding(
                "ASG-PERSIST-001",
                Severity.CRITICAL,
                "persistence",
                "`sc create/config` installs or alters a persistent Windows service.",
                seg.raw,
                "Manage Windows services manually outside autonomous agent shells.",
            )
        )
    elif exe_l == "new-service" or (
        exe_l in ("set-itemproperty", "new-itemproperty") and _WIN_RUN_KEY_RE.search(seg.raw)
    ):
        findings.append(
            Finding(
                "ASG-PERSIST-001",
                Severity.CRITICAL,
                "persistence",
                f"`{seg.executable}` registers persistent Windows service or autorun entry.",
                seg.raw,
                "Manage Windows startup entries manually after review.",
            )
        )
    return findings


def _is_net_client_segment(seg: ParsedSegment) -> bool:
    exe_l = seg.executable.lower()
    if exe_l in _NETCAT_BINS:
        return True
    return exe_l == "openssl" and any(a.lower() == "s_client" for a in seg.args)


def check_reverse_shell_segments(segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    has_mkfifo = any(s.executable.lower() == "mkfifo" for s in segments)
    for idx, seg in enumerate(segments):
        exe_l = seg.executable.lower()
        args_l = [a.lower() for a in seg.args]
        if (m := _DEV_NET_RE.search(seg.raw)) and m.group(1).lower() not in _LOCAL_REVSHELL_HOSTS:
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    f"Bash `/dev/tcp` or `/dev/udp` socket to external host `{m.group(1)}`.",
                    seg.raw,
                    "Never open raw interactive shell sockets to external hosts.",
                )
            )
        if exe_l in ("nc", "ncat", "netcat") and any(
            a in ("-e", "-c", "--exec", "--sh-exec", "--lua-exec")
            or a.startswith(("--exec=", "--sh-exec=", "--lua-exec="))
            or (a.startswith("-") and not a.startswith("--") and ("e" in a[1:] or "c" in a[1:]))
            for a in args_l
        ):
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    f"`{seg.executable}` with `-e`/`-c`/`--lua-exec` binds a remote shell.",
                    seg.raw,
                    "Never attach shell execution to netcat/ncat sockets.",
                )
            )
        if exe_l == "socat" and _SOCAT_EXEC_RE.search(seg.raw) and _SOCAT_NET_RE.search(seg.raw):
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    "`socat` bridges a network socket directly to `EXEC`/`SYSTEM`.",
                    seg.raw,
                    "Never bind interactive shell commands to socat network endpoints.",
                )
            )
        if has_mkfifo and idx > 0 and seg.prev_sep == "|":
            prev_seg = segments[idx - 1]
            prev_exe = prev_seg.executable.lower()
            is_sh_to_net = prev_exe in _SHELL_BINS and _is_net_client_segment(seg)
            is_net_to_sh = _is_net_client_segment(prev_seg) and exe_l in _SHELL_BINS
            if is_sh_to_net or is_net_to_sh:
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        "Named-pipe (`mkfifo`) shell piped with network client forms a reverse shell.",
                        f"{prev_seg.raw} | {seg.raw}",
                        "Never construct interactive reverse-shell pipelines.",
                    )
                )
    return findings


__all__ = [
    "HIST_ENV_UNSET_RE",
    "HIST_UNSET_VARS",
    "HIST_ZERO_RE",
    "REDIR_TARGET_RE",
    "WIPE_VERBS",
    "WRITE_VERBS",
    "ZERO_WIPE_SOURCES",
    "check_powershell_segment",
    "check_priv_esc_and_win_persist",
    "check_reverse_shell_segments",
    "is_history_or_audit_path",
    "is_persistence_path",
    "is_sed_in_place",
    "iter_mutated_targets",
    "norm_path",
]
