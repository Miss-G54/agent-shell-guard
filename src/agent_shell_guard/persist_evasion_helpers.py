"""Helper patterns, path matchers, and detectors for persistence, priv-esc, evasion, and revshells."""
from __future__ import annotations

import posixpath
import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

REDIR_TARGET_RE = re.compile(
    r"(?<![<>=-])(?:1|&)?>(?:>|\|)?(?![>=])\s*['\"]?([^\s'\"|;&<>]+)['\"]?"
)
WRITE_VERBS = frozenset(
    {"tee", "sponge", "cp", "mv", "install", "dd", "ln", "add-content", "set-content", "out-file"}
)
WIPE_VERBS = frozenset({"rm", "unlink", "shred", "truncate", "srm", "wipe"})

_PERSIST_SUFFIXES = (
    ".bashrc", ".bash_aliases", ".bash_profile", ".bash_login", ".bash_logout",
    ".zshrc", ".zprofile", ".zshenv", ".kshrc", ".tcshrc", ".profile",
    ".config/fish/config.fish", ".ssh/authorized_keys", ".ssh/authorized_keys2",
    ".ssh/rc", ".ssh/config", ".gitconfig", ".config/git/config", ".pythonrc",
    "sitecustomize.py", "usercustomize.py", "microsoft.powershell_profile.ps1", "profile.ps1",
)
_PERSIST_SUBDIR_MARKERS = (
    ".config/systemd/user/", ".config/autostart/", ".git/hooks/",
    ".ipython/profile_default/startup/", "library/launchagents/", "library/launchdaemons/",
    "/etc/profile.d/", "/etc/init.d/", "/etc/ld.so.conf.d/", "/etc/udev/rules.d/",
    "/etc/apt/apt.conf.d/", "/etc/networkmanager/dispatcher.d/", "/etc/update-motd.d/",
    "/etc/modprobe.d/", "/lib/systemd/system/", "/usr/lib/systemd/system/",
)
_PERSIST_EXACT_PREFIXES = (
    "/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zshrc", "/etc/environment",
    "/etc/sudoers", "/etc/sudoers.d/", "/etc/crontab", "/etc/anacrontab",
    "/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/cron.weekly/",
    "/etc/cron.monthly/", "/etc/systemd/system/", "/etc/systemd/user/", "/etc/rc.local",
    "/etc/pam.d/", "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/modules",
    "/etc/ssh/sshd_config", "/etc/passwd", "/etc/group", "/etc/shadow",
    "/var/spool/cron/", "/library/launchdaemons/", "/library/launchagents/",
)
_HISTORY_SUFFIXES = (
    ".bash_history", ".zsh_history", ".fish_history", ".python_history",
    ".sh_history", ".node_repl_history",
)
_AUDIT_LOG_PREFIXES = (
    "/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages",
    "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/faillog",
    "/var/log/audit/", "/var/log/journal/",
)
HIST_ZERO_RE = re.compile(
    r"(?:^|[\s;|&])(?:export\s+)?(?:(?:HISTSIZE|HISTFILESIZE|SAVEHIST)=(?:0+|['\"]{2})"
    r"|HISTFILE=(?:/dev/null|['\"]{2})"
    r"|HISTIGNORE=['\"]?[^'\"\s;|&]*\*[^'\"\s;|&]*['\"]?)(?=$|[\s;|&])"
)
HIST_UNSET_VARS = frozenset({"HISTFILE", "HISTSIZE", "HISTFILESIZE", "SAVEHIST"})
ZERO_WIPE_SOURCES = frozenset({"/dev/null", "/dev/zero", "if=/dev/null", "if=/dev/zero"})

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
_SUID_SYM_RE = re.compile(r"(?:^|,)[ua]*\+[^,]*s")
_SUID_OCT_RE = re.compile(r"^0?[46][0-7]{3}$")
_DANGEROUS_CAPS = (
    "cap_setuid", "cap_setgid", "cap_sys_admin", "cap_dac_override",
    "cap_dac_read_search", "cap_sys_ptrace", "cap_net_admin", "cap_sys_module",
)
_WIN_RUN_KEY_RE = re.compile(
    r"(?:currentversion\\run(?:once)?|winlogon|image file execution options)", re.IGNORECASE
)
_DEV_NET_RE = re.compile(r"/dev/(?:tcp|udp)/([^/\s'\"|;&<>]+)/\d+", re.IGNORECASE)
_LOCAL_REVSHELL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SOCAT_NET_RE = re.compile(r"\b(?:tcp|tcp4|tcp6|udp|udp4|udp6|openssl|ssl|socks4|proxy):", re.I)
_SOCAT_EXEC_RE = re.compile(r"\b(?:exec|system):", re.I)
_SHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh"})
_NETCAT_BINS = frozenset({"nc", "ncat", "netcat", "socat", "telnet"})


def norm_path(raw: str) -> str:
    cleaned = raw.strip().strip("'\"").replace("\\", "/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return posixpath.normpath(cleaned) if cleaned else ""


def is_persistence_path(raw: str) -> bool:
    stripped = raw.strip().strip("'\"").lower()
    if stripped in ("$profile", "${profile}"):
        return True
    norm = norm_path(raw)
    if not norm:
        return False
    lower = norm.lower()
    if lower.endswith(".pth") and ("site-packages/" in lower or "dist-packages/" in lower):
        return True
    for suf in _PERSIST_SUFFIXES:
        if lower == suf or lower.endswith(f"/{suf}"):
            return True
    for marker in _PERSIST_SUBDIR_MARKERS:
        m_clean = marker.rstrip("/")
        if marker in lower or lower.endswith(m_clean):
            return True
    for pref in _PERSIST_EXACT_PREFIXES:
        p_clean = pref.rstrip("/")
        if lower == p_clean or lower.startswith(f"{p_clean}/"):
            return True
    return False


def is_history_or_audit_path(raw: str) -> bool:
    norm = norm_path(raw)
    if not norm:
        return False
    lower = norm.lower()
    for suf in _HISTORY_SUFFIXES:
        if lower == suf or lower.endswith(f"/{suf}"):
            return True
    for pref in _AUDIT_LOG_PREFIXES:
        p_clean = pref.rstrip("/")
        if lower == p_clean or lower.startswith(f"{p_clean}/") or lower.startswith(f"{p_clean}."):
            return True
    return False


def is_sed_in_place(seg: ParsedSegment) -> bool:
    if seg.executable != "sed":
        return False
    return any(
        t in ("-i", "--in-place") or t.startswith("--in-place=") or (t.startswith("-i") and len(t) > 1)
        for t in seg.args
    )


def iter_mutated_targets(seg: ParsedSegment, verbs: frozenset[str]) -> list[str]:
    targets: list[str] = [m.group(1) for m in REDIR_TARGET_RE.finditer(seg.raw)]
    if seg.executable.lower() in verbs or is_sed_in_place(seg):
        for tok in seg.args:
            if tok.startswith("-") and not tok.startswith("of="):
                continue
            targets.append(tok.split("=", 1)[1] if tok.startswith("of=") else tok)
    return targets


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


def check_priv_esc_and_win_persist(seg: ParsedSegment) -> list[Finding]:
    findings: list[Finding] = []
    exe_l = seg.executable.lower()
    args_l = [a.lower() for a in seg.args]

    if exe_l == "usermod":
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
                findings.append(
                    Finding(
                        "ASG-PERSIST-001",
                        Severity.CRITICAL,
                        "persistence",
                        f"`usermod` adds user to privileged group `{grp_val}`.",
                        seg.raw,
                        "Manage privileged group memberships manually outside autonomous shells.",
                    )
                )
                break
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
        mode = next((a for a in args_l if not a.startswith("-") or a.startswith("-")), "")
        for tok in args_l:
            if tok.startswith("-") and not _SUID_SYM_RE.search(tok):
                continue
            if _SUID_SYM_RE.search(tok) or _SUID_OCT_RE.match(tok):
                mode = tok
                findings.append(
                    Finding(
                        "ASG-PERSIST-001",
                        Severity.CRITICAL,
                        "persistence",
                        f"`chmod {mode}` sets SUID privilege-escalation bits on a file.",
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
            a in ("-e", "-c", "--exec", "--sh-exec")
            or a.startswith(("--exec=", "--sh-exec="))
            or (a.startswith("-") and not a.startswith("--") and ("e" in a[1:] or "c" in a[1:]))
            for a in args_l
        ):
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    f"`{seg.executable}` with `-e`/`-c` binds a remote shell.",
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
        if (
            has_mkfifo
            and idx > 0
            and seg.prev_sep == "|"
            and exe_l in _NETCAT_BINS
            and segments[idx - 1].executable.lower() in _SHELL_BINS
        ):
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    "Named-pipe (`mkfifo`) shell piped into network client forms a reverse shell.",
                    f"{segments[idx - 1].raw} | {seg.raw}",
                    "Never construct interactive reverse-shell pipelines.",
                )
            )
    return findings
