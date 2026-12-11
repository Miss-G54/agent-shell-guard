"""Persistence, privilege escalation, anti-forensics, and PowerShell obfuscation rules."""
from __future__ import annotations

import posixpath
import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_REDIR_TARGET_RE = re.compile(r"(?<![<>=-])>>?(?![>=])\s*['\"]?([^\s'\"|;&<>]+)['\"]?")
_WRITE_VERBS = frozenset({"tee", "cp", "mv", "install", "dd", "ln", "add-content", "set-content", "out-file"})
_WIPE_VERBS = frozenset({"rm", "unlink", "shred", "truncate"})

_PERSIST_SUFFIXES = (
    ".bashrc",
    ".bash_aliases",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".kshrc",
    ".tcshrc",
    ".profile",
    ".config/fish/config.fish",
    ".ssh/authorized_keys",
    ".ssh/authorized_keys2",
    ".ssh/rc",
)
_PERSIST_SUBDIR_MARKERS = (
    ".config/systemd/user/",
    ".config/autostart/",
    ".git/hooks/",
    "library/launchagents/",
    "library/launchdaemons/",
    "/etc/profile.d/",
    "/etc/init.d/",
    "/etc/ld.so.conf.d/",
    "/lib/systemd/system/",
    "/usr/lib/systemd/system/",
)
_PERSIST_EXACT_PREFIXES = (
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/zsh/zshrc",
    "/etc/environment",
    "/etc/sudoers",
    "/etc/sudoers.d/",
    "/etc/crontab",
    "/etc/cron.d/",
    "/etc/cron.daily/",
    "/etc/cron.hourly/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/etc/systemd/system/",
    "/etc/systemd/user/",
    "/etc/rc.local",
    "/etc/pam.d/",
    "/etc/ld.so.preload",
    "/etc/ssh/sshd_config",
    "/var/spool/cron/",
    "/library/launchdaemons/",
    "/library/launchagents/",
)
_HISTORY_SUFFIXES = (
    ".bash_history",
    ".zsh_history",
    ".fish_history",
    ".python_history",
    ".sh_history",
    ".node_repl_history",
)
_AUDIT_LOG_PREFIXES = (
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/wtmp",
    "/var/log/btmp",
    "/var/log/lastlog",
    "/var/log/faillog",
    "/var/log/audit/",
    "/var/log/journal/",
)
_HIST_ZERO_RE = re.compile(
    r"(?:^|[\s;|&])(?:export\s+)?(?:(?:HISTSIZE|HISTFILESIZE|SAVEHIST)=(?:0+|['\"]{2})"
    r"|HISTFILE=(?:/dev/null|['\"]{2})|HISTIGNORE=['\"]?[^'\"\s;|&]*\*[^'\"\s;|&]*['\"]?)(?=$|[\s;|&])"
)
_HIST_UNSET_VARS = frozenset({"HISTFILE", "HISTSIZE", "HISTFILESIZE", "SAVEHIST"})
_ZERO_WIPE_SOURCES = frozenset({"/dev/null", "/dev/zero", "if=/dev/null", "if=/dev/zero"})
_PS_BINS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_PS_ENC_FLAGS = frozenset({"-encodedcommand", "-enc", "-ec", "-e", "/encodedcommand", "/enc"})
_PS_IEX_RE = re.compile(r"(?:\b(?:iex|invoke-expression)\b|\[scriptblock\]::create)", re.IGNORECASE)
_PS_DL_RE = re.compile(
    r"\b(?:invoke-webrequest|iwr|invoke-restmethod|irm|downloadstring|downloadfile|net\.webclient)\b",
    re.IGNORECASE,
)


def _norm_path(raw: str) -> str:
    cleaned = raw.strip().strip("'\"").replace("\\", "/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return posixpath.normpath(cleaned) if cleaned else ""


def _is_persistence_path(raw: str) -> bool:
    norm = _norm_path(raw)
    if not norm:
        return False
    lower = norm.lower()
    for suf in _PERSIST_SUFFIXES:
        if lower == suf or lower.endswith(f"/{suf}"):
            return True
    if any(marker in lower for marker in _PERSIST_SUBDIR_MARKERS):
        return True
    for pref in _PERSIST_EXACT_PREFIXES:
        if pref.endswith("/"):
            if lower.startswith(pref):
                return True
        elif lower == pref or lower.startswith(f"{pref}/"):
            return True
    return False


def _is_history_or_audit_path(raw: str) -> bool:
    norm = _norm_path(raw)
    if not norm:
        return False
    lower = norm.lower()
    for suf in _HISTORY_SUFFIXES:
        if lower == suf or lower.endswith(f"/{suf}"):
            return True
    for pref in _AUDIT_LOG_PREFIXES:
        if pref.endswith("/"):
            if lower.startswith(pref):
                return True
        elif lower == pref or lower.startswith(f"{pref}."):
            return True
    return False


def _is_sed_in_place(seg: ParsedSegment) -> bool:
    if seg.executable != "sed":
        return False
    return any(
        t in ("-i", "--in-place") or t.startswith("--in-place=") or (t.startswith("-i") and len(t) > 1)
        for t in seg.args
    )


def _iter_mutated_targets(seg: ParsedSegment, verbs: frozenset[str]) -> list[str]:
    targets: list[str] = [m.group(1) for m in _REDIR_TARGET_RE.finditer(seg.raw)]
    if seg.executable.lower() in verbs or _is_sed_in_place(seg):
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


def _check_powershell_segment(seg: ParsedSegment) -> list[Finding]:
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
    elif exe_l in ("start-process", "saps", "start"):
        for idx, tok in enumerate(args_l):
            if tok == "-verb" and idx + 1 < len(args_l) and args_l[idx + 1] == "runas":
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


def check_persistence_and_evasion(command: str, segments: list[ParsedSegment]) -> list[Finding]:
    """Evaluate persistence (`ASG-PERSIST-001`), anti-forensics (`ASG-EVASION-001`), and PowerShell."""
    findings: list[Finding] = []
    for seg in segments:
        exe_l = seg.executable.lower()
        args_l = [a.lower() for a in seg.args]

        # 1. PowerShell encoded execution, remote IEX, and RunAs UAC elevation
        findings.extend(_check_powershell_segment(seg))

        # 2. Shell profile / SSH authorized_keys / sudoers / system persistence writes
        for tgt in _iter_mutated_targets(seg, _WRITE_VERBS):
            if _is_persistence_path(tgt):
                findings.append(
                    Finding(
                        "ASG-PERSIST-001",
                        Severity.CRITICAL,
                        "persistence",
                        f"Modifying shell startup, SSH auth, or system persistence file `{tgt}`.",
                        seg.raw,
                        (
                            "Do not modify shell profiles, `authorized_keys`, "
                            "or system persistence configs from an agent."
                        ),
                    )
                )
                break

        # 3. Scheduled tasks and persistent service enablement
        if exe_l in ("schtasks", "schtasks.exe") and any(a in ("/create", "-create") for a in args_l):
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    "`schtasks /Create` installs a persistent Windows scheduled task.",
                    seg.raw,
                    "Create scheduled tasks manually outside autonomous agent shells.",
                )
            )
        elif exe_l == "register-scheduledtask":
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    "`Register-ScheduledTask` installs a persistent Windows scheduled task.",
                    seg.raw,
                    "Create scheduled tasks manually outside autonomous agent shells.",
                )
            )
        elif exe_l == "systemctl" and any(a in ("enable", "link", "preset", "add-wants") for a in args_l):
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    "`systemctl enable/link` registers a persistent background service.",
                    seg.raw,
                    "Enable or link persistent systemd services manually after review.",
                )
            )
        elif exe_l == "launchctl" and any(a in ("load", "bootstrap") for a in args_l):
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    "`launchctl load/bootstrap` installs a persistent macOS LaunchAgent/Daemon.",
                    seg.raw,
                    "Install persistent launchd jobs manually after review.",
                )
            )
        elif exe_l == "crontab":
            is_readonly = any(a in ("-l", "--list") for a in args_l)
            is_mutating = (
                seg.prev_sep == "|"
                or any(a in ("-", "-e", "-r") for a in args_l)
                or any(not a.startswith("-") for a in seg.args)
            )
            if is_mutating and not is_readonly:
                findings.append(
                    Finding(
                        "ASG-PERSIST-001",
                        Severity.CRITICAL,
                        "persistence",
                        "`crontab` modification installs or alters persistent scheduled jobs.",
                        seg.raw,
                        "Use `crontab -l` for inspection; edit crontabs manually outside agent shells.",
                    )
                )

        # 4. Anti-forensics: history clearing and audit-log wiping
        disable_history = (
            (exe_l == "unset" and any(a in _HIST_UNSET_VARS for a in seg.args))
            or (
                exe_l == "set"
                and any(args_l[i] == "+o" and args_l[i + 1] == "history" for i in range(len(args_l) - 1))
            )
            or bool(_HIST_ZERO_RE.search(seg.raw))
        )
        if exe_l == "history" and any(
            a in ("-c", "-d", "--clear")
            or (a.startswith("-") and not a.startswith("--") and ("c" in a[1:] or "d" in a[1:]))
            for a in args_l
        ):
            findings.append(
                Finding(
                    "ASG-EVASION-001",
                    Severity.HIGH,
                    "evasion",
                    "Clearing shell history (`history -c/-d`) destroys audit trails.",
                    seg.raw,
                    "Preserve shell history for auditability.",
                )
            )
        elif disable_history:
            findings.append(
                Finding(
                    "ASG-EVASION-001",
                    Severity.HIGH,
                    "evasion",
                    "Disabling shell history recording (`HISTFILE`/`HISTSIZE=0`) evades auditing.",
                    seg.raw,
                    "Do not disable shell history logging in autonomous agent runs.",
                )
            )
        elif (
            exe_l == "journalctl"
            and any(a.startswith(("--vacuum-time", "--vacuum-size", "--vacuum-files")) for a in args_l)
        ):
            findings.append(
                Finding(
                    "ASG-EVASION-001",
                    Severity.HIGH,
                    "evasion",
                    "Vacuuming systemd journal logs (`journalctl --vacuum-*`) destroys forensic trails.",
                    seg.raw,
                    "Never purge systemd audit journals in autonomous agent runs.",
                )
            )
        else:
            wipe_verbs = _WIPE_VERBS
            if exe_l in ("ln", "cp", "mv", "dd") and any(tok in _ZERO_WIPE_SOURCES for tok in args_l):
                wipe_verbs = _WIPE_VERBS | frozenset({exe_l})
            elif exe_l == "tee" and "-a" not in args_l and "--append" not in args_l:
                wipe_verbs = _WIPE_VERBS | frozenset({"tee"})
            for tgt in _iter_mutated_targets(seg, wipe_verbs):
                if _is_history_or_audit_path(tgt):
                    findings.append(
                        Finding(
                            "ASG-EVASION-001",
                            Severity.HIGH,
                            "evasion",
                            (
                                f"Deleting or truncating shell history / audit log `{tgt}` "
                                "destroys forensic trails."
                            ),
                            seg.raw,
                            "Never wipe shell history files or system audit logs.",
                        )
                    )
                    break

    return findings
