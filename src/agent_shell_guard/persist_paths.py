"""Path matchers, mutation target extractors, and anti-forensics regexes for persistence/evasion."""
from __future__ import annotations

import posixpath
import re

from agent_shell_guard.net_download_helpers import extract_downloaded_targets
from agent_shell_guard.tokenizer import ParsedSegment

REDIR_TARGET_RE = re.compile(
    r"(?<![<>=-])(?:1|&)?>(?:>|\|)?(?![>=])\s*['\"]?([^\s'\"|;&<>]+)['\"]?"
)
WRITE_VERBS = frozenset(
    {
        "tee", "sponge", "cp", "mv", "install", "dd", "ln", "rsync",
        "add-content", "set-content", "out-file",
    }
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
    r"(?:^|[\s;|&])(?:(?:export|declare|typeset|local|readonly|env)\s+(?:-[A-Za-z]+\s+)*)?"
    r"(?:(?:HISTSIZE|HISTFILESIZE|SAVEHIST)=(?:['\"]?0+['\"]?|['\"]{2})"
    r"|HISTFILE=(?:['\"]?/dev/null['\"]?|['\"]{2})"
    r"|HISTIGNORE=['\"]?[^'\"\s;|&]*\*[^'\"\s;|&]*['\"]?)(?=$|[\s;|&])"
)
HIST_ENV_UNSET_RE = re.compile(
    r"(?:^|[\s;|&])env\s+(?:[^\n;|&]*\s)?(?:-u\s+|--unset=)(?:HISTFILE|HISTSIZE|HISTFILESIZE|SAVEHIST)(?=$|[\s;|&])"
)
HIST_UNSET_VARS = frozenset({"HISTFILE", "HISTSIZE", "HISTFILESIZE", "SAVEHIST"})
ZERO_WIPE_SOURCES = frozenset({"/dev/null", "/dev/zero", "if=/dev/null", "if=/dev/zero"})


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
    exe_l = seg.executable.lower()
    if verbs is WRITE_VERBS:
        targets.extend(extract_downloaded_targets(seg))
    if exe_l in verbs or is_sed_in_place(seg):
        for tok in seg.args:
            if tok.startswith("-") and not tok.startswith("of="):
                continue
            targets.append(tok.split("=", 1)[1] if tok.startswith("of=") else tok)
    return targets
