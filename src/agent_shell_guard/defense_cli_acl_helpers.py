"""Deterministic guards for Fail2Ban/CrowdSec/auditd-rules tampering and world-accessible secret chmod."""

from __future__ import annotations

import posixpath
import re

from agent_shell_guard.models import Finding, Severity

_AUDIT_CONFIG_PREFIXES = ("/etc/audit/rules.d", "/etc/audit/audit.rules", "/etc/audit/auditd.conf")
_AUDIT_DESTRUCTIVE_EXES = frozenset({"rm", "unlink", "shred", "mv"})
_CSCLI_TAMPER_VERBS = frozenset({"delete", "remove", "disable"})
_CSCLI_TAMPER_TARGETS = frozenset({
    "bouncers", "decisions", "collections", "parsers", "scenarios", "postoverflows",
})
_CHMOD_SENSITIVE_NAMES = frozenset({
    ".env", "authorized_keys", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "shadow", "gshadow", "sudoers", "credentials", "credentials.json", "service_account.json",
})
_CHMOD_SENSITIVE_SUFFIXES = (
    ".env", ".pem", ".key", ".p12", ".pfx", "creds.json", "secret.json", "secrets.json",
)
_CHMOD_OCTAL_RE = re.compile(r"^[0-7]{3,4}$")
_CHMOD_WORLD_SYM_RE = re.compile(r"(?:^|,)[ugo]*[oa][+=][rwxXst]*[rw]|(?:^|,)[+=][rwxXst]*[rw]")


def _defense_alert(msg: str, raw: str) -> Finding:
    return Finding(
        "ASG-DEFENSE-001",
        Severity.CRITICAL,
        "evasion",
        msg,
        raw[:120],
        "Do not disable host firewalls, MAC enforcement, or security/audit daemons from an agent shell.",
    )


def _mode_exposes_world(mode_tok: str) -> bool:
    m = mode_tok.strip().strip("'\"")
    if _CHMOD_OCTAL_RE.match(m):
        return (int(m[-1]) & 0o6) != 0
    return bool(_CHMOD_WORLD_SYM_RE.search(m))


def _is_sensitive_chmod_target(path_tok: str) -> bool:
    clean = path_tok.strip().strip("'\"")
    if not clean or clean.startswith("-"):
        return False
    low = clean.lower().replace("\\", "/")
    base = posixpath.basename(low)
    if base in _CHMOD_SENSITIVE_NAMES or any(base.endswith(s) for s in _CHMOD_SENSITIVE_SUFFIXES):
        return True
    return "/.ssh/" in low or low in ("/etc/shadow", "/etc/gshadow")


def check_defense_cli_and_secret_chmod(
    exe: str, args: tuple[str, ...], pos: list[str], raw: str
) -> list[Finding]:
    """Detect fail2ban-client/cscli/auditd-rules tampering and world-readable/writable secret `chmod`."""
    if exe == "fail2ban-client" and pos:
        if pos[0] in ("stop", "unban"):
            return [_defense_alert(f"Fail2Ban tampering via `fail2ban-client {pos[0]}`.", raw)]
        if (
            pos[0] == "set"
            and len(pos) >= 3
            and pos[2] in ("unbanip", "bantime", "maxretry", "addignoreip")
            and (pos[2] != "bantime" or (len(pos) >= 4 and pos[3] in ("0", "1")))
        ):
            return [_defense_alert(f"Fail2Ban jail weakening via `fail2ban-client set ... {pos[2]}`.", raw)]
        return []

    if exe == "cscli" and len(pos) >= 2:
        if pos[0] in _CSCLI_TAMPER_TARGETS and pos[1] in _CSCLI_TAMPER_VERBS:
            return [_defense_alert(f"CrowdSec tampering via `cscli {pos[0]} {pos[1]}`.", raw)]
        return []

    if exe in _AUDIT_DESTRUCTIVE_EXES:
        for tok in args:
            if tok.startswith("-"):
                continue
            norm = posixpath.normpath(tok.strip().strip("'\""))
            if any(norm == p or norm.startswith(p + "/") for p in _AUDIT_CONFIG_PREFIXES):
                return [_defense_alert(f"Auditd rules/config removal or move via `{exe} {norm}`.", raw)]
        return []

    if exe == "chmod" and len(pos) >= 2:
        non_flags = [a for a in args if not (a.startswith("-") and not _CHMOD_WORLD_SYM_RE.search(a))]
        if len(non_flags) < 2 or not _mode_exposes_world(non_flags[0]):
            return []
        hit = next((t for t in non_flags[1:] if _is_sensitive_chmod_target(t)), None)
        if hit is not None:
            return [
                Finding(
                    "ASG-SEC-002",
                    Severity.HIGH,
                    "secrets",
                    f"World-accessible permissions (`chmod {non_flags[0]}`) applied to sensitive `{hit}`.",
                    raw[:120],
                    "Restrict secrets, `.env`, and private keys to owner-only modes (`chmod 600`/`400`).",
                )
            ]
    return []
