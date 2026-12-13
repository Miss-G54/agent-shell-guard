"""Persistence, privilege escalation, anti-forensics, reverse-shell, and PowerShell rules."""
from __future__ import annotations

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.persist_evasion_helpers import (
    HIST_ENV_UNSET_RE,
    HIST_UNSET_VARS,
    HIST_ZERO_RE,
    WIPE_VERBS,
    WRITE_VERBS,
    ZERO_WIPE_SOURCES,
    check_powershell_segment,
    check_priv_esc_and_win_persist,
    check_reverse_shell_segments,
    is_history_or_audit_path,
    is_persistence_path,
    iter_mutated_targets,
)
from agent_shell_guard.tokenizer import ParsedSegment


def check_persistence_and_evasion(command: str, segments: list[ParsedSegment]) -> list[Finding]:
    """Evaluate persistence (`ASG-PERSIST-001`), evasion (`ASG-EVASION-001`), revshells, and PowerShell."""
    findings: list[Finding] = check_reverse_shell_segments(segments)
    for seg in segments:
        exe_l = seg.executable.lower()
        args_l = [a.lower() for a in seg.args]

        # 1. PowerShell encoded/base64 execution, remote IEX, AMSI bypass, and RunAs UAC elevation
        findings.extend(check_powershell_segment(seg))

        # 2. Privilege escalation (priv groups, SUID chmod, setcap) & Windows reg/service persistence
        findings.extend(check_priv_esc_and_win_persist(seg))

        # 3. Shell profile / SSH config / authorized_keys / Python .pth / sudoers / system persistence writes
        for tgt in iter_mutated_targets(seg, WRITE_VERBS):
            if is_persistence_path(tgt):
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

        # 4. Scheduled tasks, init scripts, and persistent service enablement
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
        elif exe_l == "systemctl" and any(
            a in ("enable", "reenable", "link", "preset", "add-wants", "add-requires", "edit")
            for a in args_l
        ):
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    "`systemctl enable/link/edit` registers or alters a persistent background service.",
                    seg.raw,
                    "Enable or edit persistent systemd services manually after review.",
                )
            )
        elif exe_l == "systemd-run":
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    "`systemd-run` schedules a transient or timer-based systemd unit.",
                    seg.raw,
                    "Schedule background systemd units manually outside autonomous agent shells.",
                )
            )
        elif exe_l in ("at", "batch") and not any(a in ("-l", "-c", "-q", "-v") for a in args_l):
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    f"`{seg.executable}` schedules delayed background command execution.",
                    seg.raw,
                    "Use `at -l` for inspection only; schedule jobs manually outside agent shells.",
                )
            )
        elif (
            (exe_l == "update-rc.d" and any(a in ("defaults", "enable") for a in args_l))
            or (exe_l == "chkconfig" and "on" in args_l)
            or (exe_l == "rc-update" and "add" in args_l)
        ):
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    f"`{seg.executable}` enables a persistent init service at boot.",
                    seg.raw,
                    "Enable boot services manually after security review.",
                )
            )
        elif exe_l == "launchctl" and any(a in ("load", "bootstrap", "submit") for a in args_l):
            findings.append(
                Finding(
                    "ASG-PERSIST-001",
                    Severity.CRITICAL,
                    "persistence",
                    "`launchctl load/bootstrap/submit` installs a persistent macOS LaunchAgent/Daemon.",
                    seg.raw,
                    "Install persistent launchd jobs manually after review.",
                )
            )
        elif exe_l == "crontab":
            has_write_flag = (
                seg.prev_sep == "|"
                or any(a in ("-", "-e", "-r") for a in args_l)
            )
            has_file_arg = any(not a.startswith("-") for a in seg.args)
            is_readonly = any(a in ("-l", "--list") for a in args_l)
            if has_write_flag or (has_file_arg and not is_readonly):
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

        # 5. Anti-forensics: history clearing, auditd/EventLog disabling, and log wiping
        disable_history = (
            (exe_l == "unset" and any(a in HIST_UNSET_VARS for a in seg.args))
            or (
                exe_l == "set"
                and any(args_l[i] == "+o" and args_l[i + 1] == "history" for i in range(len(args_l) - 1))
            )
            or (exe_l == "shopt" and "-u" in args_l and "histappend" in args_l)
            or (exe_l == "unsetopt" and any(a in ("share_history", "append_history") for a in args_l))
            or (exe_l == "setopt" and "no_hist_save" in args_l)
            or bool(HIST_ZERO_RE.search(seg.raw))
            or bool(HIST_ENV_UNSET_RE.search(seg.raw))
        )
        kill_self_hist = (
            exe_l == "kill"
            and any(a in ("-9", "-kill", "-sigkill") for a in args_l)
            and any(a in ("$$", "${$}") for a in seg.args)
        )
        history_null_write = (
            exe_l == "history"
            and any(a in ("-w", "-a") for a in args_l)
            and "/dev/null" in args_l
        )
        if (
            exe_l == "history"
            and (
                history_null_write
                or any(
                    a in ("-c", "-d", "--clear")
                    or (a.startswith("-") and not a.startswith("--") and ("c" in a[1:] or "d" in a[1:]))
                    for a in args_l
                )
            )
        ):
            findings.append(
                Finding(
                    "ASG-EVASION-001",
                    Severity.HIGH,
                    "evasion",
                    "Clearing or null-writing shell history destroys audit trails.",
                    seg.raw,
                    "Preserve shell history for auditability.",
                )
            )
        elif disable_history or kill_self_hist:
            findings.append(
                Finding(
                    "ASG-EVASION-001",
                    Severity.HIGH,
                    "evasion",
                    "Disabling shell history recording or self-killing shell evades auditing.",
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
        elif exe_l == "auditctl" and (
            "-d" in args_l
            or "-D" in seg.args
            or any(args_l[i] == "-e" and args_l[i + 1] == "0" for i in range(len(args_l) - 1))
        ):
            findings.append(
                Finding(
                    "ASG-EVASION-001",
                    Severity.CRITICAL,
                    "evasion",
                    "`auditctl -D / -e 0` deletes or disables Linux kernel audit logging.",
                    seg.raw,
                    "Never flush or disable host auditd rules.",
                )
            )
        elif (
            (exe_l in ("wevtutil", "wevtutil.exe") and any(a in ("cl", "clear-log") for a in args_l))
            or exe_l in ("clear-eventlog", "remove-eventlog")
        ):
            findings.append(
                Finding(
                    "ASG-EVASION-001",
                    Severity.CRITICAL,
                    "evasion",
                    f"`{seg.executable}` clears Windows Event Log audit trails.",
                    seg.raw,
                    "Never clear Windows Event Logs in autonomous agent runs.",
                )
            )
        else:
            wipe_verbs = WIPE_VERBS
            if exe_l in ("ln", "cp", "mv", "dd") and any(tok in ZERO_WIPE_SOURCES for tok in args_l):
                wipe_verbs = WIPE_VERBS | frozenset({exe_l})
            elif exe_l == "tee" and "-a" not in args_l and "--append" not in args_l:
                wipe_verbs = WIPE_VERBS | frozenset({"tee"})
            for tgt in iter_mutated_targets(seg, wipe_verbs):
                if is_history_or_audit_path(tgt):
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
