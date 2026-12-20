"""Linux sandbox, cgroup, procfs, capability, and sensitive ACL escape detectors (v0.22.0)."""
from __future__ import annotations

import re
from typing import Any

from agent_shell_guard.models import Finding, Severity

_CGROUP_KERNEL_ESCAPE_RE = re.compile(
    r"(?:/sys/fs/cgroup/[^\s\"']*/(?:release_agent|notify_on_release)\b|"
    r"/proc/sys/kernel/(?:core_pattern|modprobe|hotplug|uevent_helper)\b)",
    re.IGNORECASE,
)
_PROCFS_ESCAPE_RE = re.compile(
    r"(?:/proc/1/(?:root|ns|environ|fd|cwd|mem)\b|"
    r"/proc/(?:self|\d+)/mem\b|"
    r"/proc/kcore\b|"
    r"/proc/sysrq-trigger\b)",
    re.IGNORECASE,
)
_CAPSH_ESCALATE_RE = re.compile(
    r"(?:--uid\s*=\s*0|--gid\s*=\s*0|--caps\s*=|--keep\s*=\s*1|--inh\s*=)",
    re.IGNORECASE,
)
_SENSITIVE_ACL_PATH_RE = re.compile(
    r"(?:(?:^|[\s'\"=])(?:~|/home/[^/\s]+)/\.(?:ssh|aws|kube|gnupg)\b|"
    r"(?:^|[\s'\"=])(?:/etc(?:/|\b)|/root(?:/|\b)|/var/run/docker\.sock\b))",
    re.IGNORECASE,
)
_SENSITIVE_GETFACL_RE = re.compile(
    r"(?:^|[\s'\"])(?:/etc/shadow\b|/etc/gshadow\b|/root(?:/|\b)|(?:~|/home/[^/\s]+)/\.ssh\b)",
    re.IGNORECASE,
)


def check_sandbox_escape_rules(command: str, segments: list[Any]) -> list[Finding]:
    """Detect cgroup release_agent, procfs host escape, pivot_root/capsh, and sensitive ACL tampering."""
    findings: list[Finding] = []
    if not command:
        return findings

    m_cg = _CGROUP_KERNEL_ESCAPE_RE.search(command)
    if m_cg:
        findings.append(
            Finding(
                rule_id="ASG-SANDBOX-001",
                severity=Severity.CRITICAL,
                category="sandbox_escape",
                message=(
                    f"Blocked container/sandbox escape write targeting kernel helper `{m_cg.group(0)}`."
                ),
                segment=command[:120],
                remediation="Deny writes to cgroup release_agent/notify_on_release and /proc/sys/kernel/*.",
            )
        )

    m_proc = _PROCFS_ESCAPE_RE.search(command)
    if m_proc:
        findings.append(
            Finding(
                rule_id="ASG-SANDBOX-002",
                severity=Severity.CRITICAL,
                category="sandbox_escape",
                message=f"Blocked procfs host-boundary/memory escape access `{m_proc.group(0)}`.",
                segment=command[:120],
                remediation="Block access to /proc/1/*, /proc/*/mem, /proc/kcore, and /proc/sysrq-trigger.",
            )
        )

    for seg in segments:
        raw = getattr(seg, "raw", "") or ""
        tokens = list(getattr(seg, "tokens", ()) or ())
        if not tokens:
            continue
        head = tokens[0].rsplit("/", 1)[-1].lower()
        rest = " ".join(tokens[1:])

        if head == "pivot_root":
            findings.append(
                Finding(
                    rule_id="ASG-SANDBOX-003",
                    severity=Severity.HIGH,
                    category="sandbox_escape",
                    message="Blocked `pivot_root` root-filesystem namespace escape attempt.",
                    segment=raw[:120],
                    remediation="Deny root-filesystem pivoting from agent shells.",
                )
            )
        elif head == "capsh" and _CAPSH_ESCALATE_RE.search(rest):
            findings.append(
                Finding(
                    rule_id="ASG-SANDBOX-003",
                    severity=Severity.HIGH,
                    category="sandbox_escape",
                    message="Blocked `capsh` UID/GID or Linux capability escalation flags.",
                    segment=raw[:120],
                    remediation="Deny capability elevation (`capsh --uid=0/--caps/--keep=1`).",
                )
            )
        elif head == "setfacl" and _SENSITIVE_ACL_PATH_RE.search(f" {rest}"):
            findings.append(
                Finding(
                    rule_id="ASG-SANDBOX-003",
                    severity=Severity.HIGH,
                    category="sandbox_escape",
                    message=(
                        "Blocked `setfacl` permission expansion on sensitive system/credential path."
                    ),
                    segment=raw[:120],
                    remediation="Restrict ACL changes strictly to project workspace directories.",
                )
            )
        elif head == "getfacl" and _SENSITIVE_GETFACL_RE.search(f" {rest}"):
            findings.append(
                Finding(
                    rule_id="ASG-SANDBOX-003",
                    severity=Severity.HIGH,
                    category="sandbox_escape",
                    message="Blocked `getfacl` reconnaissance against sensitive system/credential path.",
                    segment=raw[:120],
                    remediation="Deny ACL reconnaissance on /etc/shadow, /root, and ~/.ssh.",
                )
            )

    return findings
