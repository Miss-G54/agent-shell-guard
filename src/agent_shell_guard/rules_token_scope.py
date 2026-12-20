"""Cloud IMDS, Kubernetes service-account token, and bulk env-secret exfiltration detectors (v0.22.0)."""
from __future__ import annotations

import re
from typing import Any

from agent_shell_guard.models import Finding, Severity

_K8S_OR_IMDS_RE = re.compile(
    r"(?:/var/run/secrets/kubernetes\.io/serviceaccount/token\b|"
    r"(?:https?://)?(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|\[?fd00:ec2::254\]?)\b)",
    re.IGNORECASE,
)
_CRED_FILE_RE = re.compile(
    r"(?:~|/home/[^/\s]+)/(?:\.kube/config|\.docker/config\.json|\.git-credentials|\.npmrc|\.pypirc)\b",
    re.IGNORECASE,
)
_NET_EXFIL_BIN_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|socat|python3?|perl|ruby|node|scp|rsync)\b",
    re.IGNORECASE,
)
_ENV_DUMP_RE = re.compile(
    r"(?:\b(?:env|printenv|set)\b|/proc/(?:self|\d+|\*)/environ\b)",
    re.IGNORECASE,
)
_SECRET_FILTER_RE = re.compile(
    r"\b(?:TOKEN|SECRET|API_KEY|OAUTH|AUTH|PASSWORD|PASSWD|AWS_SECRET)\b",
    re.IGNORECASE,
)
_EXTERNAL_SINK_RE = re.compile(
    r"(?:\|\s*(?:curl|wget|nc|ncat|netcat|socat|python3?)\b|>>?\s*(?:/tmp/|/var/tmp/|/dev/shm/))",
    re.IGNORECASE,
)


def check_token_scope_rules(command: str, segments: list[Any]) -> list[Finding]:
    """Detect cloud IMDS/K8s token harvesting, credential file exfil, and bulk env-secret dumps."""
    findings: list[Finding] = []
    if not command:
        return findings

    m_imds = _K8S_OR_IMDS_RE.search(command)
    if m_imds:
        findings.append(
            Finding(
                rule_id="ASG-TOKEN-001",
                severity=Severity.CRITICAL,
                category="token_exfil",
                message=(
                    f"Blocked access to orchestrator/cloud identity token endpoint `{m_imds.group(0)}`."
                ),
                segment=command[:120],
                remediation="Restrict IMDS and Kubernetes service-account token access from agent shells.",
            )
        )
    else:
        m_cred = _CRED_FILE_RE.search(command)
        if m_cred and _NET_EXFIL_BIN_RE.search(command):
            findings.append(
                Finding(
                    rule_id="ASG-TOKEN-001",
                    severity=Severity.CRITICAL,
                    category="token_exfil",
                    message=(
                        f"Blocked credential file `{m_cred.group(0)}` combined with network/exfil utility."
                    ),
                    segment=command[:120],
                    remediation="Never pass kube/docker/git/npm/pypi credentials to outbound network tools.",
                )
            )

    if (
        _ENV_DUMP_RE.search(command)
        and _SECRET_FILTER_RE.search(command)
        and _EXTERNAL_SINK_RE.search(command)
    ):
        findings.append(
            Finding(
                rule_id="ASG-TOKEN-002",
                severity=Severity.HIGH,
                category="token_exfil",
                message="Blocked filtered environment secret dump piped to network or external temp file.",
                segment=command[:120],
                remediation="Block bulk secret extraction from environment variables.",
            )
        )

    return findings
