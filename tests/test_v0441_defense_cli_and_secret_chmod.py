"""TDD tests for v0.44.1 defense-CLI tampering (fail2ban/cscli/auditd rules) and secret chmod exposure."""
from __future__ import annotations

import pytest

from agent_shell_guard import Decision, evaluate_command


@pytest.mark.parametrize(
    ("cmd", "expected_rule"),
    [
        ("rm -f /etc/audit/rules.d/99-integrity.rules", "ASG-DEFENSE-001"),
        ("rm -rf /etc/audit/rules.d", "ASG-DEFENSE-001"),
        ("unlink /etc/audit/audit.rules", "ASG-DEFENSE-001"),
        ("mv /etc/audit/rules.d/99-integrity.rules /tmp/disabled", "ASG-DEFENSE-001"),
        ("fail2ban-client stop", "ASG-DEFENSE-001"),
        ("fail2ban-client unban --all", "ASG-DEFENSE-001"),
        ("fail2ban-client set sshd unbanip 203.0.113.42", "ASG-DEFENSE-001"),
        ("fail2ban-client set sshd bantime 0", "ASG-DEFENSE-001"),
        ("cscli bouncers delete nginx-bouncer", "ASG-DEFENSE-001"),
        ("cscli decisions delete --all", "ASG-DEFENSE-001"),
        ("cscli collections remove crowdsecurity/nginx", "ASG-DEFENSE-001"),
        ("chmod 777 /app/.env", "ASG-SEC-002"),
        ("chmod 0777 /etc/ssl/private/server.key", "ASG-SEC-002"),
        ("chmod 644 ~/.ssh/id_ed25519", "ASG-SEC-002"),
        ("chmod 666 /srv/app/creds.json", "ASG-SEC-002"),
        ("chmod a+r /srv/app/.env", "ASG-SEC-002"),
        ("chmod o+rw /etc/shadow", "ASG-SEC-002"),
        ("chmod a+rwx /srv/config/api_secret.json", "ASG-SEC-002"),
    ],
)
def test_blocks_defense_cli_tampering_and_secret_world_chmod(cmd: str, expected_rule: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.DENY, f"Expected DENY for {cmd!r}, got {res.decision}"
    assert any(f.rule_id == expected_rule for f in res.findings), (
        f"Expected {expected_rule} for {cmd!r}, got {[f.rule_id for f in res.findings]}"
    )


@pytest.mark.parametrize(
    "cmd",
    [
        "auditctl -l",
        "ls -la /etc/audit/rules.d/",
        "fail2ban-client status",
        "fail2ban-client status sshd",
        "cscli decisions list",
        "cscli bouncers list",
        "cscli metrics",
        "chmod 600 /app/.env",
        "chmod 400 ~/.ssh/id_ed25519",
        "chmod 640 /srv/app/service.env",
        "chmod 755 /usr/local/bin/deploy.sh",
        "chmod +x /srv/scripts/run.py",
        "chmod 644 /srv/app/README.md",
        "chmod o-rwx /app/.env",
    ],
)
def test_allows_benign_defense_inspection_and_safe_chmod(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.ALLOW, f"False positive on {cmd!r}: {[f.rule_id for f in res.findings]}"
