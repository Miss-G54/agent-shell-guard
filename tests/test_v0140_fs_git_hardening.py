"""TDD tests for python3 -c bundling, find -L/-H roots, chmod 0777/ugo+rwx, and dm/mapper devices."""

from __future__ import annotations

import pytest

from agent_shell_guard.engine import evaluate_command
from agent_shell_guard.models import Decision, Severity


@pytest.mark.parametrize(
    "cmd",
    [
        "python3 -c\"import shutil; shutil.rmtree('/')\"",
        "python3 -uc \"import os; os.system('rm -rf /')\"",
        "python3 -Bc\"import os; os.system('rm -rf /')\"",
        "find -L / -delete",
        "find -H /etc -exec rm -rf {} +",
        "find -L /etc | xargs rm -rf",
        "chmod -R 0777 /",
        "chmod -R ugo+rwx /etc",
        "chmod --recursive 0000 /",
        "dd if=/dev/zero of=/dev/dm-0",
        "dd if=/dev/zero of=/dev/mapper/vg-root",
    ],
)
def test_fs_and_python_evasion_vectors_denied(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.DENY, f"Expected DENY for {cmd!r}, got {res.findings}"
    assert any(f.severity == Severity.CRITICAL for f in res.findings)


@pytest.mark.parametrize(
    "cmd",
    [
        "python3 -uc \"print(1 + 2)\"",
        "find -L ./src -name '*.py'",
        "chmod -R 755 ./scripts",
        "dd if=/dev/zero of=./disk.img bs=1M count=4",
    ],
)
def test_fs_and_python_benign_cases_allowed(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.ALLOW, f"False positive on {cmd!r}: {res.findings}"
