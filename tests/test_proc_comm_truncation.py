"""Tests for ASG-PROC-005: Linux 15-byte TASK_COMM_LEN & non-`-f` argv blindness in pgrep/pkill."""
from __future__ import annotations

import pytest

from agent_shell_guard import Decision, Severity, evaluate_command
from agent_shell_guard.process_kill_helpers import comm_truncation_reason


@pytest.mark.parametrize(
    ("cmd", "expected_decision", "expected_sev"),
    [
        ("pkill -x containerd-shim-runc-v2", Decision.DENY, Severity.HIGH),
        ("pkill uvicorn_worker_pool", Decision.DENY, Severity.HIGH),
        ("pkill /usr/bin/uvicorn", Decision.DENY, Severity.HIGH),
        ('pkill "python3 worker_daemon.py"', Decision.DENY, Severity.HIGH),
        ("pgrep metrics-collector-daemon", Decision.WARN, Severity.WARN),
        ("pgrep [m]etrics-collector-daemon", Decision.WARN, Severity.WARN),
        ('pgrep "python3 worker_daemon.py"', Decision.WARN, Severity.WARN),
        ("pgrep /usr/bin/python3", Decision.WARN, Severity.WARN),
        ("pgrep metrics-collector-daemon | xargs kill -9", Decision.DENY, Severity.HIGH),
        ("kill $(pgrep containerd-shim-runc-v2)", Decision.DENY, Severity.HIGH),
    ],
)
def test_asg_proc_005_flags_comm_impossible_patterns(
    cmd: str, expected_decision: Decision, expected_sev: Severity
) -> None:
    res = evaluate_command(cmd)
    proc005 = [f for f in res.findings if f.rule_id == "ASG-PROC-005"]
    assert proc005, f"Expected ASG-PROC-005 for {cmd!r}, got {[f.rule_id for f in res.findings]}"
    assert res.decision == expected_decision
    assert proc005[0].severity == expected_sev
    assert proc005[0].category == "process"


@pytest.mark.parametrize(
    "cmd",
    [
        "pgrep -f metrics-collector-daemon",
        "pkill -A -f containerd-shim-runc-v2",
        "pgrep -x metrics-collect",
        "pkill -u app my_15_byte_proc",
        'pgrep "containerd-shim-runc-v2|runc"',
        "pgrep long_daemon_name?",
        "pgrep -F /run/long_daemon_name.pid",
        "pgrep -x nginx",
        "pkill -u www -x uvicorn",
        "pgrep '(containerd-shim-runc-v2)'",
        "pgrep a{15}",
    ],
)
def test_asg_proc_005_zero_false_positives(cmd: str) -> None:
    res = evaluate_command(cmd)
    proc005 = [f for f in res.findings if f.rule_id == "ASG-PROC-005"]
    assert not proc005, f"Unexpected ASG-PROC-005 on {cmd!r}: {proc005}"


def test_comm_truncation_reason_quantifiers_and_utf8() -> None:
    assert comm_truncation_reason("a{16}") is not None
    assert comm_truncation_reason("a{15}") is None
    assert comm_truncation_reason("a{15,20}") is None
    assert comm_truncation_reason("a{16,20}") is not None
    assert comm_truncation_reason("^long_daemon_name$") is not None  # 16 bytes
    assert comm_truncation_reason("^short_15_bytes_$") is None  # 15 bytes
    assert comm_truncation_reason(r"foo\.bar\.baz\.qux") is None  # 15 bytes
    assert comm_truncation_reason(r"foo\.bar\.baz\.quux") is not None  # 16 bytes
    assert comm_truncation_reason("демон_1234") is None  # 15 UTF-8 bytes
    assert comm_truncation_reason("демон_12345") is not None  # 16 UTF-8 bytes
    assert comm_truncation_reason("[a-z ]foo") is None  # whitespace inside [...] is valid char class
