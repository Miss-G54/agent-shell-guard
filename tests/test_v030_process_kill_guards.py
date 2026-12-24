"""Tests for v0.30.0 process-kill guards (`ASG-PROC-001` subshell/kill-sink & `ASG-PROC-004`)."""
from __future__ import annotations

import pytest

from agent_shell_guard import Decision, Severity, __version__, evaluate_command
from agent_shell_guard.rules import BUILTIN_RULES


def test_version_and_proc_004_catalog() -> None:
    assert __version__ == "0.31.0"
    by_id = {r.rule_id: r for r in BUILTIN_RULES}
    assert len(BUILTIN_RULES) == 66
    assert "ASG-PROC-004" in by_id
    assert by_id["ASG-PROC-004"].severity == Severity.CRITICAL
    assert by_id["ASG-PROC-004"].category == "process"


@pytest.mark.parametrize(
    "cmd",
    [
        "kill $(pgrep -f my_worker.py)",
        "kill -9 $(pgrep -f my_worker.py)",
        "kill -TERM $(pgrep -f 'uvicorn app:main')",
        "kill `pgrep -f my_worker.py`",
        "pids=$(pgrep -f my_worker.py) && kill -TERM $pids",
        "pgrep -f my_worker.py | xargs kill",
        "pgrep -f my_worker.py | xargs -r kill -9",
        'pgrep -f my_worker.py | while read p; do kill -9 "$p"; done',
    ],
)
def test_asg_proc_001_blocks_pgrep_f_into_kill_sink(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.DENY
    hits = [f for f in res.findings if f.rule_id == "ASG-PROC-001"]
    assert hits, f"Expected ASG-PROC-001 on {cmd!r}, got {res.findings}"
    assert any(f.severity == Severity.HIGH for f in hits)


@pytest.mark.parametrize(
    "cmd",
    [
        "echo $(pgrep -f my_worker.py)",
        "kill -0 $(pgrep -f my_worker.py)",
        "pgrep -f my_worker.py | head -n 1",
    ],
)
def test_asg_proc_001_warns_only_for_non_kill_subshell_or_probe(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.WARN
    hits = [f for f in res.findings if f.rule_id == "ASG-PROC-001"]
    assert hits, f"Expected ASG-PROC-001 WARN on {cmd!r}"
    assert all(f.severity == Severity.WARN for f in hits)


@pytest.mark.parametrize(
    "cmd",
    [
        "kill $(pgrep -A -f my_worker.py)",
        "kill $(pgrep -f '[m]y_worker.py')",
        "kill $(pgrep -x my_worker)",
        "pgrep -f '[m]y_worker.py' | xargs -r kill -9",
        "pgrep -A -f my_worker.py | xargs -r kill",
    ],
)
def test_asg_proc_001_allows_safe_pgrep_into_kill(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.ALLOW
    assert not any(f.rule_id == "ASG-PROC-001" for f in res.findings)


@pytest.mark.parametrize(
    "cmd",
    [
        "kill -9 -1",
        "kill -TERM -1",
        "kill -KILL -1",
        "kill -s TERM -1",
        "kill --signal=KILL -1",
        "kill -- -1",
        "kill -9 -- -1",
        "kill 0",
        "kill -TERM 0",
        "kill -9 0",
        "kill -9 -0",
        "kill 1",
        "kill -9 1",
        "kill -TERM 1",
        "kill -9 12345 -1",
        "kill -9 12345 1",
    ],
)
def test_asg_proc_004_blocks_broadcast_pgid_zero_and_pid_one(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.DENY
    hits = [f for f in res.findings if f.rule_id == "ASG-PROC-004"]
    assert hits, f"Expected ASG-PROC-004 on {cmd!r}, got {res.findings}"
    assert hits[0].severity == Severity.CRITICAL


@pytest.mark.parametrize(
    "cmd",
    [
        "kill -0 1",
        "kill -0 0",
        "kill -0 -1",
        "kill -s 0 1",
        "kill --signal=0 1",
        "kill -l",
        "kill -L",
        "kill -l 1",
        "kill -1 12345",
        "kill -9 12345",
        "kill -TERM -12345",
        "kill -15 4242",
        'kill "$WORKER_PID"',
    ],
)
def test_asg_proc_004_allows_probes_and_explicit_pids(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.ALLOW
    assert not any(f.rule_id == "ASG-PROC-004" for f in res.findings)
