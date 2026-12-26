"""TDD tests for v0.27.0 Unix process & tmux safety guards (`ASG-PROC-001..003`, Deck #337)."""
from __future__ import annotations

import json

import pytest

from agent_shell_guard import __version__, evaluate_command
from agent_shell_guard.cli import main
from agent_shell_guard.models import Decision, GuardPolicy, Severity
from agent_shell_guard.rules import BUILTIN_RULES


def test_version_and_proc_rules_registered() -> None:
    assert __version__ == "0.33.0"
    ids = {r.rule_id for r in BUILTIN_RULES}
    assert {"ASG-PROC-001", "ASG-PROC-002", "ASG-PROC-003", "ASG-PROC-004"} <= ids
    assert len(BUILTIN_RULES) == 67


# --- ASG-PROC-001: pgrep -f / pkill -f wrapper self-match ---


@pytest.mark.parametrize(
    "cmd",
    [
        "until ! pgrep -f reparse-all; do sleep 5; done",
        "pgrep -fa 'marker-zz9-not-running'; echo inner_rc=$?",
        "pgrep -fa marker-zz9-not-running >/tmp/o.txt",
        "pgrep -fa marker-zz9-not-running 2>&1",
        "pgrep -fa marker-zz9-not-running | cat",
        "trap 'echo' EXIT; pgrep -fa marker-zz9-not-running",
        "pgrep -f a.b && echo running",
        "if pgrep -f my-worker; then echo busy; fi",
        "pgrep --full my-daemon | head -n 5",
    ],
)
def test_proc_001_warns_on_pgrep_full_self_match_with_tail(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision is Decision.WARN
    hits = [f for f in res.findings if f.rule_id == "ASG-PROC-001"]
    assert hits, f"Expected ASG-PROC-001 for: {cmd}"
    assert hits[0].severity is Severity.WARN


def test_proc_001_policy_can_escalate_pgrep_warn_to_deny() -> None:
    pol = GuardPolicy(block_rules=frozenset({"ASG-PROC-001"}))
    res = evaluate_command("pgrep -fa reparse-all; echo done", policy=pol)
    assert res.decision is Decision.DENY
    assert res.findings[0].rule_id == "ASG-PROC-001"
    assert res.findings[0].severity is Severity.HIGH


@pytest.mark.parametrize(
    "cmd",
    [
        "pkill -f 'marker-zz9-not-running'; echo after_pkill",
        "pkill -9f my-job >/tmp/kill.log",
        "pkill --full worker-sync | cat",
        "pkill -f my-job && echo killed",
    ],
)
def test_proc_001_denies_pkill_full_self_match_with_tail(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision is Decision.DENY
    hits = [f for f in res.findings if f.rule_id == "ASG-PROC-001"]
    assert hits, f"Expected ASG-PROC-001 DENY for: {cmd}"
    assert hits[0].severity is Severity.HIGH


@pytest.mark.parametrize(
    "cmd",
    [
        # Safe flags excluding ancestors / exact / parent / pidfile
        "pgrep -A -f reparse-all; echo $?",
        "pgrep -Afa 'marker-zz9-not-running'; echo $?",
        "pgrep --ignore-ancestors -f my-job | cat",
        "pgrep -f '[p]ython' | cat",
        "pgrep -fa '[m]arker-zz9-not-running'; echo $?",
        "pkill -A -f my-worker; echo done",
        "pkill -f '[m]y-worker'; echo done",
        "pgrep -x worker; echo $?",
        "pgrep -fx worker; echo $?",
        "pgrep -P 1234 -f worker; echo $?",
        "pgrep -F /var/run/worker.pid -f worker; echo $?",
        # Anchor prevents matching `/bin/bash -c ...`
        "pgrep -f '^python3 worker.py'; echo $?",
        # Command substitution pattern explicitly skipped (safe pattern file)
        'pgrep -f "$(cat /tmp/pat)"; echo $?',
        # Bare exec (no shell tail/redirect/pipe/loop)
        "pgrep -fa marker-zz9-not-running",
        "true && pgrep -fa marker-zz9-not-running",
        # Valid specific targeted pkill with bracket trick
        "pkill -f '[r]eparse-all'; echo done",
    ],
)
def test_proc_001_zero_fp_on_safe_pgrep_pkill(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert not any(f.rule_id == "ASG-PROC-001" for f in res.findings), (
        f"Unexpected ASG-PROC-001 for safe command: {cmd} -> {res.findings}"
    )


def test_proc_001_handles_invalid_and_redos_regex_safely() -> None:
    # Unclosed bracket is invalid regex; must not crash.
    res_bad = evaluate_command("pgrep -f '[unclosed'; echo done")
    assert res_bad.decision is Decision.ALLOW
    # Nested quantifier regex must not hang.
    res_redos = evaluate_command("pgrep -f '(a+)+$'; echo done")
    assert not any(f.rule_id == "ASG-PROC-001" for f in res_redos.findings)


# --- ASG-PROC-002: broad pkill / killall on system/runtime names ---


@pytest.mark.parametrize(
    "cmd",
    [
        "pkill -x sleep",
        "pkill -9 -x sleep",
        "pkill sleep",
        "pkill python3",
        "pkill -9 python",
        "pkill node",
        "pkill bash",
        "pkill sh",
        "pkill curl",
        "pkill ssh",
        "killall sleep",
        "killall -9 python3",
        "killall -q node",
        "pkill -f '^python3$'",
        "pkill -A -f sleep",
    ],
)
def test_proc_002_denies_broad_pkill_killall(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision is Decision.DENY
    hits = [f for f in res.findings if f.rule_id == "ASG-PROC-002"]
    assert hits, f"Expected ASG-PROC-002 for: {cmd}"
    assert hits[0].severity is Severity.HIGH


@pytest.mark.parametrize(
    "cmd",
    [
        "pkill -P 1234 sleep",
        "pkill -s 555 python3",
        "pkill -F /tmp/app.pid node",
        "pkill -u appuser sleep",
        "pkill --uid 1001 python3",
        "pkill --parent 42 bash",
        "killall -u testuser sleep",
        "killall -s TERM my-custom-daemon",
        "pkill my-custom-worker",
        "pkill -f '[p]ython3 my_unique_worker.py'",
        "pkill -A -f 'python3 my_unique_worker.py'",
        "killall my-custom-binary",
    ],
)
def test_proc_002_zero_fp_on_scoped_or_specific_targets(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert not any(f.rule_id == "ASG-PROC-002" for f in res.findings), (
        f"Unexpected ASG-PROC-002 for safe command: {cmd} -> {res.findings}"
    )


# --- ASG-PROC-003: tmux kill-server / kill-session -a without isolated socket ---


@pytest.mark.parametrize(
    "cmd",
    [
        "tmux kill-server",
        "sudo tmux kill-server",
        "tmux -2 kill-server",
        "tmux -f /etc/tmux.conf kill-server",
        "tmux kill-session -a",
        "tmux kill-session --all",
        "tmux kill-session -a -t keep-me",
        "tmux kill-session -at keep-me",
        "tmux kill-ses -a",
        "tmux new-session -d \\; kill-server",
    ],
)
def test_proc_003_denies_unscoped_tmux_kill(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision is Decision.DENY
    hits = [f for f in res.findings if f.rule_id == "ASG-PROC-003"]
    assert hits, f"Expected ASG-PROC-003 for: {cmd}"
    assert hits[0].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "cmd",
    [
        "tmux -L test kill-server",
        "tmux -Ltest kill-server",
        "tmux -S /tmp/isolated.sock kill-server",
        "tmux -S/tmp/isolated.sock kill-session -a",
        "tmux -L ci kill-session -a -t main",
        "tmux kill-session -t my-worker",
        "tmux kill-session -t a",
        "tmux list-sessions",
        "tmux ls",
    ],
)
def test_proc_003_zero_fp_on_isolated_or_targeted_tmux(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert not any(f.rule_id == "ASG-PROC-003" for f in res.findings), (
        f"Unexpected ASG-PROC-003 for safe command: {cmd} -> {res.findings}"
    )


def test_cli_reports_v0270_rules_and_check(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules", "--json"]) == 0
    catalog = json.loads(capsys.readouterr().out)
    assert len(catalog) == 67
    ids = {r["rule_id"] for r in catalog}
    assert {"ASG-PROC-001", "ASG-PROC-002", "ASG-PROC-003"} <= ids

    rc = main(["check", "tmux kill-server", "--json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["blocked"] is True
    assert out["findings"][0]["rule_id"] == "ASG-PROC-003"

    rc_safe = main(["check", "tmux -L test kill-server", "--json"])
    assert rc_safe == 0
    out_safe = json.loads(capsys.readouterr().out)
    assert out_safe["blocked"] is False
