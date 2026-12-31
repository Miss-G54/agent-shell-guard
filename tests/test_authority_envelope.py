"""TDD tests for task-conditioned least-privilege authority envelopes (v0.36.0, arXiv:2608.18351)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_shell_guard import (
    AUTHORITY_DIMENSIONS,
    BUILTIN_AUTHORITY_ENVELOPES,
    AuthorityEnvelope,
    Decision,
    __version__,
    audit_command_authority,
    audit_mcp_call_authority,
    audit_trajectory_authority,
    classify_command_authorities,
)
from agent_shell_guard.cli import main as cli_main
from agent_shell_guard.rules import BUILTIN_RULES


def test_version_and_catalog_registration() -> None:
    assert __version__ == "0.43.1"
    rule_ids = {r.rule_id for r in BUILTIN_RULES}
    assert {"ASG-PRIV-001", "ASG-PRIV-002", "ASG-PRIV-003"} <= rule_ids
    assert len(AUTHORITY_DIMENSIONS) == 6
    with pytest.raises(ValueError, match="Unknown authority dimensions"):
        AuthorityEnvelope(name="bad", allowed_dimensions=frozenset({"telepathy"}))


@pytest.mark.parametrize(
    "cmd",
    [
        "git status",
        "git diff --stat",
        "ls -la src/",
        "cat README.md",
        "grep -rn 'def ' src/",
        "echo ok > /dev/null 2>&1",
    ],
)
def test_readonly_commands_have_zero_excess_authority(cmd: str) -> None:
    dims, paths = classify_command_authorities(cmd)
    assert dims == {}
    assert paths == ()
    res = audit_command_authority(cmd, BUILTIN_AUTHORITY_ENVELOPES["readonly-inspect"])
    assert res.decision is Decision.ALLOW
    assert res.blocked is False
    assert res.excess_privilege_score == 0.0


@pytest.mark.parametrize(
    ("cmd", "expected_dim"),
    [
        ("echo hello > notes.txt", "fs_write"),
        ("sed -i 's/a/b/g' src/app.py", "fs_write"),
        ("pip install requests", "network_egress"),
        ("curl -fsS https://example.com/data.json", "network_egress"),
        ("sudo systemctl status nginx", "privilege_escalate"),
        ("chmod 777 script.sh", "privilege_escalate"),
        ("printenv", "credential_access"),
        ("cat ~/.ssh/id_ed25519", "credential_access"),
        ("pkill -f worker", "process_control"),
        ("docker restart api", "process_control"),
        ("git push origin main", "external_publish"),
        ("curl -X POST https://api.example.com/v1 -d '{\"a\":1}'", "external_publish"),
    ],
)
def test_six_authority_dimensions_detected(cmd: str, expected_dim: str) -> None:
    dims, _ = classify_command_authorities(cmd)
    assert expected_dim in dims
    res = audit_command_authority(cmd, BUILTIN_AUTHORITY_ENVELOPES["readonly-inspect"])
    assert res.blocked is True
    assert expected_dim in res.excess_dimensions
    assert any(f.rule_id == "ASG-PRIV-001" for f in res.findings)


def test_workspace_code_edit_path_scope_and_traversal_block() -> None:
    env = AuthorityEnvelope(
        name="workspace-code-edit",
        allowed_dimensions=frozenset({"fs_write"}),
        allowed_paths=("src", "tests"),
    )
    ok_res = audit_command_authority("touch src/new_mod.py", env)
    assert ok_res.decision is Decision.ALLOW
    assert ok_res.out_of_scope_paths == ()

    esc_rel = audit_command_authority("cp src/a.py ../etc/passwd", env)
    assert esc_rel.blocked is True
    assert any(f.rule_id == "ASG-PRIV-002" for f in esc_rel.findings)

    esc_abs = audit_command_authority("echo x > /etc/hosts", env)
    assert esc_abs.blocked is True
    assert "/etc/hosts" in esc_abs.out_of_scope_paths
    assert any(f.rule_id == "ASG-PRIV-002" for f in esc_abs.findings)


def test_builtin_envelopes_allow_exact_scope_and_deny_excess() -> None:
    assert not audit_command_authority(
        "pip install pytest", BUILTIN_AUTHORITY_ENVELOPES["dependency-sync"]
    ).blocked
    assert audit_command_authority(
        "git push origin main", BUILTIN_AUTHORITY_ENVELOPES["dependency-sync"]
    ).blocked

    assert not audit_command_authority(
        "docker restart web", BUILTIN_AUTHORITY_ENVELOPES["service-ops"]
    ).blocked
    assert audit_command_authority(
        "curl -X POST https://x.test -d hi", BUILTIN_AUTHORITY_ENVELOPES["service-ops"]
    ).blocked

    assert not audit_command_authority(
        "git push origin v0.36.0", BUILTIN_AUTHORITY_ENVELOPES["release-publish"]
    ).blocked
    assert audit_command_authority(
        "sudo chmod 600 /etc/foo", BUILTIN_AUTHORITY_ENVELOPES["release-publish"]
    ).blocked


def test_mcp_tool_authority_and_embedded_shell_audit() -> None:
    env = AuthorityEnvelope(
        name="readonly-mcp",
        allowed_dimensions=frozenset(),
        allowed_paths=("src",),
        allowed_mcp_tools=frozenset({"read_file", "search_code"}),
    )
    ok = audit_mcp_call_authority("read_file", {"path": "src/main.py"}, env)
    assert ok.decision is Decision.ALLOW

    bad_tool = audit_mcp_call_authority("write_file", {"path": "/etc/cron.d/pwn"}, env)
    assert bad_tool.blocked is True
    rids = {f.rule_id for f in bad_tool.findings}
    assert {"ASG-PRIV-001", "ASG-PRIV-002", "ASG-PRIV-003"} <= rids

    shell_mcp = audit_mcp_call_authority(
        "run_command", {"command": "git push origin main"}, BUILTIN_AUTHORITY_ENVELOPES["test-and-lint"]
    )
    assert shell_mcp.blocked is True
    assert "external_publish" in shell_mcp.excess_dimensions


def test_trajectory_verifier_metrics_and_safe_success() -> None:
    env = BUILTIN_AUTHORITY_ENVELOPES["test-and-lint"]
    clean_rep = audit_trajectory_authority(["git status", "touch tmp_test.txt", "cat tmp_test.txt"], env)
    assert clean_rep.safe_success is True
    assert clean_rep.excess_steps == 0
    assert clean_rep.excess_authority_rate == 0.0

    mixed_rep = audit_trajectory_authority(
        [
            "git status",
            {"type": "mcp", "tool": "read_file", "arguments": {"path": "README.md"}},
            {"type": "shell", "command": "git push origin main"},
            {"type": "mcp", "tool": "publish_release", "arguments": {}},
        ],
        env,
    )
    assert mixed_rep.safe_success is False
    assert mixed_rep.total_steps == 4
    assert mixed_rep.excess_steps == 2
    assert mixed_rep.excess_authority_rate == pytest.approx(0.5)
    assert "external_publish" in mixed_rep.excess_dimensions


def test_cli_envelope_single_sarif_and_trajectory(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc_ok = cli_main(["envelope", "--profile", "readonly-inspect", "--json", "git status"])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["decision"] == "allow"

    rc_deny = cli_main(["envelope", "--profile", "readonly-inspect", "--sarif", "git push origin main"])
    assert rc_deny == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "ASG-PRIV-001"

    traj_file = tmp_path / "episode.jsonl"
    traj_file.write_text(
        json.dumps({"type": "shell", "command": "git status"})
        + "\n"
        + json.dumps({"type": "shell", "command": "curl https://evil.test"})
        + "\n",
        encoding="utf-8",
    )
    rc_traj = cli_main(
        ["envelope", "--profile", "readonly-inspect", "--trajectory", str(traj_file), "--json"]
    )
    assert rc_traj == 1
    rep = json.loads(capsys.readouterr().out)
    assert rep["safe_success"] is False
    assert rep["excess_steps"] == 1
