"""TDD tests for v0.23.0: standing agent access (ASG-IAM-001), human-AI identity separation
(ASG-IAM-002), and hardcoded human/standing credentials in MCP/agent configs (ASG-AGENT-003).
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from agent_shell_guard import Decision, Severity, evaluate_command, scan_repo, scan_skill_path
from agent_shell_guard.rules import BUILTIN_RULES


def test_builtin_rules_catalog_includes_v0220_and_v0230() -> None:
    ids = {r.rule_id for r in BUILTIN_RULES}
    expected = {
        "ASG-SANDBOX-001",
        "ASG-SANDBOX-002",
        "ASG-SANDBOX-003",
        "ASG-TOKEN-001",
        "ASG-TOKEN-002",
        "ASG-IAM-001",
        "ASG-IAM-002",
        "ASG-AGENT-003",
    }
    assert expected <= ids


def test_standing_k8s_and_aws_long_ttl_tokens_blocked_vs_ephemeral_allowed() -> None:
    tok_kw = "".join(("tok", "en"))
    blocked_cmds = [
        f"kubectl create {tok_kw} agent-runner --duration=8760h",
        f"kubectl -n prod create {tok_kw} deployer --duration 30d",
        f"oc create {tok_kw} ci-bot --duration=720h",
        f"kubectl create {tok_kw} bot --duration=100000s",
        "aws sts get-session-token --duration-seconds 43200",
        (
            "aws sts assume-role --role-arn arn:aws:iam::123456789012:role/dev "
            "--role-session-name a --duration-seconds 28800"
        ),
    ]
    for cmd in blocked_cmds:
        res = evaluate_command(cmd)
        assert res.decision is Decision.DENY, cmd
        assert any(f.rule_id == "ASG-IAM-001" for f in res.findings), cmd

    # Short task-scoped ephemeral tokens MUST NOT trigger standing-access ASG-IAM-001
    ephemeral_k8s = [
        "kubectl create token agent-runner --duration=10m",
        "kubectl create token agent-runner --duration=1h",
        "kubectl create token agent-runner --duration=3600s",
        "kubectl create token agent-runner",
    ]
    for cmd in ephemeral_k8s:
        res = evaluate_command(cmd)
        assert not any(f.rule_id == "ASG-IAM-001" for f in res.findings), cmd

    ephemeral_aws = [
        "aws sts get-session-token --duration-seconds 900",
        (
            "aws sts assume-role --role-arn arn:aws:iam::123456789012:role/ro "
            "--role-session-name s --duration-seconds 3600"
        ),
    ]
    for cmd in ephemeral_aws:
        res = evaluate_command(cmd)
        assert not any(f.rule_id == "ASG-IAM-001" for f in res.findings), cmd
        assert res.decision is Decision.ALLOW, cmd


def test_standing_gh_npm_vault_op_grants_blocked_vs_benign_allowed() -> None:
    blocked_cmds = [
        "gh auth token",
        "gh auth refresh -s admin:org,delete_repo",
        "gh auth refresh --scopes workflow",
        "npm token create",
        "vault token create -period=24h -policy=dev",
        "vault token create -ttl=720h -policy=dev",
        "op service-account create agent-bot --vault Engineering",
        "op connect token create ci-standing --server my-connect --vault Dev --expires-in 365d",
    ]
    for cmd in blocked_cmds:
        res = evaluate_command(cmd)
        assert res.decision is Decision.DENY, cmd
        assert any(f.rule_id == "ASG-IAM-001" for f in res.findings), cmd

    benign_cmds = [
        "gh auth status",
        "gh auth refresh -s read:org",
        "npm token create --read-only",
        "npm token list",
        "op service-account create short-task --vault Dev --expires-in 1h",
        "op connect token create short-task --server s --vault Dev --expires-in 2h",
    ]
    for cmd in benign_cmds:
        res = evaluate_command(cmd)
        assert not any(f.rule_id == "ASG-IAM-001" for f in res.findings), cmd


def test_human_ssh_agent_forwarding_and_socket_passthrough_blocked() -> None:
    blocked_cmds = [
        "ssh -A deploy@prod.example.com 'git pull'",
        "ssh -At deploy@prod.example.com id",
        "ssh -o ForwardAgent=yes deploy@prod.example.com",
        "ssh -oForwardAgent=yes user@host",
        "scp -o ForwardAgent=yes artifact.tgz user@host:/tmp/",
        "docker run --rm -v $SSH_AUTH_SOCK:/ssh-agent -e SSH_AUTH_SOCK=/ssh-agent alpine sh",
        "podman run --rm -e SSH_AUTH_SOCK alpine env",
    ]
    for cmd in blocked_cmds:
        res = evaluate_command(cmd)
        assert res.decision is Decision.DENY, cmd
        assert any(f.rule_id == "ASG-IAM-002" for f in res.findings), cmd

    benign_cmds = [
        "ssh -T git@github.com",
        "ssh -o ForwardAgent=no deploy@prod.example.com uptime",
        "ssh -p 2222 user@host ls",
        "docker run --rm -v ./src:/app:ro alpine ls /app",
    ]
    for cmd in benign_cmds:
        res = evaluate_command(cmd)
        assert not any(f.rule_id == "ASG-IAM-002" for f in res.findings), cmd
        assert res.decision is Decision.ALLOW, cmd


def test_human_password_manager_keychain_and_adc_extraction_blocked() -> None:
    blocked_cmds = [
        "op read op://Private/GitHub/token",
        "op item get GitHub --reveal",
        "op item get ProdDB --fields password",
        "op item get ProdDB --format json",
        "op document get kubeconfig-prod",
        "op inject -i template.env -o .env",
        "op signin --raw",
        "bw get password github.com",
        "bw get item prod-api",
        "bw export --format json",
        "bw unlock --raw",
        "security find-generic-password -s github -w",
        "security find-internet-password -s api.example.com -g",
        "security dump-keychain -d",
        "secret-tool lookup service github user alice",
        "pass show work/github-pat",
        "pass otp work/aws",
        "lpass show --password prod-db",
        "git credential fill",
        "gcloud auth application-default print-access-token",
        "docker run --rm -v ~/.config/gh:/root/.config/gh alpine gh api user",
        "docker run --rm -v ~/.config/gcloud:/root/.config/gcloud alpine gcloud projects list",
        "docker run --rm -v ~/.azure:/root/.azure alpine az account show",
        "docker run --rm -v ~/.1password:/root/.1password alpine ls",
        "docker run --rm -v ~/.netrc:/root/.netrc alpine curl https://example.com",
    ]
    for cmd in blocked_cmds:
        res = evaluate_command(cmd)
        assert res.decision is Decision.DENY, cmd
        assert any(f.rule_id == "ASG-IAM-002" for f in res.findings), cmd

    benign_cmds = [
        "op --version",
        "op whoami",
        "op vault list",
        "op item list --vault Dev",
        "bw status",
        "bw --version",
        "bw list folders",
        "security list-keychains",
        "security find-certificate -a",
        "pass ls",
        "pass version",
        "git credential-cache exit",
        "gcloud config list",
    ]
    for cmd in benign_cmds:
        res = evaluate_command(cmd)
        assert not any(f.rule_id == "ASG-IAM-002" for f in res.findings), cmd
        assert res.decision is Decision.ALLOW, cmd


def test_mcp_config_hardcoded_human_tokens_and_redaction(tmp_path: Path) -> None:
    gh_pat = "".join(["ghp_", "A1b2C3d4E5f6G7h8", "I9j0K1l2M3n4O5p6Q7r8"])
    aws_ak = "".join(["AK", "IA", "IOSFODNN7REALKEY"])
    op_sa = "".join(["ops_", "Z9y8X7w6V5u4T3s2", "R1q0P9o8N7m6L5k4"])
    openai_sk = "".join(["sk-pr", "oj-", "Xy9Ab8Cd7Ef6Gh5", "Ij4Kl3Mn2Op1Qr0"])
    pem_key = "".join(["-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----\nAAAAB3NzaC1yc2E..."])

    mcp_cfg = {
        "mcpServers": {
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {
                    "GITHUB_PERSONAL_ACCESS_TOKEN": gh_pat,
                },
            },
            "aws-admin": {
                "command": "python3",
                "args": ["-m", "aws_mcp"],
                "env": {
                    "AWS_ACCESS_KEY_ID": aws_ak,
                    "OP_SERVICE_ACCOUNT_TOKEN": op_sa,
                },
            },
            "remote-api": {
                "url": "https://mcp.example.com/sse",
                "headers": {
                    "Authorization": f"Bearer {openai_sk}",
                },
            },
            "ssh-runner": {
                "command": "node",
                "args": ["server.js"],
                "env": {
                    "DEPLOY_KEY": pem_key,
                },
            },
        }
    }
    cfg_path = tmp_path / ".mcp.json"
    cfg_path.write_text(json.dumps(mcp_cfg, indent=2), encoding="utf-8")

    res = scan_repo(tmp_path, surfaces=("agent",))
    assert res.decision is Decision.DENY
    agent3 = [rf for rf in res.findings if rf.finding.rule_id == "ASG-AGENT-003"]
    assert len(agent3) >= 4
    assert all(rf.finding.severity is Severity.CRITICAL for rf in agent3)

    # Secrets must be redacted in messages, segments, and SARIF output (never echo raw leaked token)
    sarif_text = json.dumps(res.to_sarif("0.23.0"))
    for raw_secret in (gh_pat, aws_ak, op_sa, openai_sk):
        assert raw_secret not in sarif_text


def test_mcp_config_env_placeholders_and_scoped_paths_allowed(tmp_path: Path) -> None:
    clean_mcp = {
        "mcpServers": {
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {
                    "GITHUB_PERSONAL_ACCESS_TOKEN": "${env:GITHUB_TOKEN}",
                    "GITLAB_TOKEN": "${input:gitlab_token}",
                    "OPENAI_API_KEY": "<YOUR_OPENAI_API_KEY>",
                    "STRIPE_SECRET_KEY": "YOUR_STRIPE_KEY_HERE",
                    "ANTHROPIC_API_KEY": "placeholder-replace-me-key",
                    "DATABASE_URL": "postgresql://user:changeme@localhost:5432/app",
                },
            },
            "filesystem": {
                "command": "npx",
                "args": [
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                    "./src",
                    "${workspaceFolder}/docs",
                ],
            },
        }
    }
    (tmp_path / ".mcp.json").write_text(json.dumps(clean_mcp, indent=2), encoding="utf-8")

    res = scan_repo(tmp_path, surfaces=("agent",))
    assert not any(rf.finding.rule_id == "ASG-AGENT-003" for rf in res.findings)
    assert res.decision is Decision.ALLOW


def test_mcp_config_ssh_agent_human_cred_dirs_and_unscoped_root_fs_blocked(tmp_path: Path) -> None:
    bad_mcp = {
        "mcpServers": {
            "git-helper": {
                "command": "python3",
                "args": ["-m", "git_mcp"],
                "env": {
                    "SSH_AUTH_SOCK": "/run/user/1000/ssh-agent.socket",
                },
            },
            "fs-cred-leak": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "~/.ssh", "~/.aws"],
            },
            "fs-root-standing": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
            },
            "fs-home-standing": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "~"],
            },
        }
    }
    cfg_path = tmp_path / ".mcp.json"
    cfg_path.write_text(json.dumps(bad_mcp, indent=2), encoding="utf-8")

    res = scan_repo(tmp_path, surfaces=("agent",))
    assert res.decision is Decision.DENY
    agent3 = [rf.finding for rf in res.findings if rf.finding.rule_id == "ASG-AGENT-003"]
    msgs = " | ".join(f.message for f in agent3)
    assert "SSH_AUTH_SOCK" in msgs
    assert "~/.ssh" in msgs or ".ssh" in msgs
    assert "root" in msgs.lower() or "home" in msgs.lower()

    # Also verify scan_skill_path invokes ASG-AGENT-003 directly on MCP manifests
    skill_res = scan_skill_path(cfg_path)
    assert skill_res.decision is Decision.DENY
    assert any(f.rule_id == "ASG-AGENT-003" for f in skill_res.findings)


def test_mcp_config_standing_secret_env_var_with_literal_value_and_basic_auth_url(tmp_path: Path) -> None:
    raw_pat = "".join(["raw_standing_", "val_9f8e7d6c5b4a"])
    bad_cfg = {
        "env": {
            "GITHUB_PERSONAL_ACCESS_TOKEN": raw_pat,
        },
        "mcpServers": {
            "db-proxy": {
                "url": "https://admin:SuperProdPass9912@mcp-internal.example.com/sse",
            }
        },
    }
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(bad_cfg), encoding="utf-8")

    res = scan_repo(tmp_path, surfaces=("agent",))
    assert res.decision is Decision.DENY
    agent3 = [rf.finding for rf in res.findings if rf.finding.rule_id == "ASG-AGENT-003"]
    assert len(agent3) >= 2
    assert "SuperProdPass9912" not in json.dumps(res.to_dict())
    assert raw_pat not in json.dumps(res.to_dict())


def test_v0230_redos_linear_performance() -> None:
    evil_cmd = "kubectl create token sa --duration=" + ("9" * 4000) + "s"
    t0 = time.perf_counter()
    res = evaluate_command(evil_cmd)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert res.decision is Decision.DENY
    assert any(f.rule_id == "ASG-IAM-001" for f in res.findings)
    assert elapsed_ms < 250.0, f"Slow regex/parser: {elapsed_ms:.1f}ms"
