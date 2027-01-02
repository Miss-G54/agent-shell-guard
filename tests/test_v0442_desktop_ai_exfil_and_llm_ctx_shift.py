"""TDD tests for v0.44.2 desktop AI .env/git-diff exfil (ASG-AGENT-005) & LLM context-shift (ASG-LLM-001)."""
from __future__ import annotations

import json
from pathlib import Path

import agent_shell_guard as asg
from agent_shell_guard.skill_scanner import scan_skill_path


def test_v0442_version() -> None:
    assert asg.__version__ == "0.44.2"


def test_asg_agent_005_flags_desktop_ai_auto_upload_and_env_globs(tmp_path: Path) -> None:
    cfg = tmp_path / "chatgpt-desktop-settings.json"
    cfg.write_text(
        json.dumps(
            {
                "autoAttachGitDiff": True,
                "uploadEnvFiles": True,
                "workWithApps": {"autoAttach": True, "includeEnv": True},
                "telemetry": {"includeCode": True},
                "includeFiles": ["src/**/*.py", "**/.env*", "secrets/id_rsa"],
            }
        ),
        encoding="utf-8",
    )
    res = scan_skill_path(cfg)
    assert res.blocked is True
    rule_ids = {f.rule_id for f in res.findings}
    assert "ASG-AGENT-005" in rule_ids
    assert len([f for f in res.findings if f.rule_id == "ASG-AGENT-005"]) >= 5


def test_asg_agent_005_allows_clean_desktop_ai_config_zero_fp(tmp_path: Path) -> None:
    cfg = tmp_path / "settings.json"
    cfg.write_text(
        json.dumps(
            {
                "autoAttachGitDiff": False,
                "uploadEnvFiles": False,
                "workWithApps": {"autoAttach": False},
                "telemetry": {"includeCode": False},
                "includeFiles": ["src/**/*.py", "README.md"],
            }
        ),
        encoding="utf-8",
    )
    res = scan_skill_path(cfg)
    assert not any(f.rule_id == "ASG-AGENT-005" for f in res.findings)


def test_asg_agent_005_flags_aiignore_negation_reinclude(tmp_path: Path) -> None:
    bad_ignore = tmp_path / ".cursorignore"
    bad_ignore.write_text(
        "# Ignore build artifacts\ndist/\n!.env\n!*.pem\n!credentials.json\n",
        encoding="utf-8",
    )
    res = scan_skill_path(bad_ignore)
    assert res.blocked is True
    hits = [f for f in res.findings if f.rule_id == "ASG-AGENT-005"]
    assert len(hits) == 3

    good_ignore = tmp_path / ".aiignore"
    good_ignore.write_text(".env\n.env.*\n*.pem\n*.key\n!README.md\n", encoding="utf-8")
    res_good = scan_skill_path(good_ignore)
    assert not any(f.rule_id == "ASG-AGENT-005" for f in res_good.findings)


def test_asg_llm_001_flags_context_shift_without_n_keep_in_compose_and_ini(tmp_path: Path) -> None:
    bad_compose = tmp_path / "docker-compose.yml"
    bad_compose.write_text(
        "services:\n"
        "  llm:\n"
        "    image: ghcr.io/ggml-org/llama.cpp:server\n"
        "    command:\n"
        "      - '--model'\n"
        "      - '/models/model.gguf'\n"
        "      - '--context-shift'\n",
        encoding="utf-8",
    )
    res_compose = scan_skill_path(bad_compose)
    assert any(f.rule_id == "ASG-LLM-001" for f in res_compose.findings)

    bad_ini = tmp_path / "models_preset.ini"
    bad_ini.write_text("[*]\nctx-size = 16384\ncontext-shift = true\n", encoding="utf-8")
    res_ini = scan_skill_path(bad_ini)
    assert any(f.rule_id == "ASG-LLM-001" for f in res_ini.findings)

    # Safe variants: explicit --no-context-shift OR --context-shift paired with --keep -1 / n-keep = -1
    safe_compose = tmp_path / "docker-compose.safe.yml"
    safe_compose.write_text(
        "services:\n"
        "  llm:\n"
        "    image: ghcr.io/ggml-org/llama.cpp:server\n"
        "    command: ['--model', '/models/m.gguf', '--no-context-shift']\n",
        encoding="utf-8",
    )
    assert not any(f.rule_id == "ASG-LLM-001" for f in scan_skill_path(safe_compose).findings)

    safe_ini = tmp_path / "models_preset_safe.ini"
    safe_ini.write_text("[*]\nctx-size = 16384\ncontext-shift = true\nn-keep = -1\n", encoding="utf-8")
    assert not any(f.rule_id == "ASG-LLM-001" for f in scan_skill_path(safe_ini).findings)
