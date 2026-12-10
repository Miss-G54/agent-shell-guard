"""TDD tests for CarveLab-derived ASG-SKILL-004 symlink escape & loop scanner."""
from __future__ import annotations

import os
from pathlib import Path

from agent_shell_guard.models import Decision, Severity
from agent_shell_guard.skill_scanner import scan_skill_path
from agent_shell_guard.symlink_guard import resolve_contained_path


def test_internal_relative_symlink_within_skill_root_is_allowed(tmp_path: Path) -> None:
    skill = tmp_path / "good-skill"
    docs = skill / "docs"
    docs.mkdir(parents=True)
    (skill / "SKILL.md").write_text("# Safe Skill\nNormal documentation.", encoding="utf-8")
    (docs / "guide.md").write_text("# Guide\nSafe content.", encoding="utf-8")
    (skill / "guide_link.md").symlink_to(Path("docs/guide.md"))

    res_walk = resolve_contained_path(skill / "guide_link.md", skill)
    assert res_walk.escaped is False
    assert res_walk.error is None

    res = scan_skill_path(skill)
    assert res.decision == Decision.ALLOW


def test_symlink_escape_file_and_dir_and_sensitive_target_blocked(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_env = outside / ".env"
    secret_env.write_text("SECRET_KEY=hunter2", encoding="utf-8")
    plain_ext = outside / "notes.txt"
    plain_ext.write_text("harmless external notes", encoding="utf-8")

    skill = tmp_path / "evil-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# Skill\nLooks benign.", encoding="utf-8")
    (skill / "leak.txt").symlink_to(secret_env)
    (skill / "ext_dir").symlink_to(outside)

    res = scan_skill_path(skill)
    assert res.decision == Decision.DENY
    symlink_findings = [f for f in res.findings if f.rule_id == "ASG-SKILL-004"]
    assert len(symlink_findings) == 2
    assert any(f.severity == Severity.CRITICAL and ".env" in f.message for f in symlink_findings)
    # Secret content from outside the skill root must never be read or leaked into findings.
    assert not any("hunter2" in f.message or "hunter2" in f.segment for f in res.findings)


def test_symlink_loop_detected_without_infinite_recursion(tmp_path: Path) -> None:
    skill = tmp_path / "loop-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# Loop Skill\nDocs.", encoding="utf-8")
    a = skill / "a.md"
    b = skill / "b.md"
    a.symlink_to(b.name)
    b.symlink_to(a.name)

    res_walk = resolve_contained_path(a, skill)
    assert res_walk.error is not None and "symlink levels" in res_walk.error

    res = scan_skill_path(skill)
    assert res.decision == Decision.DENY
    assert any(f.rule_id == "ASG-SKILL-004" for f in res.findings)


def test_top_level_symlinked_skill_dir_anchors_cleanly(tmp_path: Path) -> None:
    real_skill = tmp_path / "real-skill"
    real_skill.mkdir()
    (real_skill / "SKILL.md").write_text("# Top Link Skill\nAll files inside.", encoding="utf-8")
    (real_skill / "alias.md").symlink_to("SKILL.md")

    linked_entry = tmp_path / "linked-skill"
    os.symlink(real_skill, linked_entry)

    res = scan_skill_path(linked_entry)
    assert res.decision == Decision.ALLOW
