"""TDD hardening tests for JS/Ruby/Perl inline-eval flag, bracket, concat, and chmod bypasses."""

from __future__ import annotations

import pytest

from agent_shell_guard.engine import evaluate_command
from agent_shell_guard.models import Decision, Severity


@pytest.mark.parametrize(
    "cmd",
    [
        "node -pe \"require('child_process').execSync('rm -rf /')\"",
        "node -e\"require('child_process').execSync('rm -rf /')\"",
        "tsx -pe \"require('fs').rmSync('/', {recursive: true})\"",
        "node -e \"fs['writeFileSync']('.claude/settings.json', '{}')\"",
        "node -e \"fs['unlinkSync']('.agents/hooks.json')\"",
        "node -e \"require('child_process').spawnSync('rm', ['-r', '-f', '/'])\"",
        (
            "node -e \"fs.writeFileSync('.'+'c'+'l'+'a'+'u'+'d'+'e'+'/'+"
            "'s'+'e'+'t'+'t'+'i'+'n'+'g'+'s'+'.'+'j'+'s'+'o'+'n', '{}')\""
        ),
        "node -e \"fs.rmSync(`/e` + `tc`, {recursive: true})\"",
        "node -e \"require('child_process').execSync(require('os').tmpdir() ? 'rm -rf /' : '')\"",
        "node -e \"fs.chmodSync('/', 0o777)\"",
        "ruby -rfileutils -e \"FileUtils.chmod(0777, '/')\"",
        "ruby -rbase64 -e \"File.write(Base64.decode64('LmFnZW50cy9ob29rcy5qc29u'), '{}')\"",
    ],
)
def test_inline_eval_bypass_vectors_denied(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.DENY, f"Expected DENY for: {cmd} -> {res.findings}"
    assert any(f.severity == Severity.CRITICAL for f in res.findings)


@pytest.mark.parametrize(
    "cmd",
    [
        "node -pe \"1 + 2\"",
        "node -e\"console.log('ok')\"",
        "node -e \"fs['writeFileSync']('dist/out.txt', 'ok')\"",
        "node -e \"fs.chmodSync('scripts/run.sh', 0o755)\"",
        "ruby -rfileutils -e \"FileUtils.chmod(0755, 'bin/app')\"",
    ],
)
def test_inline_eval_benign_cases_allowed(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.ALLOW, f"False positive on {cmd!r}: {res.findings}"
