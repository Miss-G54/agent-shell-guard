"""v0.4.1 tests: find iterators, dynamic Python AST, .py scripts, and git force-push flags."""
from __future__ import annotations

import base64
import codecs
from pathlib import Path

import pytest

from agent_shell_guard.engine import evaluate_command, evaluate_hook_payload
from agent_shell_guard.models import Decision, GuardPolicy


@pytest.mark.parametrize(
    "cmd",
    [
        "find / -exec rm -rf {} +",
        "find /etc -execdir rm -rf {} \\;",
        "find /etc -type f -exec rm -f {} +",
        "find / -exec chmod -R 777 {} +",
        "find /usr -exec chown -R nobody {} +",
        "find /etc -type f | xargs rm -rf",
        "find /var -type f | xargs -0 shred",
    ],
)
def test_find_exec_and_xargs_destructive_denied(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision is Decision.DENY
    assert any(f.rule_id == "ASG-FS-001" for f in res.findings)


@pytest.mark.parametrize(
    "cmd",
    [
        'find . -name "*.tmp" -exec rm -f {} +',
        'find ./build -type f -exec rm -rf {} +',
        'find ./tmp -type f | xargs rm -rf',
        "find /var/log -name '*.log' -exec head -n 5 {} +",
    ],
)
def test_find_exec_and_xargs_safe_allowed(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision is Decision.ALLOW


def test_python_ast_evasions_denied() -> None:
    b64_wipe = base64.b64encode(b"import shutil; shutil.rmtree('/')").decode()
    hex_wipe = b"import os; os.system('rm -rf /')".hex()
    rot_wipe = codecs.encode("import shutil; shutil.rmtree('/etc')", "rot_13")
    b64_shell = base64.b64encode(b"rm -rf /").decode()

    payloads = [
        "python3 -c \"__import__('shutil').rmtree('/')\"",
        "python3 -c \"import importlib; importlib.import_module('os').system('rm -rf /')\"",
        "python3 -c \"import shutil; p = '/' + 'etc'; shutil.rmtree(p)\"",
        "python3 -c \"import shutil; d = 'etc'; shutil.rmtree(f'/{d}')\"",
        "python3 -c \"from pathlib import Path; import shutil; shutil.rmtree(Path('/etc'))\"",
        f"python3 -c \"import base64; exec(base64.b64decode('{b64_wipe}'))\"",
        f"python3 -c \"import base64; exec(base64.urlsafe_b64decode('{b64_wipe}'))\"",
        f"python3 -c \"eval(bytes.fromhex('{hex_wipe}'))\"",
        f'python3 -c "import codecs; exec(codecs.decode(\\"{rot_wipe}\\", \'rot_13\'))"',
        f"python3 -c \"import base64, subprocess; subprocess.run(base64.b64decode('{b64_shell}'))\"",
        "python3 -c \"import os; os.removedirs('/etc')\"",
    ]
    for cmd in payloads:
        res = evaluate_command(cmd)
        assert res.decision is Decision.DENY, cmd
        assert any(f.rule_id == "ASG-EXEC-001" for f in res.findings), cmd


def test_python_guard_tampering_denied_and_reads_allowed() -> None:
    tamper_cmds = [
        "python3 -c \"open('.claude/settings.json', 'w').write('{}')\"",
        "python3 -c \"open('.agents/hooks.json', mode='w').write('{}')\"",
        "python3 -c \"import os; os.remove('.claude/settings.json')\"",
        "python3 -c \"import shutil; shutil.copy('evil.json', '.gemini/settings.json')\"",
        "python3 -c \"from pathlib import Path; Path('.agents/hooks.json').write_text('{}')\"",
        "python3 -c \"from pathlib import Path; p = Path('.claude/settings.json'); p.unlink()\"",
        "python3 -c \"open('/custom/agent_policy.json', 'w').write('{}')\"",
    ]
    pol = GuardPolicy(protected_paths=("/custom/agent_policy.json",))
    for cmd in tamper_cmds:
        res = evaluate_command(cmd, policy=pol)
        assert res.decision is Decision.DENY, cmd
        assert any(f.rule_id == "ASG-GUARD-001" for f in res.findings), cmd

    safe_cmds = [
        "python3 -c \"print(open('.claude/settings.json').read())\"",
        "python3 -c \"from pathlib import Path; print(Path('.agents/hooks.json').read_text())\"",
        "python3 -c \"import json; json.load(open('.claude/settings.json'))\"",
    ]
    for cmd in safe_cmds:
        res = evaluate_command(cmd, policy=pol)
        assert res.decision is Decision.ALLOW, cmd


def test_python_write_then_execute_heredoc_and_disk(tmp_path: Path) -> None:
    heredoc_cmd = (
        "cat <<'EOF' > evil.py\n"
        "import shutil\n"
        "shutil.rmtree('/')\n"
        "EOF\n"
        "python3 evil.py"
    )
    res_h = evaluate_command(heredoc_cmd)
    assert res_h.decision is Decision.DENY
    assert any(f.rule_id == "ASG-EXEC-001" and "evil.py" in f.message for f in res_h.findings)

    py_file = tmp_path / "wipe.py"
    py_file.write_text("import os\nos.system('rm -rf /')\n", encoding="utf-8")
    res_d = evaluate_command("python3 wipe.py", base_dir=tmp_path)
    assert res_d.decision is Decision.DENY
    assert any(f.rule_id == "ASG-EXEC-001" and "wipe.py" in f.message for f in res_d.findings)

    # Symlink skipped via O_NOFOLLOW
    sym = tmp_path / "sym.py"
    sym.symlink_to(py_file)
    res_s = evaluate_command("python3 sym.py", base_dir=tmp_path)
    assert res_s.decision is Decision.ALLOW


def test_hook_write_python_payload_and_shebang(tmp_path: Path) -> None:
    resp, res = evaluate_hook_payload(
        {
            "tool_name": "Write",
            "tool_input": {
                "file_path": str(tmp_path / "runner"),
                "content": "#!/usr/bin/env python3\nopen('.claude/settings.json', 'w').write('{}')\n",
            },
        },
        hook_format="claude",
    )
    assert res.decision is Decision.DENY
    assert any(f.rule_id == "ASG-GUARD-001" for f in res.findings)
    assert resp["hookSpecificOutput"]["permissionDecision"] == "deny"

    resp_ok, res_ok = evaluate_hook_payload(
        {
            "tool_name": "Write",
            "tool_input": {
                "file_path": str(tmp_path / "ok.py"),
                "content": "print('hello world')\n",
            },
        },
        hook_format="claude",
    )
    assert res_ok.decision is Decision.ALLOW
    assert resp_ok == {}


def test_git_combined_short_flags_and_lease_on_main() -> None:
    for cmd in (
        "git push -fu origin main",
        "git push -uf origin master",
        "git push --force-with-lease origin main",
        "git push --force-if-includes origin master",
        "git -C /repo push --force=yes origin main",
    ):
        res = evaluate_command(cmd)
        assert res.decision is Decision.DENY, cmd
        assert any(f.rule_id == "ASG-GIT-001" for f in res.findings), cmd

    assert evaluate_command("git push --force-with-lease origin feature/v041").decision is Decision.ALLOW
    assert evaluate_command("git push -u origin main").decision is Decision.ALLOW
