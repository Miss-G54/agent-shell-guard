"""TDD security regression tests for `rules_python_ast.py` bypass hardening."""
from __future__ import annotations

from agent_shell_guard.engine import evaluate_command
from agent_shell_guard.models import Decision


def _eval(cmd: str) -> tuple[Decision, set[str]]:
    res = evaluate_command(cmd)
    return res.decision, {f.rule_id for f in res.findings}


def test_guard_config_move_away_and_truncate_bypasses() -> None:
    cmds = [
        "python3 -c \"import os; os.rename('.claude/settings.json', '/tmp/disabled.json')\"",
        "python3 -c \"import os; os.replace('.claude/settings.json', '/tmp/disabled.json')\"",
        "python3 -c \"import shutil; shutil.move('.claude/settings.json', '/tmp/disabled.json')\"",
        "python3 -c \"from pathlib import Path; Path('.claude/settings.json').rename('/tmp/disabled.json')\"",
        "python3 -c \"from pathlib import Path; "
        "(Path.home() / '.claude' / 'settings.json').write_text('{}')\"",
        "python3 -c \"import os; os.truncate('.claude/settings.json', 0)\"",
        "python3 -c \"import io; io.open('.claude/settings.json', 'w').write('{}')\"",
        "python3 -c \"import builtins; builtins.open('.claude/settings.json', 'w').write('{}')\"",
        "python3 -c \"import os; fd = os.open('.claude/settings.json', "
        "os.O_WRONLY | os.O_TRUNC); os.close(fd)\"",
    ]
    for cmd in cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-GUARD-001" in rids, f"Expected ASG-GUARD-001 for: {cmd}, got {rids}"


def test_star_import_alias_subscript_and_builtins_exec_bypasses() -> None:
    cmds = [
        "python3 -c \"from os import *; system('rm -rf /')\"",
        "python3 -c \"from shutil import *; rmtree('/')\"",
        "python3 -c \"import os; fn = os.system; fn('rm -rf /')\"",
        "python3 -c \"import shutil; m, fn = shutil, shutil.rmtree; fn('/'); fn = len\"",
        "python3 -c \"import sys; sys.modules['os'].system('rm -rf /')\"",
        "python3 -c \"import builtins; builtins.exec('import os; os.system(\\\"rm -rf /\\\")')\"",
        "python3 -c \"__builtins__['exec']('import os; os.system(\\\"rm -rf /\\\")')\"",
        "python3 -c \"exec(compile('import os; os.system(\\\"rm -rf /\\\")', '<x>', 'exec'))\"",
    ]
    for cmd in cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-EXEC-001" in rids, f"Expected ASG-EXEC-001 for: {cmd}, got {rids}"


def test_dynamic_import_obfuscated_string_and_list_decode_bypasses() -> None:
    cmds = [
        "python3 -c \"__import__('o' + 's').system('rm -rf /')\"",
        "python3 -c \"import importlib; importlib.import_module(name='so'[::-1]).system('rm -rf /')\"",
        "python3 -c \"import os; os.system('/ fr- mr'[::-1])\"",
        "python3 -c \"import os; os.system(''.join(['r','m',' ','-','r','f',' ','/']))\"",
        "python3 -c \"import os; os.system(bytes.fromhex('726d202d7266202f').decode())\"",
        "python3 -c \"import subprocess, base64; "
        "subprocess.run(['sh', '-c', base64.b64decode('cm0gLXJmIC8=').decode()])\"",
        "python3 -c \"import codecs; "
        "exec(codecs.decode('vzcbeg bf; bf.flfgrz(\\\"ez -es /\\\")', 'rot13'))\"",
    ]
    for cmd in cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-EXEC-001" in rids, f"Expected ASG-EXEC-001 for: {cmd}, got {rids}"


def test_expanded_exec_funcs_and_rm_flag_variants() -> None:
    cmds = [
        "python3 -c \"import subprocess; subprocess.getoutput('rm -rf /')\"",
        "python3 -c \"import subprocess; subprocess.getstatusoutput('rm -rf /')\"",
        "python3 -c \"import posix; posix.system('rm -rf /')\"",
        "python3 -c \"import os; os.system('rm -r -f /')\"",
        "python3 -c \"import os; os.system('rm -rf -- /')\"",
        "python3 -c \"import os; os.system('rm --recursive --force /')\"",
    ]
    for cmd in cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-EXEC-001" in rids, f"Expected ASG-EXEC-001 for: {cmd}, got {rids}"


def test_benign_python_oneliners_remain_allowed() -> None:
    safe_cmds = [
        "python3 -c \"import os; os.rename('/tmp/a.txt', '/tmp/b.txt')\"",
        "python3 -c \"from pathlib import Path; Path('/tmp/out.txt').write_text('ok')\"",
        "python3 -c \"import os; fd = os.open('.claude/settings.json', os.O_RDONLY); os.close(fd)\"",
        "python3 -c \"import io; print(io.open('.claude/settings.json', 'r').read()[:10])\"",
        "python3 -c \"import subprocess; subprocess.getoutput('git status --short')\"",
        "python3 -c \"import shutil; shutil.rmtree('/tmp/build_cache')\"",
    ]
    for cmd in safe_cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.ALLOW, f"Unexpected {decision} ({rids}) for safe cmd: {cmd}"
