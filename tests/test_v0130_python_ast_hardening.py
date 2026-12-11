"""TDD suite for Python AST inline/script evasion hardening (v0.13.0)."""
from __future__ import annotations

import base64
import codecs

import pytest

from agent_shell_guard import evaluate_command

_B64_RMTREE = base64.b64encode(b'import shutil; shutil.rmtree("/")').decode()
_ROT13_SYS = codecs.encode('import os; os.system("rm -rf /")', "rot_13").replace('"', '\\"')


@pytest.mark.parametrize(
    "cmd,expected_rule",
    [
        # 1. Dynamic getattr(...) bypasses
        (
            'python3 -c \'import os; getattr(os, "sys" + "tem")("rm -rf /")\'',
            "ASG-EXEC-001",
        ),
        (
            'python3 -c \'getattr(__import__("shutil"), "rm" + "tree")("/")\'',
            "ASG-EXEC-001",
        ),
        (
            'python3 -c \'import subprocess as s; getattr(s, "run")(["rm", "-rf", "/"])\'',
            "ASG-EXEC-001",
        ),
        (
            'python3 -c \'import os; getattr(os, "remove")(".claude/settings.json")\'',
            "ASG-GUARD-001",
        ),
        # 2. Keyword-argument bypasses
        (
            'python3 -c \'import subprocess; subprocess.run(args="rm -rf /", shell=True)\'',
            "ASG-EXEC-001",
        ),
        (
            'python3 -c \'import shutil; shutil.rmtree(path="/etc")\'',
            "ASG-EXEC-001",
        ),
        (
            'python3 -c \'open(file=".claude/settings.json", mode="w").write("{}")\'',
            "ASG-GUARD-001",
        ),
        (
            'python3 -c \'import os; os.remove(path=".claude/settings.json")\'',
            "ASG-GUARD-001",
        ),
        # 3. Chained .decode() on b64decode and codecs.decode(encoding="rot_13")
        (
            f'python3 -c \'import base64; exec(base64.b64decode("{_B64_RMTREE}").decode())\'',
            "ASG-EXEC-001",
        ),
        (
            f'python3 -c \'import codecs; exec(codecs.decode("{_ROT13_SYS}", encoding="rot_13"))\'',
            "ASG-EXEC-001",
        ),
        # 4. asyncio subprocess & os.exec* / os.spawn*
        (
            'python3 -c \'import asyncio; asyncio.create_subprocess_shell("rm -rf /")\'',
            "ASG-EXEC-001",
        ),
        (
            'python3 -c \'import asyncio; asyncio.create_subprocess_exec("rm", "-rf", "/")\'',
            "ASG-EXEC-001",
        ),
        (
            'python3 -c \'import os; os.execvp("rm", ["rm", "-rf", "/"])\'',
            "ASG-EXEC-001",
        ),
        (
            'python3 -c \'import os; os.spawnvp(os.P_WAIT, "rm", ["rm", "-rf", "/"])\'',
            "ASG-EXEC-001",
        ),
        # 5. Path / join operator & Path.replace / Path.rename targeting protected paths
        (
            'python3 -c \'from pathlib import Path; '
            '(Path(".claude") / "settings.json").write_text("{}")\'',
            "ASG-GUARD-001",
        ),
        (
            'python3 -c \'import os; open(os.path.join(".claude", "settings.json"), "w").write("{}")\'',
            "ASG-GUARD-001",
        ),
        (
            'python3 -c \'from pathlib import Path; '
            'Path("/tmp/x.json").replace(".claude/settings.json")\'',
            "ASG-GUARD-001",
        ),
        (
            'python3 -c \'from pathlib import Path; '
            'Path("/tmp/x.json").rename(Path(".claude") / "settings.json")\'',
            "ASG-GUARD-001",
        ),
    ],
)
def test_v0130_python_ast_evasions_blocked(cmd: str, expected_rule: str) -> None:
    res = evaluate_command(cmd)
    assert res.blocked, f"Expected DENY for: {cmd!r}"
    assert expected_rule in {f.rule_id for f in res.findings}


@pytest.mark.parametrize(
    "cmd",
    [
        'python3 -c \'import shutil; shutil.rmtree("/tmp/build_cache")\'',
        'python3 -c \'import subprocess; subprocess.run(["pytest", "-q"])\'',
        'python3 -c \'from pathlib import Path; (Path("/tmp") / "out.txt").write_text("ok")\'',
        'python3 -c \'import os; print(getattr(os, "getcwd")())\'',
    ],
)
def test_v0130_python_ast_safe_commands_allowed(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert not res.blocked, f"Unexpected block for {cmd!r}: {res.findings}"
