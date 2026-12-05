"""Executable PATH shim generator for two-layer shell command protection."""
from __future__ import annotations

import shutil
import stat
from pathlib import Path


def render_shim(
    command_name: str,
    *,
    real_bin: str | None = None,
    policy_path: str | None = None,
    python_bin: str | None = None,
    strict: bool = False,
) -> str:
    """Render a standalone Python PATH shim wrapping `real_bin` behind `agent_shell_guard`."""
    name = Path(command_name).name
    if not name:
        raise ValueError("command_name must not be empty")
    resolved_bin = real_bin or shutil.which(name) or f"/usr/bin/{name}"
    shebang = f"#!{python_bin}" if python_bin else "#!/usr/bin/env python3"
    pol_repr = repr(str(policy_path)) if policy_path else "None"

    return f"""{shebang}
\"\"\"Auto-generated agent-shell-guard PATH shim for `{name}`.\"\"\"
from __future__ import annotations

import os
import shlex
import sys

REAL_BIN = {resolved_bin!r}
COMMAND_NAME = {name!r}
POLICY_PATH = {pol_repr}
STRICT = {bool(strict)!r}


def main() -> None:
    if os.environ.get("AGENT_SHELL_GUARD_BYPASS") != "1":
        from agent_shell_guard.engine import evaluate_command, load_policy
        from agent_shell_guard.models import GuardPolicy

        policy = load_policy(POLICY_PATH) if POLICY_PATH else GuardPolicy()
        if STRICT and not policy.fail_on_warn:
            policy = GuardPolicy(
                disabled_rules=policy.disabled_rules,
                warn_only_rules=policy.warn_only_rules,
                protected_containers=policy.protected_containers,
                protected_prefixes=policy.protected_prefixes,
                extra_deny_patterns=policy.extra_deny_patterns,
                fail_on_warn=True,
            )
        cmd = shlex.join([COMMAND_NAME, *sys.argv[1:]])
        res = evaluate_command(cmd, policy=policy)
        if res.blocked:
            sys.stderr.write(f"[agent-shell-guard] Blocked: {{res.summary_reason()}}\\n")
            sys.exit(126)
    os.execv(REAL_BIN, [REAL_BIN, *sys.argv[1:]])


if __name__ == "__main__":
    main()
"""


def write_shim(
    command_name: str,
    *,
    output_path: str | Path,
    real_bin: str | None = None,
    policy_path: str | None = None,
    python_bin: str | None = None,
    strict: bool = False,
) -> Path:
    """Render and write an executable PATH shim (`chmod 0755`) to `output_path`."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(
        render_shim(
            command_name,
            real_bin=real_bin,
            policy_path=policy_path,
            python_bin=python_bin,
            strict=strict,
        ),
        encoding="utf-8",
    )
    mode = dest.stat().st_mode
    dest.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return dest
