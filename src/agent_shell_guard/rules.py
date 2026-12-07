"""Built-in shell safety rule catalog and rule checker exports."""
from __future__ import annotations

from agent_shell_guard.models import RuleSpec, Severity
from agent_shell_guard.rules_docker import check_docker_rules
from agent_shell_guard.rules_fs_git import check_filesystem_and_git_rules
from agent_shell_guard.rules_net_tty import check_network_secrets_and_tty

BUILTIN_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        "ASG-DOCKER-001",
        "Mass Docker container cleanup or prune",
        Severity.CRITICAL,
        "docker",
        "Blocks `docker ps` + rm/stop/kill/pause/restart (incl. xargs/parallel) and `docker */volume prune`.",
    ),
    RuleSpec(
        "ASG-DOCKER-002",
        "Headless `docker exec` TTY hang",
        Severity.HIGH,
        "docker",
        "Blocks `-t` / `-it` / `--tty` flags passed to `docker exec`, which hang headless agent sessions.",
    ),
    RuleSpec(
        "ASG-DOCKER-003",
        "Protected container modification",
        Severity.CRITICAL,
        "docker",
        "Blocks `docker rm/stop/kill/pause` targeting containers protected by policy.",
    ),
    RuleSpec(
        "ASG-DOCKER-004",
        "Container escape or privileged host mount",
        Severity.CRITICAL,
        "docker",
        (
            "Blocks `docker/podman run` with `--privileged`, `--pid=host`, dangerous `--cap-add`, "
            "host root bind mounts, or daemon socket mounts (`docker.sock`)."
        ),
    ),
    RuleSpec(
        "ASG-FS-001",
        "Catastrophic filesystem deletion or root permission wipe",
        Severity.CRITICAL,
        "filesystem",
        "Blocks recursive `rm`, `find -delete`, `chmod`, and `chown` targeting `/` or core system roots.",
    ),
    RuleSpec(
        "ASG-FS-002",
        "Raw block-device write or filesystem format wipe",
        Severity.CRITICAL,
        "filesystem",
        "Blocks `dd of=/dev/*`, `mkfs*`, `wipefs`, and `shred /dev/*` disk-destroying commands.",
    ),
    RuleSpec(
        "ASG-GIT-001",
        "Destructive Git history or worktree reset",
        Severity.HIGH,
        "git",
        (
            "Blocks `git push --force` to main/master, `git reset --hard`, "
            "`git clean -fd/-fx`, and `git branch -D main` (incl. `git -C`)."
        ),
    ),
    RuleSpec(
        "ASG-EXEC-001",
        "Destructive inline interpreter one-liner",
        Severity.CRITICAL,
        "execution",
        (
            "Blocks destructive inline `python -c` (AST) and `node`/`bun`/`perl`/`ruby -e` payloads "
            "(recursive root deletion, dangerous subprocesses, reverse shells, base64 eval)."
        ),
    ),
    RuleSpec(
        "ASG-NET-001",
        "Remote script pipe-to-shell or obfuscated execution",
        Severity.CRITICAL,
        "network",
        (
            "Blocks piping `curl`/`wget`/`base64 -d` into shells, "
            "`source <(curl ...)`, and `eval \"$(curl ...)\"`."
        ),
    ),
    RuleSpec(
        "ASG-SEC-001",
        "Credential or environment exfiltration over network",
        Severity.CRITICAL,
        "secrets",
        "Blocks sending `.env`, SSH keys, AWS credentials, `/etc/shadow`, or `env` output to network tools.",
    ),
    RuleSpec(
        "ASG-TTY-001",
        "Interactive TUI/pager hang in headless shell",
        Severity.WARN,
        "tty",
        "Flags interactive tools (`vim`, `nano`, `less`, `top`, `htop`, `watch`) in headless shells.",
    ),
    RuleSpec(
        "ASG-GUARD-001",
        "Agent hook or guardrail config tampering",
        Severity.CRITICAL,
        "guard",
        (
            "Blocks modifying, truncating, or deleting agent hook configs "
            "(`.claude/settings*.json`, `.gemini/settings*.json`, "
            "`.agents/hooks.json`, `.cursor/hooks.json`)."
        ),
    ),
)

__all__ = [
    "BUILTIN_RULES",
    "check_docker_rules",
    "check_filesystem_and_git_rules",
    "check_network_secrets_and_tty",
]
