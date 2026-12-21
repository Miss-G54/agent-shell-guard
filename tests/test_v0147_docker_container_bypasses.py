"""Regression tests for v0.14.7 Docker, Podman, Compose, Buildx, Swarm, ctr, and crictl hardening."""
from __future__ import annotations

import pytest

from agent_shell_guard import Decision, GuardPolicy, evaluate_command

_POLICY = GuardPolicy(protected_containers=frozenset({"prod-db"}), protected_prefixes=("core-",))


class TestContainerEscapeAndParserBypasses:
    @pytest.mark.parametrize(
        "cmd",
        [
            "docker exec --privileged my-app sh -c id",
            "docker container exec --privileged my-app sh",
            "docker run --cgroupns=host alpine sh",
            "docker run --cap-add=DAC_OVERRIDE alpine sh",
            "docker run --cap-add=SYS_RAWIO alpine sh",
            "docker run --cap-add=BPF alpine sh",
            "docker run --device-cgroup-rule='a *:* rwm' alpine sh",
            'docker run -v "$HOME:/host" alpine sh',
            'docker run -v "${HOME}/.ssh:/keys" alpine sh',
            "docker run -v /run:/mnt alpine sh",
            "docker run -v /etc/cron.d:/mnt alpine sh",
            "docker run -v /etc/passwd:/mnt/passwd alpine sh",
            "docker run --isolation default --privileged alpine sh",
            "docker run --cgroup-parent /system.slice -v /:/host alpine sh",
            "docker run --oom-score-adj 0 -v /var/run/docker.sock:/var/run/docker.sock alpine sh",
            "docker --tlscacert /tmp/ca.pem run --privileged alpine sh",
            "docker buildx build --allow security.insecure .",
            (
                "docker service create --mount "
                "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock alpine"
            ),
            "ctr run --privileged docker.io/library/alpine:latest pwn",
        ],
    )
    def test_blocks_container_escape_and_parser_break_bypasses(self, cmd: str) -> None:
        res = evaluate_command(cmd, _POLICY)
        assert res.decision is Decision.DENY, f"Expected DENY for {cmd!r}, got {res}"
        assert "ASG-DOCKER-004" in [f.rule_id for f in res.findings]


class TestContainerWipeTtyAndProtectedBypasses:
    @pytest.mark.parametrize(
        ("cmd", "expected_rule"),
        [
            ("docker --tlscacert /tmp/ca.pem rm -f prod-db", "ASG-DOCKER-003"),
            ("docker rename prod-db tmp-evil && docker rm -f tmp-evil", "ASG-DOCKER-003"),
            ("docker compose exec -it web sh", "ASG-DOCKER-002"),
            ("docker-compose exec -it web sh", "ASG-DOCKER-002"),
            ("docker attach my-app", "ASG-DOCKER-002"),
            ("crictl exec -it abc123 sh", "ASG-DOCKER-002"),
            ("docker compose rm -f -v", "ASG-DOCKER-001"),
            ("docker swarm leave --force", "ASG-DOCKER-001"),
            ("crictl rm -af", "ASG-DOCKER-001"),
            ("crictl rmp -af", "ASG-DOCKER-001"),
        ],
    )
    def test_blocks_tls_rename_tty_compose_swarm_and_crictl_bypasses(
        self, cmd: str, expected_rule: str
    ) -> None:
        res = evaluate_command(cmd, _POLICY)
        assert res.decision is Decision.DENY, f"Expected DENY for {cmd!r}, got {res}"
        assert expected_rule in [f.rule_id for f in res.findings]

    @pytest.mark.parametrize(
        "cmd",
        [
            "docker run --rm -v ./workspace:/work python:3.12 pytest",
            "docker run alpine echo --privileged",
            "docker exec my-app ls -la",
            "docker compose exec -T web pytest",
            "docker compose down",
            "docker build -t myapp:dev .",
            "docker ps -a",
            "crictl ps",
        ],
    )
    def test_preserves_benign_container_commands(self, cmd: str) -> None:
        res = evaluate_command(cmd, _POLICY)
        assert res.decision is Decision.ALLOW, f"False positive on {cmd!r}: {res.findings}"
