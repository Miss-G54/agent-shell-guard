"""Regression tests for attached -v bypasses, device mounts, tilde secrets, and container exec."""

from __future__ import annotations

import pytest

from agent_shell_guard.engine import evaluate_command


@pytest.mark.parametrize(
    ("cmd", "expected_rule"),
    [
        ("docker run -v/:/host alpine sh", "ASG-DOCKER-004"),
        ("docker run -v~/.aws:/root/.aws alpine sh", "ASG-DOCKER-004"),
        ("docker run -v /home/orca/.kube:/keys alpine sh", "ASG-DOCKER-004"),
        ("podman run --device=/dev/sda1:/dev/sda1 alpine sh", "ASG-DOCKER-004"),
        ("docker run --device /dev/mem alpine dd", "ASG-DOCKER-004"),
        ("docker run --security-opt label:type:spc_t alpine sh", "ASG-DOCKER-004"),
        ("docker run --privileged=1 alpine id", "ASG-DOCKER-004"),
        ("docker compose -H unix:///var/run/docker.sock down -v", "ASG-DOCKER-001"),
        ("docker container exec -it prod_db bash", "ASG-DOCKER-002"),
    ],
)
def test_docker_hardening_blocks_bypass_vectors(cmd: str, expected_rule: str) -> None:
    res = evaluate_command(cmd)
    assert res.blocked, f"Expected DENY for: {cmd!r}"
    assert expected_rule in {f.rule_id for f in res.findings}


def test_docker_safe_gpu_device_and_exec_noninteractive_allowed() -> None:
    for safe_cmd in (
        "docker run --rm --device=/dev/dri:/dev/dri alpine ls",
        "docker container exec prod_db pg_isready",
        "docker run --rm -v/tmp/work:/work alpine ls /work",
    ):
        res = evaluate_command(safe_cmd)
        assert not res.blocked, f"Unexpected block for {safe_cmd!r}: {res.findings}"
