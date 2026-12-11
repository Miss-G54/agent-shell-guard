"""TDD tests for ASG-DOCKER-004 container escape, namespace, and option-bypass hardening."""

from __future__ import annotations

import pytest

from agent_shell_guard.engine import evaluate_command


@pytest.mark.parametrize(
    "cmd",
    [
        "docker container run --privileged alpine sh",
        "docker container create --cap-add ALL alpine sh",
        "podman container run -v /:/host alpine sh",
        "docker run -m 2g --privileged alpine sh",
        "docker run --hostname devbox --cap-add=SYS_ADMIN alpine sh",
        "docker run --platform linux/amd64 --pid host alpine ps",
        "docker run --userns=host alpine id",
        "docker run --userns host alpine id",
        "docker run --ipc=host alpine ipcs",
        "docker run --uts=host alpine hostname",
        "docker run --security-opt seccomp=unconfined alpine sh",
        "docker run --security-opt=apparmor=unconfined alpine sh",
        "docker run --security-opt label:disable alpine sh",
        "docker run --security-opt=no-new-privileges:false alpine sh",
        "docker run -v /etc/shadow:/mnt/shadow alpine cat /mnt/shadow",
        "docker run -v /etc/sudoers.d:/mnt/sudo alpine ls",
        "docker run -v /root/.ssh:/root/.ssh alpine sh",
        "docker run -v /home/orca/.ssh:/keys alpine ls",
        "docker run --mount type=bind,src=/sys/fs/cgroup,dst=/cg alpine ls",
        "docker run -v /var/run/crio/crio.sock:/crio.sock alpine sh",
    ],
)
def test_docker_escape_bypasses_blocked(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.blocked, f"Expected DENY for: {cmd!r}"
    assert "ASG-DOCKER-004" in {f.rule_id for f in res.findings}


@pytest.mark.parametrize(
    "cmd",
    [
        "docker run --rm -m 2g -v /etc/localtime:/etc/localtime:ro alpine date",
        "docker run --rm --cap-add=NET_BIND_SERVICE alpine id",
        "docker run --rm --security-opt no-new-privileges=true alpine echo ok",
        "docker run --rm -v /tmp/workspace:/workspace alpine ls /workspace",
        "docker run --rm alpine python -c \"print('--privileged')\"",
        "docker container ls",
    ],
)
def test_docker_safe_runs_not_blocked(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert not res.blocked, f"Unexpected block for safe cmd {cmd!r}: {res.findings}"
