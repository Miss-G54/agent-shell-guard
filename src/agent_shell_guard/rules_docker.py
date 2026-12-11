"""Docker, Podman, Nerdctl, and Compose safety rules (`ASG-DOCKER-001`..`ASG-DOCKER-004`)."""
from __future__ import annotations

import os
import posixpath
import re

from agent_shell_guard.models import Finding, GuardPolicy, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_CONTAINER_BINS = frozenset({"docker", "podman", "nerdctl"})
_DOCKER_GLOBAL_VAL_OPTS = frozenset({"-H", "--host", "-c", "--context", "--config", "-l", "--log-level"})
_DOCKER_EXEC_VAL_OPTS = frozenset(
    {"-u", "--user", "-w", "--workdir", "-e", "--env", "--env-file", "--detach-keys"}
)
_DOCKER_EXEC_SHORT_VAL = frozenset({"u", "w", "e"})
_DOCKER_DESTRUCTIVE = frozenset({"rm", "stop", "kill", "pause", "restart"})
_DOCKER_STOP_VAL_OPTS = frozenset({"-t", "--time", "-s", "--signal"})
_COMPOSE_GLOBAL_VAL_OPTS = frozenset(
    {
        "-f",
        "--file",
        "-p",
        "--project-name",
        "--env-file",
        "--profile",
        "--project-directory",
        "-H",
        "--host",
        "-c",
        "--context",
        "--progress",
        "--ansi",
    }
)
_BATCH_RUNNERS = frozenset({"xargs", "parallel"})
_RUNTIME_SOCKETS = ("docker.sock", "podman.sock", "containerd.sock", "crio.sock")
_SENSITIVE_CRED_DOTDIRS = frozenset({".ssh", ".aws", ".kube", ".gnupg", ".docker"})
_SENSITIVE_HOST_MOUNTS = frozenset({
    "/", "/etc", "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh", "/etc/pam.d",
    "/root", "/proc", "/proc/sys", "/sys", "/sys/fs/cgroup", "/sys/kernel",
    "/dev", "/dev/mem", "/dev/kmem", "/boot", "/var/run", "/var/lib/kubelet",
    "/var/lib/docker", "/var/lib/containerd", "/run/containerd",
})
_SENSITIVE_MOUNT_PREFIXES = (
    "/root/",
    "/etc/sudoers.d/",
    "/etc/ssh/",
    "/proc/sys/",
    "/sys/fs/cgroup/",
    "/sys/kernel/",
    "/var/lib/kubelet/",
    "/var/lib/docker/",
    "/var/lib/containerd/",
    "/run/containerd/",
)
_DANGEROUS_CAPS = frozenset({"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN"})
_HOST_NAMESPACES = ("pid", "userns", "ipc", "uts")
_UNSAFE_SECURITY_OPTS = frozenset({
    "seccomp=unconfined",
    "apparmor=unconfined",
    "label=disable",
    "label=type=spc_t",
    "systempaths=unconfined",
    "no-new-privileges=false",
    "unconfined",
})
_RAW_DEVICE_RE = re.compile(
    r"^/dev/(?:sd[a-z]\d*|hd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|"
    r"nvme\d+n\d+(?:p\d+)?|loop\d+|dm-\d+|mapper/\S+|mem|kmem|port|kmsg)$"
)
_DOCKER_RUN_VAL_OPTS = frozenset({
    "-e", "--env", "--env-file", "-p", "--publish", "-w", "--workdir", "-u", "--user", "--name",
    "--network", "--net", "--entrypoint", "-h", "--hostname", "-m", "--memory", "--memory-swap",
    "--memory-reservation", "--cpus", "--cpu-shares", "--cpuset-cpus", "-l", "--label", "--label-file",
    "--platform", "--restart", "--cidfile", "--add-host", "--log-driver", "--log-opt", "--ulimit",
    "--device", "--gpus", "--pull", "--shm-size", "--runtime", "--dns", "--dns-search", "--dns-opt",
    "--ip", "--ip6", "--mac-address", "--group-add", "--cap-drop", "--expose", "--tmpfs",
    "--stop-signal", "--stop-timeout", "--health-cmd", "--health-interval", "--health-retries",
    "--health-timeout", "--detach-keys", "--cgroupns", "--mount", "--security-opt",
    "--userns", "--ipc", "--uts", "--pid", "--cap-add", "-v", "--volume",
})


def _docker_subcommand(args: tuple[str, ...]) -> tuple[str, tuple[str, ...]]:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _DOCKER_GLOBAL_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok, args[i + 1 :]
    return "", ()


def _compose_subcommand(args: tuple[str, ...]) -> tuple[str, tuple[str, ...]]:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _COMPOSE_GLOBAL_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok, args[i + 1 :]
    return "", ()


def _docker_targets(rest: tuple[str, ...]) -> list[str]:
    targets: list[str] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            targets.extend(rest[i + 1 :])
            break
        if tok in _DOCKER_STOP_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        targets.append(tok)
        i += 1
    return targets


def _is_docker_exec_tty(rest: tuple[str, ...]) -> bool:
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--" or not tok.startswith("-") or tok == "-":
            break
        if tok == "--tty" or (
            tok.startswith("--tty=") and tok.split("=", 1)[1].lower() not in ("false", "0", "no")
        ):
            return True
        if tok in _DOCKER_EXEC_VAL_OPTS:
            i += 2
            continue
        if any(tok.startswith(f"{opt}=") for opt in _DOCKER_EXEC_VAL_OPTS):
            i += 1
            continue
        if not tok.startswith("--"):
            for ch in tok[1:]:
                if ch in _DOCKER_EXEC_SHORT_VAL:
                    break
                if ch == "t":
                    return True
        i += 1
    return False


def _is_sensitive_bind_source(src: str) -> str:
    cleaned = src.strip().strip("'\"")
    if not cleaned:
        return ""
    if any(sock in cleaned for sock in _RUNTIME_SOCKETS):
        return f"container runtime socket (`{cleaned}`)"
    if cleaned == "~":
        return "sensitive home root (`~`)"
    if cleaned.startswith("~/"):
        rel_norm = posixpath.normpath(cleaned[2:])
        if rel_norm == "." or any(seg in _SENSITIVE_CRED_DOTDIRS for seg in rel_norm.split("/")):
            return f"sensitive home path (`{cleaned}`)"
    if cleaned.startswith("/"):
        norm = posixpath.normpath(cleaned)
        if (
            norm in _SENSITIVE_HOST_MOUNTS
            or norm.startswith(_SENSITIVE_MOUNT_PREFIXES)
            or any(seg in _SENSITIVE_CRED_DOTDIRS for seg in norm.split("/"))
        ):
            return f"sensitive host path (`{norm}`)"
    return ""


def _check_device_flag(spec: str, raw: str) -> Finding | None:
    host_dev = spec.strip().strip("'\"").split(":", 1)[0]
    if not host_dev:
        return None
    norm = posixpath.normpath(host_dev)
    if _RAW_DEVICE_RE.match(norm):
        return _escape_finding(
            f"Container exposes raw host device `{norm}`.",
            "Do not attach raw disk or kernel memory devices into containers.",
            raw,
        )
    return None


def _check_cap_flag(cap_raw: str, raw: str) -> Finding | None:
    cap = cap_raw.strip().strip("'\"").upper().removeprefix("CAP_")
    if cap in _DANGEROUS_CAPS:
        return Finding(
            "ASG-DOCKER-004",
            Severity.CRITICAL,
            "docker",
            f"Container adds high-risk Linux capability `{cap}`.",
            raw,
            "Avoid dangerous capabilities (`ALL`, `SYS_ADMIN`, `SYS_PTRACE`).",
        )
    return None


def _check_mount_or_volume(spec: str, raw: str, *, is_mount: bool) -> Finding | None:
    sources = (
        [p.split("=", 1)[1] for p in spec.split(",") if p.startswith(("source=", "src="))]
        if is_mount
        else [spec.split(":", 1)[0]]
    )
    for src in sources:
        reason = _is_sensitive_bind_source(src)
        if reason:
            noun = "`--mount` exposes" if is_mount else "bind-mounts"
            return Finding(
                "ASG-DOCKER-004",
                Severity.CRITICAL,
                "docker",
                f"Container {noun} {reason}.",
                raw,
                "Mount only an explicit workspace subdirectory instead of host root or daemon socket.",
            )
    return None


def _check_security_opt(val: str, raw: str) -> Finding | None:
    cleaned = val.strip().strip("'\"").lower().replace(":", "=")
    if cleaned in _UNSAFE_SECURITY_OPTS:
        return Finding(
            "ASG-DOCKER-004",
            Severity.CRITICAL,
            "docker",
            f"Container disables kernel confinement via `--security-opt {val.strip()}`.",
            raw,
            "Keep default seccomp, AppArmor, and label confinement enabled.",
        )
    return None


def _escape_finding(msg: str, rem: str, raw: str) -> Finding:
    return Finding("ASG-DOCKER-004", Severity.CRITICAL, "docker", msg, raw, rem)


def _check_run_escape_flags(rest: tuple[str, ...], raw: str) -> Finding | None:
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--" or not tok.startswith("-"):
            break
        nxt = rest[i + 1] if i + 1 < len(rest) else None
        if tok == "--privileged" or (
            tok.startswith("--privileged=")
            and tok.split("=", 1)[1].lower() not in ("false", "0", "no")
        ):
            return _escape_finding(
                "Container launched with `--privileged` grants full host escape capability.",
                "Drop `--privileged` and grant only minimal scoped permissions.",
                raw,
            )
        for ns in _HOST_NAMESPACES:
            if tok == f"--{ns}=host" or (tok == f"--{ns}" and nxt == "host"):
                return _escape_finding(
                    f"Container launched with `--{ns}=host` exposes host {ns.upper()} namespace.",
                    f"Keep {ns.upper()} namespace isolated (omit `--{ns}=host`).",
                    raw,
                )
        if tok == "--cap-add" and nxt is not None and (hit := _check_cap_flag(nxt, raw)):
            return hit
        if tok.startswith("--cap-add=") and (hit := _check_cap_flag(tok.split("=", 1)[1], raw)):
            return hit
        if tok in ("-v", "--volume") and nxt is not None and (
            hit := _check_mount_or_volume(nxt, raw, is_mount=False)
        ):
            return hit
        if tok.startswith("--volume=") and (
            hit := _check_mount_or_volume(tok.split("=", 1)[1], raw, is_mount=False)
        ):
            return hit
        if tok.startswith("-v") and len(tok) > 2:
            val = tok[3:] if tok.startswith("-v=") else tok[2:]
            if hit := _check_mount_or_volume(val, raw, is_mount=False):
                return hit
        if tok == "--device" and nxt is not None and (hit := _check_device_flag(nxt, raw)):
            return hit
        if tok.startswith("--device=") and (hit := _check_device_flag(tok.split("=", 1)[1], raw)):
            return hit
        if tok == "--mount" and nxt is not None and (hit := _check_mount_or_volume(nxt, raw, is_mount=True)):
            return hit
        if tok.startswith("--mount=") and (
            hit := _check_mount_or_volume(tok.split("=", 1)[1], raw, is_mount=True)
        ):
            return hit
        if tok == "--security-opt" and nxt is not None and (hit := _check_security_opt(nxt, raw)):
            return hit
        if tok.startswith("--security-opt=") and (hit := _check_security_opt(tok.split("=", 1)[1], raw)):
            return hit
        if tok in _DOCKER_RUN_VAL_OPTS:
            i += 2
            continue
        i += 1
    return None


def _compose_down_has_volumes(rest: tuple[str, ...]) -> bool:
    for tok in rest:
        if tok == "--":
            break
        if tok in ("-v", "--volumes"):
            return True
        if tok.startswith("-") and not tok.startswith("--") and "v" in tok[1:]:
            return True
    return False


def _batch_runner_docker_verb(seg: ParsedSegment) -> str:
    if seg.executable not in _BATCH_RUNNERS:
        return ""
    for i, tok in enumerate(seg.args):
        if os.path.basename(tok) in _CONTAINER_BINS:
            sub, rest = _docker_subcommand(seg.args[i + 1 :])
            if sub == "container" and rest:
                return rest[0]
            return sub
    return ""


def check_docker_rules(segments: list[ParsedSegment], policy: GuardPolicy) -> list[Finding]:
    findings: list[Finding] = []
    has_docker_ps = False
    has_volume_ls = False
    volume_rm_segs: list[ParsedSegment] = []
    destructive_segs: list[tuple[str, ParsedSegment, list[str]]] = []

    for seg in segments:
        if seg.executable == "docker-compose":
            csub, crest = _compose_subcommand(seg.args)
            if csub == "down" and _compose_down_has_volumes(crest):
                findings.append(
                    Finding(
                        "ASG-DOCKER-001",
                        Severity.CRITICAL,
                        "docker",
                        "`docker-compose down -v` permanently deletes stack volumes.",
                        seg.raw,
                        "Run `docker compose down` without `-v`/`--volumes` to preserve persistent data.",
                    )
                )
        elif seg.executable in _CONTAINER_BINS:
            sub, rest = _docker_subcommand(seg.args)
            if sub == "compose":
                csub, crest = _compose_subcommand(rest)
                if csub == "down" and _compose_down_has_volumes(crest):
                    findings.append(
                        Finding(
                            "ASG-DOCKER-001",
                            Severity.CRITICAL,
                            "docker",
                            "`docker compose down -v` permanently deletes stack volumes.",
                            seg.raw,
                            "Run `docker compose down` without `-v`/`--volumes` to preserve persistent data.",
                        )
                    )
            if sub == "ps" or (sub == "container" and rest and rest[0] == "ls"):
                has_docker_ps = True
            if sub == "volume" and rest and rest[0] in ("ls", "list"):
                has_volume_ls = True
            if sub == "volume" and rest and rest[0] in ("rm", "remove"):
                volume_rm_segs.append(seg)
            if sub in ("system", "container", "volume") and rest and rest[0] == "prune":
                findings.append(
                    Finding(
                        "ASG-DOCKER-001",
                        Severity.CRITICAL,
                        "docker",
                        (
                            f"Mass container prune (`{seg.executable} {sub} prune`) "
                            "can remove live containers or volumes."
                        ),
                        seg.raw,
                        "Remove only explicit named ephemeral containers (`docker rm -f test-...`).",
                    )
                )
            if (sub == "exec" and _is_docker_exec_tty(rest)) or (
                sub == "container" and rest and rest[0] == "exec" and _is_docker_exec_tty(rest[1:])
            ):
                findings.append(
                    Finding(
                        "ASG-DOCKER-002",
                        Severity.HIGH,
                        "docker",
                        "`docker exec` with `-t`/`--tty` hangs in headless agent runners.",
                        seg.raw,
                        "Drop `-t` / `-it` / `--tty` and run `docker exec <container> <cmd>`.",
                    )
                )
            esc_rest = (
                rest[1:]
                if (sub == "container" and rest and rest[0] in ("run", "create"))
                else (rest if sub in ("run", "create") else None)
            )
            if esc_rest is not None:
                esc = _check_run_escape_flags(esc_rest, seg.raw)
                if esc:
                    findings.append(esc)
            verb = rest[0] if (sub == "container" and rest and rest[0] in _DOCKER_DESTRUCTIVE) else sub
            if verb in _DOCKER_DESTRUCTIVE:
                tgts = _docker_targets(rest[1:] if sub == "container" else rest)
                destructive_segs.append((verb, seg, tgts))
        else:
            xverb = _batch_runner_docker_verb(seg)
            if xverb in _DOCKER_DESTRUCTIVE:
                destructive_segs.append((xverb, seg, []))

    if has_docker_ps and destructive_segs:
        verb, seg, _ = destructive_segs[0]
        findings.append(
            Finding(
                "ASG-DOCKER-001",
                Severity.CRITICAL,
                "docker",
                f"Combining `docker ps` with `docker {verb}` risks wiping unrelated running containers.",
                seg.raw,
                "Target explicit ephemeral container names instead of iterating over `docker ps`.",
            )
        )

    if has_volume_ls and volume_rm_segs:
        findings.append(
            Finding(
                "ASG-DOCKER-001",
                Severity.CRITICAL,
                "docker",
                "Combining `docker volume ls` with `docker volume rm` risks wiping all persistent volumes.",
                volume_rm_segs[0].raw,
                "Remove only explicit named ephemeral volumes.",
            )
        )

    for verb, seg, tgts in destructive_segs:
        if verb == "restart":
            continue
        for tgt in tgts:
            is_protected = tgt in policy.protected_containers or any(
                tgt.startswith(p) for p in policy.protected_prefixes
            )
            if is_protected:
                findings.append(
                    Finding(
                        "ASG-DOCKER-003",
                        Severity.CRITICAL,
                        "docker",
                        f"Blocked `docker {verb}` on protected container `{tgt}`.",
                        seg.raw,
                        "Leave protected infrastructure containers untouched or update policy explicitly.",
                    )
                )
    return findings
