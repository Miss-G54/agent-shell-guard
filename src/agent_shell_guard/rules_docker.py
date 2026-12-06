"""Docker, Podman, Nerdctl, and Compose safety rules (`ASG-DOCKER-001`..`ASG-DOCKER-004`)."""
from __future__ import annotations

import os
import posixpath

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
    {"-f", "--file", "-p", "--project-name", "--env-file", "--profile", "--project-directory"}
)
_BATCH_RUNNERS = frozenset({"xargs", "parallel"})
_SENSITIVE_HOST_MOUNTS = frozenset({"/", "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/var/run"})
_DANGEROUS_CAPS = frozenset({"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN"})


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
    if "docker.sock" in cleaned or "podman.sock" in cleaned or "containerd.sock" in cleaned:
        return f"container runtime socket (`{cleaned}`)"
    if cleaned.startswith("/"):
        norm = posixpath.normpath(cleaned)
        if norm in _SENSITIVE_HOST_MOUNTS:
            return f"sensitive host root (`{norm}`)"
    return ""


def _check_run_escape_flags(rest: tuple[str, ...], raw: str) -> Finding | None:
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--" or not tok.startswith("-"):
            break
        if tok == "--privileged" or tok.startswith("--privileged=true"):
            return Finding(
                "ASG-DOCKER-004",
                Severity.CRITICAL,
                "docker",
                "Container launched with `--privileged` grants full host escape capability.",
                raw,
                "Drop `--privileged` and grant only minimal scoped permissions.",
            )
        if tok == "--pid=host" or (tok == "--pid" and i + 1 < len(rest) and rest[i + 1] == "host"):
            return Finding(
                "ASG-DOCKER-004",
                Severity.CRITICAL,
                "docker",
                "Container launched with `--pid=host` exposes host processes.",
                raw,
                "Keep PID namespace isolated (omit `--pid=host`).",
            )
        if tok == "--cap-add" and i + 1 < len(rest):
            cap = rest[i + 1].upper().removeprefix("CAP_")
            if cap in _DANGEROUS_CAPS:
                return Finding(
                    "ASG-DOCKER-004",
                    Severity.CRITICAL,
                    "docker",
                    f"Container adds high-risk Linux capability `{cap}`.",
                    raw,
                    "Avoid dangerous capabilities (`ALL`, `SYS_ADMIN`, `SYS_PTRACE`).",
                )
            i += 2
            continue
        if tok.startswith("--cap-add="):
            cap = tok.split("=", 1)[1].upper().removeprefix("CAP_")
            if cap in _DANGEROUS_CAPS:
                return Finding(
                    "ASG-DOCKER-004",
                    Severity.CRITICAL,
                    "docker",
                    f"Container adds high-risk Linux capability `{cap}`.",
                    raw,
                    "Avoid dangerous capabilities (`ALL`, `SYS_ADMIN`, `SYS_PTRACE`).",
                )
        if tok in ("-v", "--volume") and i + 1 < len(rest):
            spec = rest[i + 1]
            reason = _is_sensitive_bind_source(spec.split(":", 1)[0])
            if reason:
                return Finding(
                    "ASG-DOCKER-004",
                    Severity.CRITICAL,
                    "docker",
                    f"Container bind-mounts {reason} into container.",
                    raw,
                    "Mount only an explicit workspace subdirectory instead of host root or daemon socket.",
                )
            i += 2
            continue
        if tok.startswith(("--volume=", "-v=")):
            spec = tok.split("=", 1)[1]
            reason = _is_sensitive_bind_source(spec.split(":", 1)[0])
            if reason:
                return Finding(
                    "ASG-DOCKER-004",
                    Severity.CRITICAL,
                    "docker",
                    f"Container bind-mounts {reason} into container.",
                    raw,
                    "Mount only an explicit workspace subdirectory instead of host root or daemon socket.",
                )
        if tok == "--mount" and i + 1 < len(rest):
            spec = rest[i + 1]
            for part in spec.split(","):
                if part.startswith(("source=", "src=")):
                    reason = _is_sensitive_bind_source(part.split("=", 1)[1])
                    if reason:
                        return Finding(
                            "ASG-DOCKER-004",
                            Severity.CRITICAL,
                            "docker",
                            f"Container `--mount` exposes {reason}.",
                            raw,
                            "Mount only an explicit workspace subdirectory.",
                        )
            i += 2
            continue
        if tok.startswith("--mount="):
            spec = tok.split("=", 1)[1]
            for part in spec.split(","):
                if part.startswith(("source=", "src=")):
                    reason = _is_sensitive_bind_source(part.split("=", 1)[1])
                    if reason:
                        return Finding(
                            "ASG-DOCKER-004",
                            Severity.CRITICAL,
                            "docker",
                            f"Container `--mount` exposes {reason}.",
                            raw,
                            "Mount only an explicit workspace subdirectory.",
                        )
        if tok in (
            "-e",
            "--env",
            "--env-file",
            "-p",
            "--publish",
            "-w",
            "--workdir",
            "-u",
            "--user",
            "--name",
            "--network",
            "--entrypoint",
        ):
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
            if sub == "exec" and _is_docker_exec_tty(rest):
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
            if sub in ("run", "create"):
                esc = _check_run_escape_flags(rest, seg.raw)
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
