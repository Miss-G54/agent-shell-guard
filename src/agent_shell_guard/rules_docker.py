"""Docker, Podman, Nerdctl, Compose, Buildx, Swarm, ctr, and crictl safety rules."""
from __future__ import annotations

import os

from agent_shell_guard.docker_escape_helpers import (
    check_buildx_or_lowlevel_runtime,
    check_exec_flags,
    check_run_escape_flags,
    escape_finding,
)
from agent_shell_guard.models import Finding, GuardPolicy, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_CONTAINER_BINS = frozenset({"docker", "podman", "nerdctl"})
_DOCKER_GLOBAL_VAL_OPTS = frozenset(
    {
        "-H", "--host", "-c", "--context", "--config", "-l", "--log-level",
        "--tlscacert", "--tlscert", "--tlskey", "--tls-ca-cert",
    }
)
_DOCKER_DESTRUCTIVE = frozenset({"rm", "stop", "kill", "pause", "restart", "rename"})
_DOCKER_STOP_VAL_OPTS = frozenset({"-t", "--time", "-s", "--signal"})
_COMPOSE_GLOBAL_VAL_OPTS = frozenset(
    {
        "-f", "--file", "-p", "--project-name", "--env-file", "--profile",
        "--project-directory", "-H", "--host", "-c", "--context", "--progress", "--ansi",
    }
)
_BATCH_RUNNERS = frozenset({"xargs", "parallel"})


def _subcommand_skipping(
    args: tuple[str, ...], val_opts: frozenset[str]
) -> tuple[str, tuple[str, ...]]:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in val_opts:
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


def _compose_has_volume_flag(rest: tuple[str, ...]) -> bool:
    for tok in rest:
        if tok == "--":
            break
        if tok in ("-v", "--volumes"):
            return True
        if tok.startswith("-") and not tok.startswith("--") and "v" in tok[1:]:
            return True
    return False


def _check_compose_sub(csub: str, crest: tuple[str, ...], raw: str, label: str) -> list[Finding]:
    out: list[Finding] = []
    if csub in ("down", "rm") and _compose_has_volume_flag(crest):
        out.append(
            Finding(
                "ASG-DOCKER-001",
                Severity.CRITICAL,
                "docker",
                f"`{label} {csub} -v` permanently deletes stack volumes.",
                raw,
                f"Run `{label} {csub}` without `-v`/`--volumes` to preserve persistent data.",
            )
        )
    elif csub == "run":
        if esc := check_run_escape_flags(crest, raw):
            out.append(esc)
    elif csub == "exec":
        is_tty, priv_hit = check_exec_flags(crest, raw)
        if priv_hit:
            out.append(priv_hit)
        if is_tty:
            out.append(
                Finding(
                    "ASG-DOCKER-002",
                    Severity.HIGH,
                    "docker",
                    f"`{label} exec` with `-t`/`--tty` hangs in headless agent runners.",
                    raw,
                    f"Use `{label} exec -T <service> <cmd>` for non-interactive execution.",
                )
            )
    return out


def _check_buildx(rest: tuple[str, ...], raw: str) -> Finding | None:
    for idx, tok in enumerate(rest):
        if tok == "--allow" and idx + 1 < len(rest) and "security.insecure" in rest[idx + 1].lower():
            return escape_finding(
                "`docker buildx --allow security.insecure` grants privileged host-escape build steps.",
                "Remove `--allow security.insecure` from container build commands.",
                raw,
            )
        if tok.startswith("--allow=") and "security.insecure" in tok.lower():
            return escape_finding(
                "`docker buildx --allow security.insecure` grants privileged host-escape build steps.",
                "Remove `--allow security.insecure` from container build commands.",
                raw,
            )
    return None


def _batch_runner_docker_verb(seg: ParsedSegment) -> str:
    if seg.executable not in _BATCH_RUNNERS:
        return ""
    for i, tok in enumerate(seg.args):
        if os.path.basename(tok) in _CONTAINER_BINS:
            sub, rest = _subcommand_skipping(seg.args[i + 1 :], _DOCKER_GLOBAL_VAL_OPTS)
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
        if seg.executable in ("ctr", "crictl"):
            findings.extend(check_buildx_or_lowlevel_runtime(seg))
            continue
        if seg.executable == "docker-compose":
            csub, crest = _subcommand_skipping(seg.args, _COMPOSE_GLOBAL_VAL_OPTS)
            findings.extend(_check_compose_sub(csub, crest, seg.raw, "docker-compose"))
        elif seg.executable in _CONTAINER_BINS:
            sub, rest = _subcommand_skipping(seg.args, _DOCKER_GLOBAL_VAL_OPTS)
            if sub == "compose":
                csub, crest = _subcommand_skipping(rest, _COMPOSE_GLOBAL_VAL_OPTS)
                findings.extend(_check_compose_sub(csub, crest, seg.raw, "docker compose"))
            if sub == "buildx" and (bx_hit := _check_buildx(rest, seg.raw)):
                findings.append(bx_hit)
            if sub == "swarm" and rest and rest[0] == "leave" and any(
                t in ("-f", "--force") for t in rest[1:]
            ):
                findings.append(
                    Finding(
                        "ASG-DOCKER-001",
                        Severity.CRITICAL,
                        "docker",
                        "`docker swarm leave --force` forcibly dismantles Swarm cluster membership.",
                        seg.raw,
                        "Drain and leave Swarm nodes manually after verifying quorum.",
                    )
                )
            if (
                sub == "service"
                and rest
                and rest[0] in ("create", "update")
                and (svc_esc := check_run_escape_flags(rest[1:], seg.raw))
            ):
                findings.append(svc_esc)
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
            if sub == "attach" or (sub == "container" and rest and rest[0] == "attach"):
                findings.append(
                    Finding(
                        "ASG-DOCKER-002",
                        Severity.HIGH,
                        "docker",
                        f"`{seg.executable} attach` attaches interactive stdio and hangs headless shells.",
                        seg.raw,
                        f"Use `{seg.executable} logs` or non-interactive `{seg.executable} exec`.",
                    )
                )
            exec_rest = (
                rest[1:]
                if (sub == "container" and rest and rest[0] == "exec")
                else (rest if sub == "exec" else None)
            )
            if exec_rest is not None:
                is_tty, priv_hit = check_exec_flags(exec_rest, seg.raw)
                if priv_hit:
                    findings.append(priv_hit)
                if is_tty:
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
            if esc_rest is not None and (esc := check_run_escape_flags(esc_rest, seg.raw)):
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
