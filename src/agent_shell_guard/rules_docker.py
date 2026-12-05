"""Docker safety rules (`ASG-DOCKER-001` through `ASG-DOCKER-003`)."""
from __future__ import annotations

import os

from agent_shell_guard.models import Finding, GuardPolicy, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_DOCKER_GLOBAL_VAL_OPTS = frozenset({"-H", "--host", "-c", "--context", "--config", "-l", "--log-level"})
_DOCKER_EXEC_VAL_OPTS = frozenset(
    {"-u", "--user", "-w", "--workdir", "-e", "--env", "--env-file", "--detach-keys"}
)
_DOCKER_EXEC_SHORT_VAL = frozenset({"u", "w", "e"})
_DOCKER_DESTRUCTIVE = frozenset({"rm", "stop", "kill", "pause", "restart"})
_DOCKER_STOP_VAL_OPTS = frozenset({"-t", "--time", "-s", "--signal"})
_BATCH_RUNNERS = frozenset({"xargs", "parallel"})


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


def _batch_runner_docker_verb(seg: ParsedSegment) -> str:
    if seg.executable not in _BATCH_RUNNERS:
        return ""
    for i, tok in enumerate(seg.args):
        if os.path.basename(tok) == "docker":
            sub, rest = _docker_subcommand(seg.args[i + 1 :])
            if sub == "container" and rest:
                return rest[0]
            return sub
    return ""


def check_docker_rules(segments: list[ParsedSegment], policy: GuardPolicy) -> list[Finding]:
    findings: list[Finding] = []
    has_docker_ps = False
    destructive_segs: list[tuple[str, ParsedSegment, list[str]]] = []

    for seg in segments:
        if seg.executable == "docker":
            sub, rest = _docker_subcommand(seg.args)
            if sub == "ps" or (sub == "container" and rest and rest[0] == "ls"):
                has_docker_ps = True
            if sub in ("system", "container", "volume") and rest and rest[0] == "prune":
                findings.append(
                    Finding(
                        "ASG-DOCKER-001",
                        Severity.CRITICAL,
                        "docker",
                        f"Mass Docker prune (`docker {sub} prune`) can remove live containers or volumes.",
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
