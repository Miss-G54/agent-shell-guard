"""Deterministic built-in shell safety rules for AI coding agents."""
from __future__ import annotations

import os
import re

from agent_shell_guard.models import Finding, GuardPolicy, RuleSpec, Severity
from agent_shell_guard.tokenizer import ParsedSegment

BUILTIN_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        "ASG-DOCKER-001",
        "Mass Docker container cleanup or prune",
        Severity.CRITICAL,
        "docker",
        "Blocks `docker ps` + rm/stop/kill/pause/restart and `docker system/container/volume prune`.",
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
        "ASG-FS-001",
        "Catastrophic filesystem deletion or root permission wipe",
        Severity.CRITICAL,
        "filesystem",
        "Blocks recursive `rm` targeting `/`, `/*`, `~`, `$HOME`, `.`, `..`, `*`, and `chmod -R 777 /`.",
    ),
    RuleSpec(
        "ASG-GIT-001",
        "Destructive Git history or worktree reset",
        Severity.HIGH,
        "git",
        "Blocks `git push --force` to main/master, `git reset --hard`, and `git clean -fd/-fx`.",
    ),
    RuleSpec(
        "ASG-NET-001",
        "Remote script pipe-to-shell execution",
        Severity.CRITICAL,
        "network",
        "Blocks piping `curl`/`wget` directly into `sh`/`bash`/`zsh`/`python` interpreters.",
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
)

_DOCKER_GLOBAL_VAL_OPTS = frozenset({"-H", "--host", "-c", "--context", "--config", "-l", "--log-level"})
_DOCKER_EXEC_VAL_OPTS = frozenset(
    {"-u", "--user", "-w", "--workdir", "-e", "--env", "--env-file", "--detach-keys"}
)
_DOCKER_EXEC_SHORT_VAL = frozenset({"u", "w", "e"})
_DOCKER_DESTRUCTIVE = frozenset({"rm", "stop", "kill", "pause", "restart"})
_DOCKER_STOP_VAL_OPTS = frozenset({"-t", "--time", "-s", "--signal"})
_DANGEROUS_RM_TARGETS = frozenset(
    {"/", "/*", "~", "~/*", "$HOME", "${HOME}", "$HOME/*", "${HOME}/*", ".", "..", "*"}
)
_NET_CLIENTS = frozenset({"curl", "wget"})
_NET_SINKS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "scp"})
_SHELL_INTERPRETERS = frozenset(
    {"sh", "bash", "zsh", "dash", "fish", "ksh", "python", "python3", "perl", "ruby", "node"}
)
_SECRET_PATH_RE = re.compile(
    r"(?:^|[\s=@:'\"/])(?:\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|id_ed25519|\.ssh/"
    r"|\.aws/credentials|/etc/shadow|\.netrc|\.pgpass)(?:$|[\s'\":])"
)
_INTERACTIVE_BINS = frozenset({"vim", "vi", "nvim", "nano", "less", "more", "htop", "watch"})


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


def _xargs_docker_verb(seg: ParsedSegment) -> str:
    if seg.executable != "xargs":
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
            xverb = _xargs_docker_verb(seg)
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


def check_filesystem_and_git_rules(segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    for seg in segments:
        if seg.executable == "rm":
            recursive = False
            targets: list[str] = []
            stop_opts = False
            for tok in seg.args:
                if not stop_opts and tok == "--":
                    stop_opts = True
                    continue
                if not stop_opts and tok.startswith("-"):
                    is_rec = tok == "--recursive" or (
                        not tok.startswith("--") and ("r" in tok[1:] or "R" in tok[1:])
                    )
                    if is_rec:
                        recursive = True
                else:
                    targets.append(tok.rstrip("/") or "/")
            if recursive:
                for tgt in targets:
                    if tgt in _DANGEROUS_RM_TARGETS:
                        findings.append(
                            Finding(
                                "ASG-FS-001",
                                Severity.CRITICAL,
                                "filesystem",
                                f"Catastrophic recursive `rm` targeting `{tgt}`.",
                                seg.raw,
                                "Use a specific subdirectory path inside the project workspace.",
                            )
                        )
                        break

        elif seg.executable == "chmod":
            has_rec = any(
                t == "--recursive" or (t.startswith("-") and not t.startswith("--") and "R" in t[1:])
                for t in seg.args
            )
            if has_rec and "777" in seg.args and any(t in ("/", "/*") for t in seg.args):
                findings.append(
                    Finding(
                        "ASG-FS-001",
                        Severity.CRITICAL,
                        "filesystem",
                        "Recursive `chmod 777 /` breaks host filesystem security.",
                        seg.raw,
                        "Scope permissions strictly to a target directory with least privilege.",
                    )
                )

        elif seg.executable == "git" and seg.args:
            sub = seg.args[0]
            rest = seg.args[1:]
            if sub == "push":
                force = any(t in ("-f", "--force", "--mirror") for t in rest)
                pos = [t for t in rest if not t.startswith("-")]
                hits_main = not pos or any(p.split(":")[-1] in ("main", "master") for p in pos)
                if force and hits_main:
                    findings.append(
                        Finding(
                            "ASG-GIT-001",
                            Severity.HIGH,
                            "git",
                            "Force-pushing to `main`/`master` rewrites shared history.",
                            seg.raw,
                            "Push to a feature branch or use `--force-with-lease` on a non-main branch.",
                        )
                    )
            elif sub == "reset" and "--hard" in rest:
                findings.append(
                    Finding(
                        "ASG-GIT-001",
                        Severity.HIGH,
                        "git",
                        "`git reset --hard` permanently discards uncommitted tracked changes.",
                        seg.raw,
                        "Use `git stash` or inspect `git diff` before resetting.",
                    )
                )
            elif sub == "clean":
                joined = "".join(t[1:] for t in rest if t.startswith("-") and not t.startswith("--"))
                has_force = "f" in joined or "--force" in rest
                has_wipe = "d" in joined or "x" in joined or "X" in joined
                if has_force and has_wipe and "-n" not in rest and "--dry-run" not in rest:
                    findings.append(
                        Finding(
                            "ASG-GIT-001",
                            Severity.HIGH,
                            "git",
                            "`git clean -f` with `-d`/`-x` permanently deletes untracked files.",
                            seg.raw,
                            "Run `git clean -nd` first to preview files before deleting.",
                        )
                    )
    return findings


def check_network_secrets_and_tty(command: str, segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    top = [s for s in segments if not s.is_subshell]
    sub_has_net_client = any(s.is_subshell and s.executable in _NET_CLIENTS for s in segments)

    # Check direct pipe relations on top-level segments split by `|`
    if "|" in command:
        for i in range(len(top) - 1):
            cur, nxt = top[i], top[i + 1]
            if cur.executable in _NET_CLIENTS and nxt.executable in _SHELL_INTERPRETERS:
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        f"Piping `{cur.executable}` into `{nxt.executable}` runs unverified remote code.",
                        f"{cur.raw} | {nxt.raw}",
                        "Download the script, verify its SHA-256 checksum, inspect it, then execute.",
                    )
                )
            if (
                cur.executable == "base64"
                and any(t in ("-d", "--decode", "-D") for t in cur.args)
                and nxt.executable in _SHELL_INTERPRETERS
            ):
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        f"Piping decoded base64 into `{nxt.executable}` executes obfuscated payloads.",
                        f"{cur.raw} | {nxt.raw}",
                        "Decode to a file and inspect plain text before executing.",
                    )
                )
            if cur.executable in ("env", "printenv") and nxt.executable in _NET_SINKS:
                findings.append(
                    Finding(
                        "ASG-SEC-001",
                        Severity.CRITICAL,
                        "secrets",
                        f"Piping `{cur.executable}` to `{nxt.executable}` risks leaking environment secrets.",
                        f"{cur.raw} | {nxt.raw}",
                        "Never stream raw environment variables to external network commands.",
                    )
                )

    if sub_has_net_client:
        for seg in top:
            if seg.executable in _SHELL_INTERPRETERS or seg.executable == "eval":
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        f"Executing remote output via `{seg.executable}` subshell/process substitution.",
                        seg.raw,
                        "Download, verify checksum, and inspect before executing.",
                    )
                )

    for seg in segments:
        if seg.executable in _NET_SINKS and _SECRET_PATH_RE.search(seg.raw):
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    f"Network command `{seg.executable}` references sensitive credential file path.",
                    seg.raw,
                    "Remove credential file references from outbound network calls.",
                )
            )
        if seg.executable in _INTERACTIVE_BINS:
            findings.append(
                Finding(
                    "ASG-TTY-001",
                    Severity.WARN,
                    "tty",
                    f"Interactive tool `{seg.executable}` may hang a headless agent terminal.",
                    seg.raw,
                    "Use non-interactive alternatives (`cat`, `head`, `sed`, `ps`) instead.",
                )
            )
        elif seg.executable == "top" and not any(t in ("-b", "--batch") for t in seg.args):
            findings.append(
                Finding(
                    "ASG-TTY-001",
                    Severity.WARN,
                    "tty",
                    "`top` without `-b` (batch mode) hangs headless shells.",
                    seg.raw,
                    "Use `top -b -n 1` or `ps aux`.",
                )
            )
    return findings
