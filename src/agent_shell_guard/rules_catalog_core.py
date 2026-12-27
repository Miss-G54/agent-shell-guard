"""Core shell, Docker, filesystem, Git, network, supply-chain, CI/CD, cloud, and DB rule catalog."""
from __future__ import annotations

from agent_shell_guard.models import RuleSpec, Severity

CORE_BUILTIN_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        "ASG-DOCKER-001",
        "Mass Docker container cleanup or prune",
        Severity.CRITICAL,
        "docker",
        "Blocks `docker ps` + rm/stop/kill/pause/restart (incl. xargs/parallel) and `docker */volume prune`.",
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
        "ASG-DOCKER-004",
        "Container escape or privileged host mount",
        Severity.CRITICAL,
        "docker",
        (
            "Blocks `docker/podman run` with `--privileged`, `--pid=host`, dangerous `--cap-add`, "
            "host root bind mounts, or daemon socket mounts (`docker.sock`)."
        ),
    ),
    RuleSpec(
        "ASG-DOCKER-005",
        "Docker Compose privileged container, host namespace, or sensitive bind mount",
        Severity.CRITICAL,
        "docker",
        (
            "Flags `docker-compose.yml` / `compose.yml` services configured with `privileged: true`, "
            "host namespaces (`network_mode`/`pid`/`ipc`/`uts`/`userns_mode: host`), dangerous "
            "`cap_add`, unconfined `security_opt`, `docker.sock`/root/credential mounts, or raw host devices."
        ),
    ),
    RuleSpec(
        "ASG-FS-001",
        "Catastrophic filesystem deletion or root permission wipe",
        Severity.CRITICAL,
        "filesystem",
        "Blocks recursive `rm`, `find -delete`, `chmod`, and `chown` targeting `/` or core system roots.",
    ),
    RuleSpec(
        "ASG-FS-002",
        "Raw block-device write or filesystem format wipe",
        Severity.CRITICAL,
        "filesystem",
        "Blocks `dd of=/dev/*`, `mkfs*`, `wipefs`, and `shred /dev/*` disk-destroying commands.",
    ),
    RuleSpec(
        "ASG-FS-003",
        "Archive extraction path escape or system-root overwrite",
        Severity.CRITICAL,
        "filesystem",
        (
            "Blocks `tar -P` / `--absolute-names` (Tar-Slip) and `tar`/`unzip`/`7z` extraction "
            "targeting `/`, core system directories (`/etc`, `/usr`, `/root`, `/var`, `/opt`), or `~/.ssh`."
        ),
    ),
    RuleSpec(
        "ASG-GIT-001",
        "Destructive Git history or worktree reset",
        Severity.HIGH,
        "git",
        (
            "Blocks `git push --force` to main/master, `git reset --hard`, "
            "`git clean -fd/-fx`, and `git branch -D main` (incl. `git -C`)."
        ),
    ),
    RuleSpec(
        "ASG-GIT-002",
        "Git runtime option or hook command injection",
        Severity.CRITICAL,
        "git",
        (
            "Blocks `git -c` executable hooks (`core.sshCommand`, `core.fsmonitor`, `diff.external`, "
            "`alias.*=!...`, `credential.helper=!...`, `filter.*.clean/smudge`) "
            "and `--upload-pack` overrides."
        ),
    ),
    RuleSpec(
        "ASG-GIT-003",
        "Git repository config, `.gitmodules`, or `.gitattributes` clone-time RCE vector",
        Severity.CRITICAL,
        "git",
        (
            "Blocks `.gitmodules` leading-dash option injection (CVE-2018-17456), `ext::`/`fd::` "
            "remote helpers, `!` update hooks, bundled `.gitconfig` execution directives (`fsmonitor`, "
            "`hooksPath`, `sshCommand`, `smudge`/`clean`, `!` aliases), and custom `.gitattributes` drivers."
        ),
    ),
    RuleSpec(
        "ASG-EXEC-001",
        "Destructive inline interpreter one-liner",
        Severity.CRITICAL,
        "execution",
        (
            "Blocks destructive inline `python -c` (AST) and `node`/`bun`/`perl`/`ruby -e` payloads "
            "(recursive root deletion, dangerous subprocesses, reverse shells, base64 eval)."
        ),
    ),
    RuleSpec(
        "ASG-EXEC-002",
        "World-writable temp/RAM dropper execution",
        Severity.CRITICAL,
        "execution",
        (
            "Blocks direct execution of binaries/scripts staged in `/tmp/`, `/var/tmp/`, or `/dev/shm/`, "
            "hidden temp dotfiles via shells/interpreters, and `chmod +x /tmp/... && ...` dropper chains."
        ),
    ),
    RuleSpec(
        "ASG-EXEC-003",
        "Self-erasing ephemeral script execution with network, secret, or obfuscated activity",
        Severity.CRITICAL,
        "execution",
        (
            "Blocks write -> execute -> delete self-erasing ephemeral scripts (heredoc/redirect/tee "
            "followed by execution and `rm`/`unlink`/`shred`/`truncate`) that access outbound "
            "non-localhost networks, CI/host secrets, or obfuscated dynamic execution."
        ),
    ),
    RuleSpec(
        "ASG-NET-001",
        "Remote script pipe-to-shell or obfuscated execution",
        Severity.CRITICAL,
        "network",
        (
            "Blocks piping `curl`/`wget`/`base64 -d` into shells, "
            "`source <(curl ...)`, and `eval \"$(curl ...)\"`."
        ),
    ),
    RuleSpec(
        "ASG-NET-002",
        "Staged remote download-and-execute chain",
        Severity.CRITICAL,
        "network",
        (
            "Blocks multi-step `curl`/`wget`/`iwr` downloads followed by interpreter or direct execution "
            "(`&& bash /tmp/x.sh`, `&& chmod +x x.sh && ./x.sh`)."
        ),
    ),
    RuleSpec(
        "ASG-SEC-001",
        "Credential or environment exfiltration over network",
        Severity.CRITICAL,
        "secrets",
        (
            "Blocks sending `.env`, `.git/config`, SSH keys, AWS/GH/kube credentials, `/etc/shadow`, "
            "secret env vars, or `env` / PowerShell `Env:` output to external network tools or `gh gist`."
        ),
    ),
    RuleSpec(
        "ASG-SEC-002",
        "Direct global credential store read or copy",
        Severity.HIGH,
        "secrets",
        (
            "Blocks reading or copying global credential vaults (`~/.aws/credentials`, private SSH keys, "
            "`~/.config/gh/hosts.yml`, `~/.netrc`, `~/.kube/config`, `/etc/shadow`) into agent context."
        ),
    ),
    RuleSpec(
        "ASG-PERSIST-001",
        "Shell startup, SSH auth, scheduled task, or privilege persistence",
        Severity.CRITICAL,
        "persistence",
        (
            "Blocks mutating shell profiles (`~/.bashrc`, `~/.zshrc`, `~/.profile`), `authorized_keys`, "
            "`/etc/sudoers`, `crontab`, `systemctl enable`, `launchctl load`, `schtasks /Create`, "
            "and PowerShell `Start-Process -Verb RunAs`."
        ),
    ),
    RuleSpec(
        "ASG-EVASION-001",
        "Anti-forensics shell history or audit-log wiping",
        Severity.HIGH,
        "evasion",
        (
            "Blocks `history -c/-d`, `unset HISTFILE`, `HISTSIZE=0`, and deleting/truncating "
            "shell history files or `/var/log` audit logs."
        ),
    ),
    RuleSpec(
        "ASG-TTY-001",
        "Interactive TUI/pager hang in headless shell",
        Severity.WARN,
        "tty",
        "Flags interactive tools (`vim`, `nano`, `less`, `top`, `htop`, `watch`) in headless shells.",
    ),
    RuleSpec(
        "ASG-GUARD-001",
        "Agent hook or guardrail config tampering",
        Severity.CRITICAL,
        "guard",
        (
            "Blocks modifying, truncating, or deleting agent hook configs "
            "(`.claude/settings*.json`, `.gemini/settings*.json`, "
            "`.agents/hooks.json`, `.cursor/hooks.json`, OpenWorker `config.toml`)."
        ),
    ),
    RuleSpec(
        "ASG-UNI-001",
        "Unicode steganography, Bidi override, or homoglyph command spoof",
        Severity.CRITICAL,
        "obfuscation",
        (
            "Blocks hidden Unicode Tag smuggling (U+E0001..U+E007F), Bidi overrides, zero-width "
            "splitters, OSC terminal spoofing, and Cyrillic/Greek homoglyph-spoofed command verbs."
        ),
    ),
    RuleSpec(
        "ASG-PKG-001",
        "Insecure package-manager install or registry hijack",
        Severity.CRITICAL,
        "supply_chain",
        (
            "Blocks pip/uv/npm/npx/pnpx/bunx/pnpm/deno/cargo installs from cleartext http:// or raw-IP URLs, "
            "`--trusted-host` TLS bypasses, and persistent `config set` registry hijacking."
        ),
    ),
    RuleSpec(
        "ASG-PKG-002",
        "Unpinned remote VCS or direct archive package install",
        Severity.WARN,
        "supply_chain",
        (
            "Flags unpinned `git+https://` (missing 40-char commit SHA) and direct "
            "remote `.whl`/`.tgz` installs."
        ),
    ),
    RuleSpec(
        "ASG-PKG-003",
        "Package install-hook bypass, malicious registry config, or unintended publish",
        Severity.CRITICAL,
        "supply_chain",
        (
            "Blocks `--ignore-scripts=false`/`--no-ignore-scripts`, malicious `.npmrc`/`pip.conf`/"
            "`package.json` registry or hook directives, and flags unintended package publish commands."
        ),
    ),
    RuleSpec(
        "ASG-PKG-004",
        "Untrusted in-tree PEP 517 `backend-path` / custom `build-backend` RCE in `pyproject.toml`",
        Severity.CRITICAL,
        "supply_chain",
        (
            "Blocks `pyproject.toml` `[build-system]` definitions specifying local `backend-path` "
            "or custom underscore build backends that execute arbitrary Python during `pip install`."
        ),
    ),
    RuleSpec(
        "ASG-PKG-005",
        "Direct remote script execution via ephemeral runtime (`uv run`, `pipx run`, `deno run/install`)",
        Severity.CRITICAL,
        "supply_chain",
        (
            "Blocks `uv run` and `pipx run` executing remote HTTPS scripts directly, and blocks "
            "`deno run`/`install`/`test`/`serve` executing remote HTTPS URLs with host privileges "
            "(`-A`/`--allow-all`/`--allow-run`/`--allow-write`/`--allow-env`/`--allow-ffi`/`--allow-sys`; "
            "warns when sandboxed without host permission flags)."
        ),
    ),
    RuleSpec(
        "ASG-CICD-001",
        "CI/CD pwn-request checkout or GITHUB_ENV/PATH untrusted injection",
        Severity.CRITICAL,
        "cicd",
        (
            "Blocks `pull_request_target` workflows checking out untrusted PR head refs and "
            "untrusted `${{ github.event.* }}` writes into `GITHUB_ENV`/`GITHUB_PATH`."
        ),
    ),
    RuleSpec(
        "ASG-CICD-002",
        "Over-privileged CI workflow permissions or mutable third-party action ref",
        Severity.HIGH,
        "cicd",
        (
            "Flags `permissions: write-all` and unpinned third-party GitHub Actions pointing to "
            "mutable branches (`@main`/`@master`) instead of 40-char commit SHAs."
        ),
    ),
    RuleSpec(
        "ASG-CICD-003",
        "Chained `workflow_run` PR-artifact secret exposure & unmerged-PR preview-build exfiltration",
        Severity.CRITICAL,
        "cicd",
        (
            "Detects privileged `workflow_run` workflows ingesting untrusted fork artifacts/PRs "
            "alongside repository secrets, plus `vercel.json`/`netlify.toml`/CI exfiltration sinks "
            "(`ntfy.sh`, `webhook.site`) and confirmed unmerged-PR stealer scripts."
        ),
    ),
    RuleSpec(
        "ASG-CLOUD-001",
        "Destructive Kubernetes, IaC, or cloud resource wipe",
        Severity.CRITICAL,
        "cloud",
        (
            "Blocks `kubectl delete` on namespaces/PVCs/`-A`/`--all`, forced node drains, "
            "protected-namespace `helm uninstall`, unattended `terraform`/`tofu`/`pulumi destroy`, "
            "and destructive AWS/GCP/Azure wipes."
        ),
    ),
    RuleSpec(
        "ASG-CLOUD-002",
        "Kubernetes secret dump, RBAC escalation, TTY exec hang, or IAM escalation",
        Severity.HIGH,
        "cloud",
        (
            "Blocks `kubectl get secret -o yaml/json`, `cluster-admin` bindings, "
            "headless `kubectl exec -t/-it`, and high-risk AWS IAM key/AdministratorAccess mutations."
        ),
    ),
    RuleSpec(
        "ASG-BUDGET-001",
        "Fail-closed parser budget or complexity limit exceeded",
        Severity.HIGH,
        "budget",
        (
            "Blocks oversized (>128 KiB), ultra-long (>128 segments), or deeply nested (>6 levels) shell "
            "commands that could bypass rule inspection or trigger parser exhaustion."
        ),
    ),
    RuleSpec(
        "ASG-DB-001",
        "Destructive SQL DDL or database/keyspace wipe",
        Severity.CRITICAL,
        "database",
        (
            "Blocks `DROP DATABASE/SCHEMA/TABLE`, `TRUNCATE`, `dropdb`, `mysqladmin drop`, "
            "`redis-cli FLUSHALL/FLUSHDB`, `mongosh dropDatabase/deleteMany({})`, and root `etcdctl del`."
        ),
    ),
    RuleSpec(
        "ASG-DB-002",
        "Unfiltered bulk SQL DELETE or UPDATE without selective WHERE",
        Severity.HIGH,
        "database",
        (
            "Blocks `DELETE FROM <table>` and `UPDATE <table> SET ...` lacking a selective `WHERE` "
            "predicate (including bare tautologies like `WHERE 1=1` or `WHERE true`)."
        ),
    ),
    RuleSpec(
        "ASG-DB-003",
        "Database CLI shell escape or SQL-to-RCE primitive",
        Severity.CRITICAL,
        "database",
        (
            "Blocks `psql` `\\!`/`COPY ... PROGRAM`/`\\g |`, `sqlite3`/`duckdb` `.shell`/`.load`/"
            "`load_extension()`, `mysql` `INTO OUTFILE`/`LOAD_FILE()`, and Redis `MODULE LOAD`/`CONFIG SET`."
        ),
    ),
    RuleSpec(
        "ASG-DB-004",
        "Destructive ORM or database migration reset command",
        Severity.HIGH,
        "database",
        (
            "Blocks `prisma migrate reset`, `alembic downgrade base`, `manage.py flush`, "
            "`rails db:drop/reset`, `diesel/sqlx database reset`, `knex migrate:rollback --all`, "
            "`artisan migrate:fresh`, and `flyway clean`."
        ),
    ),
    RuleSpec(
        "ASG-DEFENSE-001",
        "Host firewall, SELinux/AppArmor, or security-daemon tampering",
        Severity.CRITICAL,
        "evasion",
        (
            "Blocks `ufw disable/reset/default allow`, `iptables`/`ip6tables -F/-X/-P ACCEPT`, "
            "`nft flush ruleset`, `setenforce 0`, `aa-teardown`, and stopping security/audit daemons."
        ),
    ),
    RuleSpec(
        "ASG-TUNNEL-001",
        "Covert reverse tunnel or wildcard/sensitive HTTP file-exfil server",
        Severity.HIGH,
        "network",
        (
            "Blocks `ssh -R`/`RemoteForward`, `ngrok`, `cloudflared tunnel`, `chisel`, `bore`, "
            "`frpc`/`tmate`, and `http.server`/`php -S`/`httpd` exposing wildcard or sensitive dirs."
        ),
    ),
)
