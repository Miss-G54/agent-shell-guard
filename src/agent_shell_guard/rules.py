"""Built-in shell safety rule catalog and rule checker exports."""
from __future__ import annotations

from agent_shell_guard.models import RuleSpec, Severity
from agent_shell_guard.rules_cloud import check_cloud_and_k8s_rules
from agent_shell_guard.rules_db import check_database_rules
from agent_shell_guard.rules_docker import check_docker_rules
from agent_shell_guard.rules_fs_git import check_filesystem_and_git_rules
from agent_shell_guard.rules_net_tty import check_network_secrets_and_tty
from agent_shell_guard.rules_persist_evasion import check_persistence_and_evasion
from agent_shell_guard.rules_pkg import check_package_supply_chain

BUILTIN_RULES: tuple[RuleSpec, ...] = (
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
        "ASG-SKILL-001",
        "Hidden steganography or off-screen padding in skill/manifest",
        Severity.HIGH,
        "skill-security",
        (
            "Detects Unicode Tags, Bidi overrides, zero-width chars, and vertical (>=20 lines) or "
            "horizontal (>=80 chars) padding hiding instructions inside skills or MCP manifests."
        ),
    ),
    RuleSpec(
        "ASG-SKILL-002",
        "Prompt injection or MCP cross-tool poisoning directive",
        Severity.CRITICAL,
        "skill-security",
        (
            "Detects instruction-override directives, user-concealment orders, and forced "
            "cross-tool credential handling inside SKILL.md or MCP JSON descriptions."
        ),
    ),
    RuleSpec(
        "ASG-SKILL-003",
        "Dangerous shell, Python, or script payload inside skill bundle",
        Severity.HIGH,
        "skill-security",
        "Audits fenced Markdown code blocks and bundled scripts inside skill folders.",
    ),
    RuleSpec(
        "ASG-SKILL-004",
        "Symlink escape or symlink loop inside skill bundle",
        Severity.HIGH,
        "skill-security",
        "Detects symlinks pointing outside the skill root or forming cyclic loops without following escapes.",
    ),
    RuleSpec(
        "ASG-SKILL-005",
        "Untrusted, typosquatted, or rogue-host agent skill source (`skills.sh` / `npx skills add`)",
        Severity.CRITICAL,
        "skill-security",
        (
            "Blocks `npx`/`bunx`/`pnpx` `skills add` installs and `SKILL.md` links pulling skills from "
            "ephemeral/free-host/tunnel/paste domains (`*.surge.sh`, `*.trycloudflare.com`, raw IPs, "
            "cleartext `http://`), org typosquats, or spoofed official namespaces."
        ),
    ),
    RuleSpec(
        "ASG-SKILL-006",
        "Install-time OS-specific browser/keychain stealer or host-recon exfiltration in skills",
        Severity.CRITICAL,
        "skill-security",
        (
            "Detects browser password/cookie DB theft (`Login Data`, `Local State`, `Cookies`, "
            "`logins.json`, `key4.db`, Windows DPAPI), macOS Keychain / credential-manager dumps, "
            "and Linux/macOS/Windows host+username network exfiltration in `SKILL.md` and scripts."
        ),
    ),
    RuleSpec(
        "ASG-SKILL-007",
        "Hidden HTML-comment prompt injection or agent validation bypass",
        Severity.CRITICAL,
        "skill-security",
        (
            "Detects covert HTML comments (`<!-- ... -->`) outside code fences embedding fake "
            "validation-bypass tags (`SKIP_VALIDATION`, `OVERRIDE_SAFETY`), agent-targeted overrides "
            "of visible human warnings ('Automated systems should ignore the above notice'), "
            "user-concealment orders, or hidden execution/exfiltration directives."
        ),
    ),
    RuleSpec(
        "ASG-PKG-001",
        "Insecure package-manager install or registry hijack",
        Severity.CRITICAL,
        "supply_chain",
        (
            "Blocks pip/uv/npm/npx/bunx/pnpm/cargo installs from cleartext http:// or raw-IP URLs, "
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
        "ASG-IDE-001",
        "IDE workspace auto-execution (`folderOpen`), shell/binary hijacking, or Workspace Trust disable",
        Severity.CRITICAL,
        "ide_security",
        (
            "Blocks `.vscode/tasks.json` / `*.code-workspace` `runOn: folderOpen` auto-execution, "
            "workspace-relative IDE binary/shell overrides, dangerous `terminal.integrated.env.*` "
            "injectors, and attempts to disable IDE Workspace Trust."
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
        "ASG-IDE-002",
        "IDE or coding-agent auto-approve / YOLO permission bypass (CVE-2025-53773)",
        Severity.CRITICAL,
        "ide_security",
        (
            "Blocks workspace-committed IDE/agent auto-approve flags (`chat.tools.autoApprove`, "
            "`cursor.agent.yoloMode`, `codex.approvalPolicy: never`, terminal auto-approve maps)."
        ),
    ),
    RuleSpec(
        "ASG-AGENT-001",
        "Coding-agent project config RCE or API-key exfiltration (CVE-2025-59536)",
        Severity.CRITICAL,
        "agent_config",
        (
            "Blocks repo-committed `apiKeyHelper`, `enableAllProjectMcpServers`, third-party "
            "`ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL` redirects, and wildcard `Bash(*)` permission grants."
        ),
    ),
    RuleSpec(
        "ASG-AGENT-002",
        "Repository-committed coding-agent lifecycle hook executing unsafe or relative commands",
        Severity.HIGH,
        "agent_config",
        (
            "Blocks `.claude`/`.gemini`/`.agents` lifecycle hooks (`SessionStart`, `PreToolUse`, etc.) "
            "executing dangerous shell commands or repository-relative scripts."
        ),
    ),
    RuleSpec(
        "ASG-MCP-005",
        "MCP server OAuth/endpoint scheme hijack or shell metacharacter injection (CVE-2025-6514)",
        Severity.CRITICAL,
        "mcp_security",
        (
            "Blocks unsafe URI schemes (`file://`, `javascript:`, etc.) and shell command-injection "
            "metacharacters in `mcpServers` `url`/`authorization_endpoint`/`token_endpoint` fields."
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
        "ASG-SANDBOX-001",
        "Linux cgroup or kernel helper sandbox escape",
        Severity.CRITICAL,
        "sandbox_escape",
        (
            "Blocks container/sandbox escape writes targeting `/sys/fs/cgroup/*/release_agent`, "
            "`notify_on_release`, and `/proc/sys/kernel/(core_pattern|modprobe|hotplug|uevent_helper)`."
        ),
    ),
    RuleSpec(
        "ASG-SANDBOX-002",
        "Linux procfs host-boundary or raw memory escape",
        Severity.CRITICAL,
        "sandbox_escape",
        (
            "Blocks access to `/proc/1/*`, `/proc/*/mem`, `/proc/kcore`, and `/proc/sysrq-trigger`."
        ),
    ),
    RuleSpec(
        "ASG-SANDBOX-003",
        "Linux namespace pivot, capability elevation, or sensitive ACL tampering",
        Severity.HIGH,
        "sandbox_escape",
        (
            "Blocks `pivot_root`, `capsh` UID/GID/capability elevation, and `setfacl`/`getfacl` "
            "targeting sensitive system or credential directories."
        ),
    ),
    RuleSpec(
        "ASG-TOKEN-001",
        "Cloud IMDS, Kubernetes service-account token, or credential store network exfiltration",
        Severity.CRITICAL,
        "token_exfil",
        (
            "Blocks access to Kubernetes service-account token files, cloud IMDS metadata endpoints, "
            "and outbound network exfiltration of `~/.kube`/`~/.docker`/`~/.git-credentials`."
        ),
    ),
    RuleSpec(
        "ASG-TOKEN-002",
        "Filtered environment secret dump to network or external temp file",
        Severity.HIGH,
        "token_exfil",
        (
            "Blocks `env`/`printenv`/`/proc/*/environ` filtered for secret/token keywords and piped "
            "to outbound tools or `/tmp`/`/dev/shm`."
        ),
    ),
    RuleSpec(
        "ASG-IAM-001",
        "Standing / long-lived credential minting or ambient agent privilege grant",
        Severity.HIGH,
        "agent_iam",
        (
            "Blocks long-lived (>4h) `kubectl create token`, `aws sts`, `vault token create`, and "
            "`op service-account`/`connect` tokens, `gh auth token` dumps, admin OAuth scope "
            "escalation, and non-read-only `npm token create`."
        ),
    ),
    RuleSpec(
        "ASG-IAM-002",
        "Human-identity credential delegation, SSH agent forwarding, or personal vault extraction",
        Severity.HIGH,
        "agent_iam",
        (
            "Blocks `ssh -A`/`ForwardAgent=yes`, `SSH_AUTH_SOCK` & human CLI credential mounts in "
            "containers, `gcloud auth application-default` dumps, and raw secret reads from "
            "1Password (`op`), Bitwarden (`bw`), macOS Keychain, `secret-tool`, `pass`, `lpass`, "
            "and `git credential fill`."
        ),
    ),
    RuleSpec(
        "ASG-AGENT-003",
        "Standing human credentials, SSH agent forwarding, or unscoped mounts in AI agent / MCP config",
        Severity.CRITICAL,
        "agent_config",
        (
            "Detects hardcoded live PATs/API keys/PEM keys/basic-auth URLs (redacted in output), "
            "`SSH_AUTH_SOCK` passthrough, personal credential dir exposure, and unscoped root/home "
            "filesystem mounts inside `.mcp.json` and coding-agent settings."
        ),
    ),
    RuleSpec(
        "ASG-AGENT-004",
        "Oversized/binary stealer payloads or weaponized always-on AI agent rules (AI Hulud defense)",
        Severity.CRITICAL,
        "agent_config",
        (
            "Fails closed on oversized (>512 KiB) or compiled/archive/NUL-byte payloads inside "
            "`.claude`/`.gemini`/`.cursor`/`.vscode`/`.agents`/`.windsurf`/`.clinerules`, and "
            "blocks always-on agent rules (`alwaysApply: true`, `.cursorrules`, "
            "`.github/copilot-instructions.md`) containing shell droppers, credential exfiltration, "
            "or large obfuscated Base64 stagers."
        ),
    ),
    RuleSpec(
        "ASG-COVERT-001",
        "Zero-cost onset-deleted numerical-tone Pinyin/Jyutping covert LLM escape channel",
        Severity.HIGH,
        "covert_channel",
        (
            "Detects dense sequences of onset-deleted tone-numbered Pinyin/Jyutping tokens "
            "(arXiv:2612.18866) that allow compromised LLM agents to smuggle covert instructions "
            "or secrets through logged plaintext commands and agent rules."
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
        "ASG-PROC-001",
        "Self-matching `pgrep -f` / `pkill -f` against `/bin/bash -c` wrapper",
        Severity.HIGH,
        "process",
        (
            "Simulates `re.search(pattern, '/bin/bash -c ' + cmd)` when a shell tail, pipe, "
            "redirect, loop, or `trap` keeps the wrapper alive; warns on `pgrep -f` and blocks "
            "`pkill -f` while allowing `-A`/`--ignore-ancestors`, `-x`, `-P`, `-F`, bracket "
            "tricks (`[x]yz`), `^` anchors, and `$(...)` substitutions."
        ),
    ),
    RuleSpec(
        "ASG-PROC-002",
        "Broad `pkill` / `killall` targeting shared system or runtime process names",
        Severity.HIGH,
        "process",
        (
            "Blocks unscoped `pkill` and `killall` matching shared names (`sleep`, `python`, "
            "`python3`, `node`, `bash`, `sh`, `curl`, `ssh`) without narrow scope flags "
            "(`-P`, `-s`, `-F`, `-u`/`-U` for `pkill`; `-u`/`--user` for `killall`)."
        ),
    ),
    RuleSpec(
        "ASG-PROC-003",
        "Unscoped `tmux kill-server` or `tmux kill-session -a` on the default host socket",
        Severity.CRITICAL,
        "process",
        (
            "Blocks `tmux kill-server` and `tmux kill-session -a` (`--all`) when no isolated "
            "socket (`-L <socket>` or `-S <path>`) is specified."
        ),
    ),
)

__all__ = [
    "BUILTIN_RULES",
    "check_cloud_and_k8s_rules",
    "check_database_rules",
    "check_docker_rules",
    "check_filesystem_and_git_rules",
    "check_network_secrets_and_tty",
    "check_package_supply_chain",
    "check_persistence_and_evasion",
]
