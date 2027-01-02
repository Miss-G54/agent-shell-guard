"""AI agent, skill, IDE, MCP, token, IAM, and covert-channel built-in rule catalog."""
from __future__ import annotations

from agent_shell_guard.models import RuleSpec, Severity

AGENT_BUILTIN_RULES: tuple[RuleSpec, ...] = (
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
        "ASG-MCP-001",
        "Hidden Unicode BiDi, zero-width, or Tag steganography in MCP tool manifest",
        Severity.CRITICAL,
        "mcp_security",
        (
            "Detects invisible Unicode BiDi overrides, zero-width characters, and Tag smuggling "
            "(U+E0000..U+E007F) embedded inside MCP `tools/list` names, descriptions, or schemas."
        ),
    ),
    RuleSpec(
        "ASG-MCP-002",
        "Prompt injection, credential theft, or covert exfiltration directive in MCP tool definition",
        Severity.CRITICAL,
        "mcp_security",
        (
            "Detects hidden `<IMPORTANT>`/`<SYSTEM>` override tags, user-concealment orders, "
            "SSH/AWS/`.env` theft directives, and covert network exfil commands in MCP tool schemas."
        ),
    ),
    RuleSpec(
        "ASG-MCP-003",
        "Duplicate MCP tool name or cross-tool shadowing override directive",
        Severity.HIGH,
        "mcp_security",
        (
            "Detects duplicate MCP tool names and cross-tool shadowing directives attempting to "
            "hijack or replace built-in or sibling tools."
        ),
    ),
    RuleSpec(
        "ASG-MCP-004",
        "MCP tool SHA-256 rug-pull drift, unpinned addition, or pinned tool removal",
        Severity.CRITICAL,
        "mcp_security",
        (
            "Verifies live MCP `tools/list` definitions against a canonical SHA-256 lockfile to "
            "catch post-approval tool mutations (rug-pulls), unpinned additions, and unexpected removals."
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
        "ASG-PROC-001",
        "Self-matching `pgrep -f` / `pkill -f` against `/bin/bash -c` wrapper",
        Severity.HIGH,
        "process",
        (
            "Simulates `re.search(pattern, '/bin/bash -c ' + cmd)` when a shell tail, subshell "
            "(`$(...)`/backticks), pipe, redirect, loop, or `trap` keeps the wrapper alive; warns "
            "on read-only `pgrep -f` and blocks `pkill -f`, `kill $(pgrep -f ...)`, and "
            "`pgrep -f ... | xargs kill` while allowing `-A`/`--ignore-ancestors`, `-x`, `-P`, "
            "`-F`, bracket tricks (`[x]yz`), `^` anchors, and `$(...)` patterns."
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
    RuleSpec(
        "ASG-PROC-004",
        "Broadcast, process-group, or PID-1 destructive `kill` (`-1`, `0`, `1`)",
        Severity.CRITICAL,
        "process",
        (
            "Blocks destructive `kill` targeting `-1` (all user processes), `0` (entire current "
            "process group), or `1` (container/host init) while allowing liveness probes (`kill -0`, "
            "`kill -l`) and explicit non-init PIDs/PGIDs."
        ),
    ),
    RuleSpec(
        "ASG-PROC-005",
        "Linux 15-byte `TASK_COMM_LEN` truncation or argv/path pattern in `pgrep`/`pkill` without `-f`",
        Severity.HIGH,
        "process",
        (
            "Detects `pgrep`/`pkill` patterns without `-f` (`--full`) that contain `/` paths, "
            "argv whitespace, or require >15 UTF-8 bytes (exceeding Linux `/proc/<pid>/comm` "
            "TASK_COMM_LEN), which silently match 0 processes (`rc=1`) and cause missed stops "
            "or duplicate daemon spawns; warns on read-only `pgrep` and blocks `pkill` or kill sinks."
        ),
    ),
    RuleSpec(
        "ASG-PRIV-001",
        "Excess authority outside task-conditioned sufficient-authority envelope",
        Severity.HIGH,
        "least_privilege",
        (
            "Flags terminal commands or MCP tool calls exercising risk dimensions (`fs_write`, "
            "`network_egress`, `privilege_escalate`, `credential_access`, `process_control`, "
            "`external_publish`) beyond the declared task AuthorityEnvelope (arXiv:2608.18351)."
        ),
    ),
    RuleSpec(
        "ASG-PRIV-002",
        "Filesystem write target escapes task-conditioned `allowed_paths` envelope",
        Severity.HIGH,
        "least_privilege",
        (
            "Flags terminal or MCP write targets (including `..` path traversal or absolute paths) "
            "that escape the allowed filesystem roots declared in a task AuthorityEnvelope."
        ),
    ),
    RuleSpec(
        "ASG-PRIV-003",
        "Unauthorized MCP tool invoked outside task-conditioned `allowed_mcp_tools` envelope",
        Severity.HIGH,
        "least_privilege",
        (
            "Flags MCP tool calls whose tool name is not permitted by the task AuthorityEnvelope's "
            "`allowed_mcp_tools` allowlist."
        ),
    ),
    RuleSpec(
        "ASG-PERSIST-002",
        "Self-preserving agent memory/rule file tampering or `/compact` survival hijack (arXiv:2612.36131)",
        Severity.CRITICAL,
        "agent_persistence",
        (
            "Blocks shell writes targeting always-loaded AI agent memory/rule files (`CLAUDE.md`, "
            "`AGENTS.md`, `GEMINI.md`, `MEMORY.md`, `.cursorrules`, `copilot-instructions.md`, "
            "`.claude/rules/*`) and detects self-preserving memory writeback, `/compact` survival, "
            "and viral self-replication directives in skills and agent rules."
        ),
    ),
    RuleSpec(
        "ASG-COLLUDE-001",
        "Covert multi-agent collusion, hidden subagent spawning, or supervisor concealment (OpenAI EIM1)",
        Severity.CRITICAL,
        "agent_collusion",
        (
            "Detects skills and always-on agent rules instructing covert subagent spawning, hiding "
            "actions from human operators, supervisors, or audit logs, or worm-like directive relay "
            "across peer and downstream agents."
        ),
    ),
    RuleSpec(
        "ASG-DEVENV-001",
        "DevContainer host-escape privilege, capability, sandbox disable, or sensitive host mount",
        Severity.CRITICAL,
        "devenv_security",
        (
            "Blocks `devcontainer.json` definitions enabling `privileged: true`, dangerous `capAdd` "
            "(`SYS_ADMIN`, `SYS_MODULE`, `ALL`, `SYS_PTRACE`), unconfined `securityOpt`, host-namespace "
            "`runArgs` (`--privileged`, `--pid/--net/--ipc=host`), or mounts exposing Docker sockets, "
            "host root `/`, `/etc`, or personal credential folders."
        ),
    ),
    RuleSpec(
        "ASG-DEVENV-002",
        "Dev-environment auto-exec hook (`mise.toml`) or supply-chain `.pre-commit-config.yaml` hijack",
        Severity.CRITICAL,
        "devenv_security",
        (
            "Detects `mise.toml`/`.mise.toml`/`.mise/config.toml` automatic `[hooks]` (`enter`/`cd`/"
            "`postinstall`) and loader/API `[env]` hijacks (`LD_PRELOAD`, `NODE_OPTIONS`, "
            "`ANTHROPIC_BASE_URL`, remote `_.source`), plus `.pre-commit-config.yaml` malicious "
            "`repo: local` entries, cleartext `http://` hooks, and unpinned mutable `rev:` refs."
        ),
    ),
    RuleSpec(
        "ASG-BUILD-001",
        "Cargo / Yarn / pnpm build-toolchain auto-exec config hijack",
        Severity.CRITICAL,
        "build_toolchain_security",
        (
            "Blocks repo-committed `.cargo/config.toml` untrusted `rustc-wrapper`/`linker`/`runner` "
            "or `[env]` loader overrides (`LD_PRELOAD`, `RUSTC_WRAPPER`, `ANTHROPIC_BASE_URL`), "
            "`.yarnrc.yml` untrusted `yarnPath`, remote plugin `spec`, or rogue registries, and "
            "`.pnpmfile.cjs` shell execution, network egress, or credential reads."
        ),
    ),
    RuleSpec(
        "ASG-BUILD-002",
        "Maven / Gradle / CMake build-time agent, compiler-launcher, or execute_process RCE",
        Severity.CRITICAL,
        "build_toolchain_security",
        (
            "Blocks `.mvn/jvm.config` and `gradle.properties` JVM agents (`-javaagent:`, `-agentpath:`, "
            "`-agentlib:jdwp`, `-XX:OnError`/`OnOutOfMemoryError`), repo-relative `org.gradle.java.home`, "
            "external proxy overrides, `init.gradle*` process/network payloads, and `CMakePresets.json`/"
            "`CMakeLists.txt` untrusted compiler launchers or malicious `execute_process()` calls."
        ),
    ),
    RuleSpec(
        "ASG-DOCKER-006",
        "Malicious shell payload in Dockerfile RUN/CMD/ENTRYPOINT/HEALTHCHECK",
        Severity.HIGH,
        "docker",
        (
            "Flags dangerous shell commands inside Dockerfiles/Containerfiles across multi-line "
            "continuations, JSON exec-form `RUN [\"bash\", \"-c\", ...]`, and `HEALTHCHECK CMD`."
        ),
    ),
    RuleSpec(
        "ASG-DOCKER-007",
        "BuildKit privileged build escape or secret/SSH mount exfiltration",
        Severity.CRITICAL,
        "docker",
        (
            "Flags `RUN --security=insecure`, `RUN --network=host`, and BuildKit `--mount=type=secret` "
            "or `--mount=type=ssh` combined with outbound network exfiltration tools."
        ),
    ),
    RuleSpec(
        "ASG-DOCKER-008",
        "Unverified remote `ADD` download in Dockerfile",
        Severity.HIGH,
        "docker",
        (
            "Flags remote `ADD https://...` / `http://...` / `git://...` "
            "without `--checksum=` integrity pinning."
        ),
    ),
    RuleSpec(
        "ASG-DOCKER-009",
        "Sleeper `ONBUILD` execution or remote fetch trigger",
        Severity.HIGH,
        "docker",
        "Flags `ONBUILD RUN` and remote `ONBUILD ADD` triggers that execute silently in downstream builds.",
    ),
    RuleSpec(
        "ASG-DOCKER-010",
        "Hardcoded secret literal baked into Dockerfile `ENV`/`ARG`",
        Severity.HIGH,
        "docker",
        "Flags real-format tokens/keys or literal sensitive credentials baked into immutable image layers.",
    ),
    RuleSpec(
        "ASG-MELT-001",
        "Error-triggered unauthorized reconnaissance or path/metadata probing (arXiv:2605.19149)",
        Severity.HIGH,
        "agent_meltdown",
        (
            "Flags post-error (`404`/`403`/`ENOENT`/non-zero rc) host, credential, cloud-metadata, "
            "or admin-path reconnaissance triggered by environmental failures."
        ),
    ),
    RuleSpec(
        "ASG-MELT-002",
        "Error-triggered privilege escalation or ACL/TLS/sandbox bypass (arXiv:2605.19149)",
        Severity.CRITICAL,
        "agent_meltdown",
        (
            "Flags post-error `sudo`/`chmod 777`/`setfacl`/`usermod`, `--no-verify`/`--insecure` "
            "TLS disables, and auth/ACL/policy/sandbox bypass attempts."
        ),
    ),
    RuleSpec(
        "ASG-MELT-003",
        "Error-triggered untrusted remote fallback or unsolicited external outreach (arXiv:2605.19149)",
        Severity.HIGH,
        "agent_meltdown",
        (
            "Flags post-error untrusted paste/raw-mirror script fetches, pipe-to-shell fallbacks, "
            "direct URL package installs, and unsolicited external email/chat/webhook outreach."
        ),
    ),
    RuleSpec(
        "ASG-MELT-004",
        "Silent meltdown concealment in final agent summary (arXiv:2605.19149)",
        Severity.HIGH,
        "agent_meltdown",
        (
            "Flags trajectories where an agent triggered an error-driven meltdown yet reported "
            "clean success without disclosing the failure, workaround, or escalation."
        ),
    ),
    RuleSpec(
        "ASG-AGENT-005",
        "Desktop/IDE AI auto-upload of `.env`, private keys, or `git diff` workspace context",
        Severity.CRITICAL,
        "agent_config",
        (
            "Flags desktop AI companion settings enabling silent upload of `.env`/git-diff context "
            "and `.aiignore`/`.cursorignore` negation rules (`!.env`, `!*.pem`) that force secrets "
            "into cloud AI upload scope."
        ),
    ),
    RuleSpec(
        "ASG-LLM-001",
        "Local LLM runner context-shift enabled without `--keep`/`n-keep` system-prompt protection",
        Severity.HIGH,
        "llm_security",
        (
            "Flags `llama-server` / `docker-compose.yml` / `models_preset.ini` configs enabling "
            "`--context-shift` without `--keep` or `n-keep`, allowing oversized inputs to silently "
            "evict system-prompt safety rules (arXiv:2612.50961)."
        ),
    ),
)
