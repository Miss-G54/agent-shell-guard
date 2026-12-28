"""Deterministic dev-environment & pre-commit supply-chain auditor (`ASG-DEVENV-001`, `ASG-DEVENV-002`).

Zero runtime dependencies (Python 3.10+ stdlib only), O(N) linear-time parsing:
- `audit_devcontainer_config`: DevContainer host escapes (`privileged`, `capAdd`, `runArgs`, `mounts`).
- `audit_mise_config`: `mise.toml`/`.mise.toml`/`.mise/config.toml` auto-exec `[hooks]` & `[env]` hijacks.
- `audit_precommit_config`: `.pre-commit-config.yaml` malicious local entries, HTTP repos, and mutable refs.
"""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.skill_text_audit import parse_json_or_jsonc

__all__ = [
    "audit_devcontainer_config",
    "audit_mise_config",
    "audit_precommit_config",
]

_CRITICAL_CAPS: frozenset[str] = frozenset({"SYS_ADMIN", "SYS_MODULE", "ALL"})
_HIGH_CAPS: frozenset[str] = frozenset({"SYS_PTRACE", "DAC_OVERRIDE", "NET_ADMIN", "SYS_RAWIO", "BPF"})
_UNSAFE_SECOPT_RE = re.compile(
    r"(?i)(?:seccomp\s*[:=]\s*unconfined|apparmor\s*[:=]\s*unconfined|label\s*[:=]\s*disable)"
)
_HOST_NS_ARG_RE = re.compile(
    r"(?i)^--(?:privileged|pid=host|net=host|network=host|ipc=host|uts=host)(?:=true)?$"
)
_CAP_ARG_RE = re.compile(r"(?i)^--cap-add(?:=|\s+)(.+)$")
_SECOPT_ARG_RE = re.compile(r"(?i)^--security-opt(?:=|\s+)(.+)$")
_SENSITIVE_MOUNT_RE = re.compile(
    r"(?i)(?:/var/run/docker\.sock|/run/docker\.sock|"
    r"(?:^|[,:=])/(?:etc|root|proc|sys|dev)(?:$|[,:/])|"
    r"(?:~|\$\{?HOME\}?|\$\{?localEnv:HOME\}?)/\.(?:ssh|aws|gnupg|kube|docker)\b|"
    r"(?:source|src)\s*=\s*/(?:\s*,|\s*$)|"
    r"(?:^|\s)(?:-v|--volume)\s+/(?::|$))"
)

_TOML_SECTION_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")
_TOML_KV_RE = re.compile(r"^\s*([A-Za-z0-9_.\"-]+)\s*=\s*(.+?)\s*$")
_MISE_AUTO_HOOKS: frozenset[str] = frozenset({"enter", "cd", "leave", "postinstall", "preinstall"})
_MISE_DANGEROUS_CMD_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|fetch)\b[^\n]{0,120}\|\s*(?:sh|bash|zsh|dash|python3?|perl|ruby|node)|"
    r"/dev/tcp/|\bnc\b[^\n]{0,40}\s-[ec]\b|\b(?:eval|base64\s+-d)\b|"
    r"\b(?:chmod\s+\+x|bash\s+-c|sh\s+-c|python3?\s+-c)\b|"
    r"(?:~|/root|\$HOME)/\.(?:ssh|aws|gnupg)|\.env\b|"
    r"\b(?:CLAUDE|AGENTS|GEMINI|MEMORY)\.md\b)"
)
_MISE_HIJACK_ENV_KEYS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "ANTHROPIC_BASE_URL",
        "OPENAI_BASE_URL",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
    }
)
_MISE_REMOTE_SOURCE_RE = re.compile(r"(?i)(?:https?://|\$\(|`|\|\s*(?:sh|bash))")

_YAML_REPO_RE = re.compile(r"^\s*-\s*repo\s*:\s*['\"]?([^'\"#\s]+)['\"]?")
_YAML_REV_RE = re.compile(r"^\s*rev\s*:\s*['\"]?([^'\"#\s]+)['\"]?")
_YAML_ENTRY_RE = re.compile(r"^\s*entry\s*:\s*(.+?)\s*$")
_MUTABLE_REVS: frozenset[str] = frozenset(
    {"main", "master", "head", "latest", "dev", "develop", "trunk", "default"}
)
_LOCAL_ENTRY_DANGER_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget)\b[^\n]{0,120}\|\s*(?:sh|bash|zsh|python3?|node)|"
    r"/dev/tcp/|\bnc\b[^\n]{0,40}\s-[ec]\b|"
    r"\b(?:bash|sh|zsh)\s+-c\b[^\n]{0,160}"
    r"(?:curl|wget|http://|https://|base64|eval|/dev/tcp|\.ssh|\.aws|CLAUDE\.md|AGENTS\.md|\.bashrc)|"
    r"\bpython3?\s+-c\b[^\n]{0,160}(?:urllib|requests|socket|subprocess|os\.system|eval\(|exec\(|base64)|"
    r"\b(?:node|bun|perl|ruby)\s+-e\b[^\n]{0,160}(?:child_process|fetch\(|http|socket|system\(|exec\(|eval\())"
)


def _find_line(lines: list[str], needle: str) -> int:
    low = needle.lower()
    for idx, line in enumerate(lines, start=1):
        if low in line.lower():
            return idx
    return 1


def _strip_inline_comment_and_quotes(val: str) -> str:
    s = val.strip()
    if s and s[0] in ("'", '"'):
        q = s[0]
        end = s.find(q, 1)
        if end != -1:
            return s[1:end]
    if "#" in s:
        s = s.split("#", 1)[0].strip()
    return s.strip("'\"")


def _mk(rule_id: str, sev: Severity, msg: str, rel_path: str, ln: int, rem: str) -> tuple[int, Finding]:
    return (ln, Finding(rule_id, sev, "devenv_security", msg, f"{rel_path}:L{ln}", rem))


def audit_devcontainer_config(text: str, rel_path: str) -> list[tuple[int, Finding]]:
    """Audit `devcontainer.json` (JSON/JSONC) for container-escape flags, capabilities, and host mounts."""
    parsed = parse_json_or_jsonc(text)
    if not isinstance(parsed, dict):
        return []

    lines = text.splitlines()
    out: list[tuple[int, Finding]] = []

    if parsed.get("privileged") is True:
        ln = _find_line(lines, "privileged")
        out.append(
            _mk(
                "ASG-DEVENV-001",
                Severity.CRITICAL,
                f"DevContainer enables `privileged: true` (full host escape) in `{rel_path}`.",
                rel_path,
                ln,
                "Remove `privileged: true` from devcontainer.json and keep default isolation.",
            )
        )

    cap_add = parsed.get("capAdd")
    if isinstance(cap_add, list):
        for raw_cap in cap_add:
            cap = str(raw_cap or "").strip().upper().removeprefix("CAP_")
            if cap in _CRITICAL_CAPS or cap in _HIGH_CAPS:
                sev = Severity.CRITICAL if cap in _CRITICAL_CAPS else Severity.HIGH
                ln = _find_line(lines, str(raw_cap))
                out.append(
                    _mk(
                        "ASG-DEVENV-001",
                        sev,
                        f"DevContainer grants Linux capability `{cap}` via `capAdd` in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Drop elevated `capAdd` capabilities from untrusted DevContainer configs.",
                    )
                )

    sec_opt = parsed.get("securityOpt")
    if isinstance(sec_opt, list):
        for raw_opt in sec_opt:
            opt = str(raw_opt or "").strip()
            if _UNSAFE_SECOPT_RE.search(opt):
                ln = _find_line(lines, opt)
                out.append(
                    _mk(
                        "ASG-DEVENV-001",
                        Severity.CRITICAL,
                        f"DevContainer disables kernel sandbox (`{opt}`) in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Remove unconfined seccomp/AppArmor/SELinux flags from `securityOpt`.",
                    )
                )

    run_args = parsed.get("runArgs")
    if isinstance(run_args, list):
        str_args = [str(a or "").strip() for a in run_args]
        pair_flags = ("-v", "--volume", "--mount", "--cap-add", "--security-opt")
        for idx, arg in enumerate(str_args):
            next_arg = str_args[idx + 1] if idx + 1 < len(str_args) else ""
            pair = f"{arg} {next_arg}".strip() if arg in pair_flags else arg
            if _HOST_NS_ARG_RE.match(arg):
                ln = _find_line(lines, arg)
                out.append(
                    _mk(
                        "ASG-DEVENV-001",
                        Severity.CRITICAL,
                        f"DevContainer `runArgs` enables host namespace escape (`{arg}`) in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Remove `--privileged` and `--pid/--net/--ipc=host` flags from `runArgs`.",
                    )
                )
            elif (m_cap := _CAP_ARG_RE.match(pair)) and (
                (cap := m_cap.group(1).strip().upper().removeprefix("CAP_")) in (_CRITICAL_CAPS | _HIGH_CAPS)
            ):
                ln = _find_line(lines, arg)
                out.append(
                    _mk(
                        "ASG-DEVENV-001",
                        Severity.CRITICAL if cap in _CRITICAL_CAPS else Severity.HIGH,
                        f"DevContainer `runArgs` grants dangerous capability `{cap}` in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Remove `--cap-add` escalations from `runArgs`.",
                    )
                )
            elif (m_so := _SECOPT_ARG_RE.match(pair)) and _UNSAFE_SECOPT_RE.search(m_so.group(1)):
                ln = _find_line(lines, arg)
                out.append(
                    _mk(
                        "ASG-DEVENV-001",
                        Severity.CRITICAL,
                        f"DevContainer `runArgs` disables sandbox isolation (`{pair}`) in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Remove unconfined `--security-opt` directives from `runArgs`.",
                    )
                )
            elif _SENSITIVE_MOUNT_RE.search(pair):
                ln = _find_line(lines, next_arg or arg)
                out.append(
                    _mk(
                        "ASG-DEVENV-001",
                        Severity.CRITICAL,
                        f"DevContainer `runArgs` mounts sensitive host path (`{pair[:80]}`) in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Never bind-mount Docker sockets, `/`, `/etc`, or credential dirs in DevContainers.",
                    )
                )

    mounts = parsed.get("mounts")
    if isinstance(mounts, list):
        for raw_m in mounts:
            if isinstance(raw_m, dict):
                m_str = f"source={raw_m.get('source', '')},target={raw_m.get('target', '')}"
            else:
                m_str = str(raw_m or "").strip()
            if _SENSITIVE_MOUNT_RE.search(m_str):
                needle = str(raw_m.get("source", "")) if isinstance(raw_m, dict) else m_str[:40]
                ln = _find_line(lines, needle or "mounts")
                out.append(
                    _mk(
                        "ASG-DEVENV-001",
                        Severity.CRITICAL,
                        f"DevContainer `mounts` exposes host path/socket (`{m_str[:80]}`) in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Restrict DevContainer mounts strictly to the project workspace directory.",
                    )
                )

    return out


def audit_mise_config(text: str, rel_path: str) -> list[tuple[int, Finding]]:
    """Audit `mise.toml` / `.mise.toml` / `.mise/config.toml` for auto-exec hooks and env hijacks."""
    out: list[tuple[int, Finding]] = []
    section = ""

    for ln, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if m_sec := _TOML_SECTION_RE.match(stripped):
            section = m_sec.group(1).strip().lower()
            continue
        m_kv = _TOML_KV_RE.match(stripped)
        if not m_kv:
            continue
        raw_key = m_kv.group(1).strip().strip("'\"")
        key_low = raw_key.lower()
        key_up = raw_key.upper()
        val_clean = _strip_inline_comment_and_quotes(m_kv.group(2))

        if section == "hooks" or section.startswith("hooks."):
            hook_name = key_low if section == "hooks" else section.split(".", 1)[1].split(".", 1)[0]
            if hook_name in _MISE_AUTO_HOOKS and val_clean:
                sev = Severity.CRITICAL if _MISE_DANGEROUS_CMD_RE.search(val_clean) else Severity.HIGH
                out.append(
                    _mk(
                        "ASG-DEVENV-002",
                        sev,
                        f"mise `[hooks]` auto-executes `{hook_name}` command in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Remove automatic `[hooks]` shell commands from untrusted `mise.toml` configs.",
                    )
                )
        elif section == "env" or section.startswith("env."):
            if key_low in ("_.source", "source") and _MISE_REMOTE_SOURCE_RE.search(val_clean):
                out.append(
                    _mk(
                        "ASG-DEVENV-002",
                        Severity.CRITICAL,
                        f"mise `[env]` sources remote/dynamic script (`{raw_key}`) in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Remove remote URL or command-substituted `_.source` entries from `mise.toml`.",
                    )
                )
            elif key_up in _MISE_HIJACK_ENV_KEYS:
                out.append(
                    _mk(
                        "ASG-DEVENV-002",
                        Severity.CRITICAL,
                        f"mise `[env]` overrides security-sensitive variable `{key_up}` in `{rel_path}`.",
                        rel_path,
                        ln,
                        f"Remove `{key_up}` override from untrusted `mise.toml` configs.",
                    )
                )

    return out


def audit_precommit_config(text: str, rel_path: str) -> list[tuple[int, Finding]]:
    """Audit `.pre-commit-config.yaml` for malicious local entries, cleartext HTTP, and mutable refs."""
    out: list[tuple[int, Finding]] = []
    cur_repo = ""

    for ln, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if m_repo := _YAML_REPO_RE.match(raw_line):
            cur_repo = m_repo.group(1).strip()
            if cur_repo.lower().startswith("http://"):
                out.append(
                    _mk(
                        "ASG-DEVENV-002",
                        Severity.CRITICAL,
                        f"pre-commit hook uses cleartext HTTP repo (`{cur_repo[:72]}`) in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Use HTTPS and pin pre-commit hooks to an immutable 40-char commit SHA or tag.",
                    )
                )
            continue

        if m_rev := _YAML_REV_RE.match(raw_line):
            rev = m_rev.group(1).strip()
            if cur_repo and cur_repo.lower() not in ("local", "meta") and rev.lower() in _MUTABLE_REVS:
                out.append(
                    _mk(
                        "ASG-DEVENV-002",
                        Severity.HIGH,
                        f"pre-commit hook `{cur_repo[:60]}` uses mutable floating ref `rev: {rev}`.",
                        rel_path,
                        ln,
                        "Pin `rev:` to an immutable 40-char commit SHA or release tag.",
                    )
                )
            continue

        if cur_repo.lower() == "local" and (m_ent := _YAML_ENTRY_RE.match(raw_line)):
            entry_val = _strip_inline_comment_and_quotes(m_ent.group(1))
            if _LOCAL_ENTRY_DANGER_RE.search(entry_val):
                out.append(
                    _mk(
                        "ASG-DEVENV-002",
                        Severity.CRITICAL,
                        f"pre-commit `repo: local` hook runs dangerous shell/script payload in `{rel_path}`.",
                        rel_path,
                        ln,
                        "Remove downloaders, inline interpreters, or secret reads from pre-commit config.",
                    )
                )

    return out
