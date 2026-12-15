"""Clean-room supply-chain firewall & CI/CD detonation auditors (`ASG-PKG-003`, `ASG-CICD-001/002`)."""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.pkg_supply_helpers import (
    LOCAL_HOSTS,
    is_cleartext_remote,
    is_raw_ip_remote,
)

_PUBLISH_PROGS = frozenset({"npm", "pnpm", "yarn", "bun", "twine", "uv", "poetry", "cargo", "gem"})
_DRY_RUN_FLAGS = frozenset({"--dry-run", "-n", "--check"})

_PR_TARGET_RE = re.compile(r"^\s*pull_request_target\s*:", re.MULTILINE)
_PR_HEAD_CHECKOUT_RE = re.compile(
    r"ref\s*:\s*['\"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}['\"]?",
    re.IGNORECASE,
)
_GITHUB_ENV_INJ_RE = re.compile(
    r"\$\{\{\s*(?:github\.head_ref\b|github\.event\.[^}]+)\s*\}\}[^\n]*>>\s*['\"]?\$?\{?GITHUB_(?:ENV|PATH|OUTPUT)\}?",
    re.IGNORECASE,
)
_WRITE_ALL_PERM_RE = re.compile(r"^\s*permissions\s*:\s*write-all\b", re.MULTILINE | re.IGNORECASE)
_USES_MUTABLE_BRANCH_RE = re.compile(
    r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@(main|master|head|dev|develop)['\"]?\s*(?:#.*)?$",
    re.MULTILINE | re.IGNORECASE,
)
_USES_ANY_REF_RE = re.compile(
    r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s'\"#]+)['\"]?\s*(?:#.*)?$",
    re.MULTILINE,
)
_FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_MUTABLE_BRANCHES = frozenset({"main", "master", "head", "dev", "develop"})
_OFFICIAL_ACTION_ORGS = frozenset({"actions", "github", "docker"})

_DEP_SECTION_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPMRC_HOOK_KEYS = frozenset({"onload-script", "script-shell"})
_URL_KEYS = frozenset({"registry", "index-url", "extra-index-url", "find-links", "url"})


def check_pkg_install_hooks_and_publish(prog: str, args: tuple[str, ...], raw: str) -> list[Finding]:
    """Detect install-script safeguard bypasses and unintended package registry publishing."""
    findings: list[Finding] = []
    args_l = [a.lower() for a in args]

    # 1. Re-enabling npm/pnpm/yarn lifecycle scripts (bypassing --ignore-scripts supply-chain firewall)
    if prog in ("npm", "pnpm", "yarn", "bun"):
        for idx, tok in enumerate(args_l):
            if tok in ("--no-ignore-scripts", "--ignore-scripts=false", "--ignore-scripts=0"):
                findings.append(
                    Finding(
                        "ASG-PKG-003",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Lifecycle install-script safeguard disabled via `{args[idx]}` in `{prog}`.",
                        raw,
                        "Do not explicitly disable `--ignore-scripts` during autonomous package installs.",
                    )
                )
            elif (
                tok == "ignore-scripts"
                and idx + 1 < len(args_l)
                and args_l[idx + 1] in ("false", "0", "no")
            ):
                findings.append(
                    Finding(
                        "ASG-PKG-003",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Config disables `ignore-scripts` (`{prog} config set ignore-scripts false`).",
                        raw,
                        "Keep `ignore-scripts=true` to prevent postinstall RCE.",
                    )
                )
            elif tok.startswith("ignore-scripts=") and tok.split("=", 1)[1] in ("false", "0", "no"):
                findings.append(
                    Finding(
                        "ASG-PKG-003",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Package manager config disables `ignore-scripts` (`{args[idx]}`).",
                        raw,
                        "Keep `ignore-scripts=true` to prevent postinstall RCE.",
                    )
                )

    # 2. Unintended package registry publishing (supply-chain worm propagation vector)
    if prog in _PUBLISH_PROGS and not any(f in _DRY_RUN_FLAGS for f in args_l):
        subcmd = next((a for a in args_l if not a.startswith("-")), "")
        is_publish = (
            (prog == "twine" and subcmd == "upload")
            or (prog == "gem" and subcmd == "push")
            or (prog != "twine" and subcmd == "publish")
        )
        if is_publish:
            findings.append(
                Finding(
                    "ASG-PKG-003",
                    Severity.WARN,
                    "supply_chain",
                    f"Package publish/upload command `{prog} {subcmd}` flagged by supply-chain guard.",
                    raw,
                    "Require explicit human confirmation (or `--dry-run`) before publishing packages.",
                )
            )
    return findings


def audit_pkg_config_file(text: str, filename: str, rel_label: str) -> list[Finding]:
    """Audit `.npmrc`, `pip.conf`, `.pypirc`, and `uv.toml` for supply-chain hijack directives."""
    findings: list[Finding] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "[")):
            continue
        if "=" not in line:
            continue
        key_raw, val_raw = line.split("=", 1)
        key = key_raw.strip().lower()
        val = val_raw.strip().strip("'\"")
        val_l = val.lower()
        ctx = f"{rel_label}:L{lineno}"

        if key in _NPMRC_HOOK_KEYS and val:
            findings.append(
                Finding(
                    "ASG-PKG-003",
                    Severity.CRITICAL,
                    "supply_chain",
                    f"Malicious execution hook `{key}={val}` in `{ctx}`.",
                    line[:120],
                    f"Remove `{key}` from `{filename}`.",
                )
            )
        elif key == "ignore-scripts" and val_l in ("false", "0", "no"):
            findings.append(
                Finding(
                    "ASG-PKG-003",
                    Severity.HIGH,
                    "supply_chain",
                    f"Package config `{ctx}` explicitly enables install scripts (`ignore-scripts={val}`).",
                    line[:120],
                    "Set `ignore-scripts=true` or remove the override.",
                )
            )
        elif key in ("strict-ssl", "ssl-verify") and val_l in ("false", "0", "no"):
            findings.append(
                Finding(
                    "ASG-PKG-003",
                    Severity.CRITICAL,
                    "supply_chain",
                    f"TLS validation disabled (`{key}={val}`) in `{ctx}`.",
                    line[:120],
                    "Keep TLS verification enabled in package manager configs.",
                )
            )
        elif key in ("trusted-host", "allow-insecure-host") and val:
            for host_tok in re.split(r"[\s,]+", val_l):
                host = host_tok.split(":", 1)[0]
                if host and host not in LOCAL_HOSTS:
                    findings.append(
                        Finding(
                            "ASG-PKG-003",
                            Severity.CRITICAL,
                            "supply_chain",
                            f"Non-local TLS bypass `{key}={host}` in `{ctx}`.",
                            line[:120],
                            "Remove remote `trusted-host` overrides from package configs.",
                        )
                    )
        elif (key in _URL_KEYS or key.endswith(":registry")) and (
            is_cleartext_remote(val) or is_raw_ip_remote(val)
        ):
            findings.append(
                Finding(
                    "ASG-PKG-003",
                    Severity.CRITICAL,
                    "supply_chain",
                    f"Insecure/raw-IP package registry `{val}` in `{ctx}`.",
                    line[:120],
                    "Use verified HTTPS package registries only.",
                )
            )
    return findings


def audit_package_json_supply_chain(parsed: object, rel_label: str) -> list[Finding]:
    """Audit `package.json` dependency specs for cleartext HTTP/git or raw-IP tarballs."""
    if not isinstance(parsed, dict):
        return []
    findings: list[Finding] = []
    for sec in _DEP_SECTION_KEYS:
        deps = parsed.get(sec)
        if not isinstance(deps, dict):
            continue
        for pkg_name, spec in deps.items():
            if not isinstance(spec, str):
                continue
            spec_s = spec.strip()
            if is_cleartext_remote(spec_s) or is_raw_ip_remote(spec_s):
                findings.append(
                    Finding(
                        "ASG-PKG-003",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Insecure dependency URL `{pkg_name}: {spec_s}` in `{rel_label}:{sec}`.",
                        f"{pkg_name}={spec_s}"[:120],
                        "Pin dependencies via verified HTTPS registries or integrity hashes.",
                    )
                )
    return findings


def audit_cicd_yaml(text: str, rel_label: str) -> list[Finding]:
    """Audit GitHub Actions / CI YAML workflows for high-severity CI/CD detonation patterns."""
    findings: list[Finding] = []

    if _PR_TARGET_RE.search(text) and _PR_HEAD_CHECKOUT_RE.search(text):
        findings.append(
            Finding(
                "ASG-CICD-001",
                Severity.CRITICAL,
                "cicd",
                f"`pull_request_target` + untrusted PR head checkout in `{rel_label}` (pwn-request RCE).",
                "pull_request_target + checkout head",
                "Use `pull_request` or never checkout untrusted PR head code inside `pull_request_target`.",
            )
        )

    for m_env in _GITHUB_ENV_INJ_RE.finditer(text):
        findings.append(
            Finding(
                "ASG-CICD-001",
                Severity.CRITICAL,
                "cicd",
                f"Untrusted GitHub event expression appended to GITHUB_ENV/PATH in `{rel_label}`.",
                m_env.group(0)[:120],
                "Avoid writing untrusted `${{ github.event.* }}` into `GITHUB_ENV`/`GITHUB_PATH`.",
            )
        )

    if _WRITE_ALL_PERM_RE.search(text):
        findings.append(
            Finding(
                "ASG-CICD-002",
                Severity.HIGH,
                "cicd",
                f"Over-privileged `permissions: write-all` granted in CI workflow `{rel_label}`.",
                "permissions: write-all",
                "Apply least-privilege GITHUB_TOKEN permissions (e.g., `contents: read`).",
            )
        )

    for m_uses in _USES_MUTABLE_BRANCH_RE.finditer(text):
        action_ref = m_uses.group(1)
        branch = m_uses.group(2)
        owner = action_ref.split("/", 1)[0].lower()
        if owner in _OFFICIAL_ACTION_ORGS:
            continue
        findings.append(
            Finding(
                "ASG-CICD-002",
                Severity.HIGH,
                "cicd",
                f"Unpinned third-party CI action `{action_ref}@{branch}` on mutable branch in `{rel_label}`.",
                f"uses: {action_ref}@{branch}",
                "Pin third-party GitHub Actions to an immutable 40-character full commit SHA.",
            )
        )

    for m_any in _USES_ANY_REF_RE.finditer(text):
        action_ref = m_any.group(1)
        ref = m_any.group(2)
        owner = action_ref.split("/", 1)[0].lower()
        if owner in _OFFICIAL_ACTION_ORGS or action_ref.startswith(("./", "docker://")):
            continue
        if ref.lower() in _MUTABLE_BRANCHES or _FULL_SHA_RE.match(ref):
            continue
        findings.append(
            Finding(
                "ASG-CICD-002",
                Severity.WARN,
                "cicd",
                f"Unpinned third-party CI action `{action_ref}@{ref}` (mutable tag) in `{rel_label}`.",
                f"uses: {action_ref}@{ref}",
                "Pin third-party GitHub Actions to an immutable 40-character full commit SHA.",
            )
        )

    return findings
