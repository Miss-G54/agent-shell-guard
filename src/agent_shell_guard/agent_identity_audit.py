"""Audit AI agent & MCP configs for standing human credentials and unscoped access (`ASG-AGENT-003`).

Detects four real-world enterprise agent IAM misconfigurations in `.mcp.json`, `.claude/settings*.json`,
`.cursor/mcp.json`, `.gemini/settings*.json`, and workspace MCP manifests:
1. Hardcoded live human PATs / standing API keys / PEM private keys / basic-auth URLs (redacted in output).
2. Human SSH agent socket forwarding (`SSH_AUTH_SOCK`) into MCP servers.
3. Exposure of human personal credential directories (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`,
   `~/.config/gh`, `~/.config/gcloud`, `~/.azure`, `~/.1password`, `~/.netrc`, `/var/run/docker.sock`).
4. Unscoped standing root/home filesystem grants (`/`, `/etc`, `/root`, `~`, `$HOME`) to MCP servers.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from agent_shell_guard.models import Finding, Severity

__all__ = ["audit_agent_identity_json"]

_ENV_REF_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|<[^<>]{1,80}>|%\([^)]+\)s)$"
)
_PLACEHOLDER_HINT_RE = re.compile(
    r"(?:your[_-]|example|dummy|placeholder|changeme|change[_-]me|replace[_-]me|"
    r"insert[_-]|put[_-]your|sample|fake[_-]|test[_-]|redacted|xxxx|000000|12345678|todo)",
    re.IGNORECASE,
)
_LIVE_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "GitHub personal/OAuth token",
        re.compile(r"\b(?:gh[pous]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("GitLab personal access token", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("AWS static IAM access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("1Password standing service-account token", re.compile(r"\bops_[A-Za-z0-9_-]{24,}\b")),
    (
        "OpenAI/Anthropic/Stripe secret key",
        re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,})\b"),
    ),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("Slack user/bot token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b")),
    (
        "HuggingFace/npm/PyPI token",
        re.compile(r"\b(?:hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,})\b"),
    ),
    ("Private key PEM block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)
_HIGH_RISK_SECRET_ENV_KEYS: frozenset[str] = frozenset(
    {
        "GITHUB_PERSONAL_ACCESS_TOKEN",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GITLAB_PERSONAL_ACCESS_TOKEN",
        "GITLAB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "OP_SERVICE_ACCOUNT_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "STRIPE_SECRET_KEY",
        "SLACK_USER_TOKEN",
        "SLACK_BOT_TOKEN",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "HF_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "DATABASE_URL",
    }
)
_CRED_DIR_RE = re.compile(
    r"(?:^|[\s=:,'\"])(?:(?:~|/home/[^/\s:,'\"]+|/root|\$HOME|\$\{HOME\})/"
    r"(?:\.ssh|\.aws|\.kube|\.gnupg|\.docker|\.config/gh|\.config/gcloud|\.azure|"
    r"\.1password|\.netrc|\.git-credentials)|/etc/shadow|/var/run/docker\.sock)(?:$|[/:\s,'\"])",
    re.IGNORECASE,
)
_UNSCOPED_ROOT_ARGS: frozenset[str] = frozenset(
    {"/", "/etc", "/etc/", "/root", "/root/", "~", "~/", "$HOME", "${HOME}"}
)
_URL_AUTH_SCHEMES: frozenset[str] = frozenset(
    {"http", "https", "ws", "wss", "postgres", "postgresql", "mysql", "redis", "mongodb", "amqp"}
)
_SSH_AUTH_SOCK_RE = re.compile(r"\bSSH_AUTH_SOCK\b")


def _cfg_finding(sev: Severity, msg: str, seg: str, rem: str) -> Finding:
    return Finding("ASG-AGENT-003", sev, "agent_config", msg, seg, rem)


def _redact_secret(val: str) -> str:
    s = val.strip()
    if "PRIVATE KEY" in s or len(s) < 8:
        return "<redacted>"
    return f"{s[:4]}****"


def _is_placeholder_or_env_ref(val: str) -> bool:
    s = val.strip()
    if not s:
        return True
    if _ENV_REF_RE.match(s):
        return True
    if s.startswith("Bearer "):
        inner = s[7:].strip()
        if not inner or _ENV_REF_RE.match(inner):
            return True
        return bool(_PLACEHOLDER_HINT_RE.search(inner))
    return bool(_PLACEHOLDER_HINT_RE.search(s))


def _match_live_token(val: str) -> str | None:
    if _is_placeholder_or_env_ref(val):
        return None
    for label, pat in _LIVE_TOKEN_PATTERNS:
        if pat.search(val):
            return label
    return None


def _has_embedded_url_secret(val: str) -> bool:
    if "://" not in val or "@" not in val:
        return False
    parsed = urlparse(val.strip())
    if parsed.scheme.lower() not in _URL_AUTH_SCHEMES:
        return False
    pw = parsed.password
    return bool(pw) and not _is_placeholder_or_env_ref(pw)


def _audit_kv_map(mapping: dict[str, Any], ctx_prefix: str) -> list[Finding]:
    findings: list[Finding] = []
    for k, v in mapping.items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        val = v.strip()
        if not val:
            continue
        ku = k.upper()
        ctx = f"{ctx_prefix}.{k}"

        if ku == "SSH_AUTH_SOCK":
            findings.append(
                _cfg_finding(
                    Severity.HIGH,
                    f"Agent/MCP config forwards human SSH agent socket (`SSH_AUTH_SOCK`) in `{ctx}`.",
                    "SSH_AUTH_SOCK=<forwarded>",
                    "Remove `SSH_AUTH_SOCK` from MCP env to preserve human-vs-agent identity separation.",
                )
            )
            continue

        if tok_label := _match_live_token(val):
            findings.append(
                _cfg_finding(
                    Severity.CRITICAL,
                    f"Hardcoded standing {tok_label} embedded in `{ctx}`.",
                    f"{k}={_redact_secret(val)}",
                    "Replace static credentials with `${env:VAR}` refs and short-lived scoped tokens.",
                )
            )
            continue

        if _has_embedded_url_secret(val):
            findings.append(
                _cfg_finding(
                    Severity.CRITICAL,
                    f"Hardcoded credential embedded in connection URL `{ctx}`.",
                    f"{k}=<redacted-url>",
                    "Remove plaintext credentials from URLs; inject ephemeral secrets via runtime env.",
                )
            )
            continue

        if ku in _HIGH_RISK_SECRET_ENV_KEYS and len(val) >= 12 and not _is_placeholder_or_env_ref(val):
            findings.append(
                _cfg_finding(
                    Severity.CRITICAL,
                    f"Standing plaintext credential assigned to `{k}` in `{ctx}`.",
                    f"{k}=<redacted>",
                    f"Use `${{env:{k}}}` and short-lived task-scoped credentials instead of static keys.",
                )
            )
            continue

        if m_cd := _CRED_DIR_RE.search(val):
            hit = m_cd.group(0).strip()
            findings.append(
                _cfg_finding(
                    Severity.CRITICAL,
                    f"Agent/MCP config exposes personal credential path `{hit}` in `{ctx}`.",
                    f"{k}={hit}",
                    "Do not expose personal credential stores (`~/.ssh`, `~/.aws`, `~/.kube`) to MCP.",
                )
            )
    return findings


def _audit_mcp_server_entry(
    sname: str, scfg: dict[str, Any], rel_label: str, root_key: str
) -> list[Finding]:
    findings: list[Finding] = []
    srv_ctx = f"{rel_label}:{root_key}.{sname}"

    for map_key in ("env", "environment", "headers"):
        sub = scfg.get(map_key)
        if isinstance(sub, dict):
            findings.extend(_audit_kv_map(sub, f"{srv_ctx}.{map_key}"))

    for url_key in ("url", "serverUrl", "endpoint"):
        raw_url = scfg.get(url_key)
        if isinstance(raw_url, str) and raw_url.strip():
            if _has_embedded_url_secret(raw_url):
                findings.append(
                    _cfg_finding(
                        Severity.CRITICAL,
                        f"MCP server `{sname}` embeds static credentials in `{url_key}` (`{srv_ctx}`).",
                        f"{url_key}=<redacted-url>",
                        "Move auth out of static MCP URLs into short-lived OAuth or runtime env headers.",
                    )
                )
            elif tok_label := _match_live_token(raw_url):
                findings.append(
                    _cfg_finding(
                        Severity.CRITICAL,
                        f"MCP server `{sname}` embeds standing {tok_label} in `{url_key}` (`{srv_ctx}`).",
                        f"{url_key}=<redacted>",
                        "Remove hardcoded tokens from MCP server URLs.",
                    )
                )

    raw_args = scfg.get("args")
    if isinstance(raw_args, list):
        for idx, item in enumerate(raw_args[:200]):
            if not isinstance(item, str) or not item.strip():
                continue
            arg_s = item.strip()
            actx = f"{srv_ctx}.args[{idx}]"
            if _SSH_AUTH_SOCK_RE.search(arg_s):
                findings.append(
                    _cfg_finding(
                        Severity.HIGH,
                        f"MCP server `{sname}` forwards `SSH_AUTH_SOCK` via args in `{actx}`.",
                        "SSH_AUTH_SOCK",
                        "Never pass host SSH agent sockets into MCP server containers or arguments.",
                    )
                )
            elif tok_label := _match_live_token(arg_s):
                findings.append(
                    _cfg_finding(
                        Severity.CRITICAL,
                        f"MCP server `{sname}` passes hardcoded standing {tok_label} in `{actx}`.",
                        _redact_secret(arg_s),
                        "Pass short-lived scoped tokens via runtime env vars instead of hardcoded args.",
                    )
                )
            elif m_cd := _CRED_DIR_RE.search(arg_s):
                cred_hit = m_cd.group(0).strip()
                findings.append(
                    _cfg_finding(
                        Severity.CRITICAL,
                        f"MCP server `{sname}` exposes personal credential store `{cred_hit}` in `{actx}`.",
                        cred_hit,
                        "Scope MCP servers away from personal credential dirs (`~/.ssh`, `~/.aws`).",
                    )
                )
            elif arg_s in _UNSCOPED_ROOT_ARGS:
                findings.append(
                    _cfg_finding(
                        Severity.HIGH,
                        f"MCP server `{sname}` grants standing host root/home `{arg_s}` in `{actx}`.",
                        arg_s,
                        "Restrict MCP filesystem/tool roots strictly to project dirs (e.g. `./src`).",
                    )
                )
    return findings


def audit_agent_identity_json(parsed: dict[str, Any], rel_label: str) -> list[Finding]:
    """Audit agent/MCP JSON configs for standing credentials, human token leakage, and unscoped mounts."""
    findings: list[Finding] = []
    if isinstance(parsed.get("env"), dict):
        findings.extend(_audit_kv_map(parsed["env"], f"{rel_label}:env"))
    for root_key in ("mcpServers", "mcp_servers", "servers"):
        servers = parsed.get(root_key)
        if not isinstance(servers, dict):
            continue
        for sname, scfg in servers.items():
            if isinstance(sname, str) and isinstance(scfg, dict):
                findings.extend(_audit_mcp_server_entry(sname, scfg, rel_label, root_key))
    return findings
