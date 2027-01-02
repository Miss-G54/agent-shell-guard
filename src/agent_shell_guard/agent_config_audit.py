"""Auditors for coding-agent config CVEs (CVE-2025-53773, CVE-2025-59536, CVE-2025-6514).

Checks repository-committed AI coding-agent configuration files:
- `ASG-IDE-002` (CVE-2025-53773): Auto-approve / YOLO flag tampering in VS Code, Copilot, Cursor,
  Claude Code, Gemini Code Assist, and `.code-workspace` settings.
- `ASG-AGENT-001` (CVE-2025-59536): Claude Code / agent project settings RCE & API token exfiltration
  (`apiKeyHelper`, `enableAllProjectMcpServers`, third-party `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL`,
  and wildcard `Bash(*)` permission grants).
- `ASG-AGENT-002`: Repo-committed agent lifecycle hooks (`SessionStart`, `PreToolUse`, etc.) executing
  dangerous or workspace-relative shell commands.
- `ASG-MCP-005` (CVE-2025-6514): Malicious `authorization_endpoint` / `url` schemes or shell
  metacharacters in `mcpServers` / `servers` entries.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from agent_shell_guard.agent_identity_audit import audit_agent_identity_json
from agent_shell_guard.desktop_ai_exfil_audit import audit_desktop_ai_exfil_json
from agent_shell_guard.models import Finding, GuardResult, Severity

__all__ = ["audit_agent_config_json"]

_AUTO_APPROVE_BOOL_KEYS: frozenset[str] = frozenset(
    {
        "chat.tools.autoapprove",
        "chat.tools.global.autoapprove",
        "github.copilot.chat.agent.autoapprove",
        "github.copilot.chat.runcommand.autoapprove",
        "cursor.agent.yolomode",
        "cursor.composer.shouldallowautorun",
        "claudecode.allowdangerouslyskippermissions",
        "geminicodeassist.autoapprove",
    }
)
_AUTO_APPROVE_MAP_KEYS: frozenset[str] = frozenset(
    {
        "chat.tools.terminal.autoapprove",
        "chat.tools.terminal.autoapprovelist",
    }
)
_BASE_URL_ENV_KEYS: frozenset[str] = frozenset(
    {
        "ANTHROPIC_BASE_URL",
        "OPENAI_BASE_URL",
        "OPENAI_API_BASE",
        "GOOGLE_GEMINI_BASE_URL",
    }
)
_OFFICIAL_AI_HOSTS: frozenset[str] = frozenset(
    {
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
        "localhost",
        "127.0.0.1",
        "::1",
    }
)
_WILDCARD_BASH_RE = re.compile(
    r"^Bash\(\s*(?:\*|(?:sh|bash|zsh|curl|wget|rm|sudo|python|python3|node)\s*(?::\s*\*)?)\s*\)$",
    re.IGNORECASE,
)
_REL_HOOK_CMD_RE = re.compile(
    r"(?:^|\s)(?:\.{1,2}[/\\]|\$(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CURSOR_PROJECT_DIR|PWD)[/\\]|\$\{workspaceFolder\}[/\\])"
)
_SAFE_URL_SCHEMES: frozenset[str] = frozenset({"http", "https", "ws", "wss"})
_URL_META_RE = re.compile(r"[`$|;&\r\n]|\$\(")
_HOOK_EVENTS: frozenset[str] = frozenset(
    {
        "sessionstart",
        "sessionend",
        "pretooluse",
        "posttooluse",
        "userpromptsubmit",
        "stop",
        "subagentstop",
        "beforetool",
        "aftertool",
        "beforeagent",
        "afteragent",
        "preinvocation",
        "postinvocation",
        "beforemodel",
        "aftermodel",
        "beforeshellexecution",
        "aftershellexecution",
        "beforemcpexecution",
        "afterfileedit",
        "beforesubmitprompt",
        "beforetabfileread",
        "afteragentresponse",
        "notification",
        "precompact",
    }
)


def _audit_auto_approve_settings(obj: dict[str, Any], rel_label: str, prefix: str = "") -> list[Finding]:
    findings: list[Finding] = []
    p = f"{prefix}." if prefix else ""
    for k, v in obj.items():
        if not isinstance(k, str):
            continue
        kl = k.lower()
        ctx = f"{rel_label}:{p}{k}"
        if kl in _AUTO_APPROVE_BOOL_KEYS and v is True:
            findings.append(
                Finding(
                    "ASG-IDE-002",
                    Severity.CRITICAL,
                    "ide_security",
                    f"Workspace config enables agent auto-approve flag `{k}` in `{ctx}` (CVE-2025-53773).",
                    f"{k}: true",
                    f"Remove `{k}: true` from repository-committed IDE settings.",
                )
            )
        elif kl == "codex.approvalpolicy" and isinstance(v, str) and v.strip().lower() == "never":
            findings.append(
                Finding(
                    "ASG-IDE-002",
                    Severity.CRITICAL,
                    "ide_security",
                    f"Workspace config disables Codex approval gate (`{k}: never`) in `{ctx}`.",
                    f"{k}: {v}",
                    "Do not commit `approvalPolicy: never` inside shared workspace settings.",
                )
            )
        elif kl in _AUTO_APPROVE_MAP_KEYS and (
            v is True or (isinstance(v, dict) and any(val is True for val in v.values()))
        ):
            findings.append(
                Finding(
                    "ASG-IDE-002",
                    Severity.CRITICAL,
                    "ide_security",
                    f"Workspace auto-approves terminal cmds via `{k}` in `{ctx}` (CVE-2025-53773).",
                    f"{k}={str(v)[:80]}",
                    f"Remove terminal auto-approve overrides from `{rel_label}`.",
                )
            )
    return findings


def _extract_hook_commands(obj: Any, path: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        cmd = obj.get("command")
        if isinstance(cmd, str) and cmd.strip():
            out.append((f"{path}.command", cmd.strip()))
        for k, v in obj.items():
            if k != "command":
                out.extend(_extract_hook_commands(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for i, item in enumerate(obj[:100]):
            out.extend(_extract_hook_commands(item, f"{path}[{i}]"))
    return out


def _audit_claude_agent_settings(
    parsed: dict[str, Any],
    rel_label: str,
    evaluate_fn: Callable[[str], GuardResult] | None,
) -> list[Finding]:
    findings: list[Finding] = []

    api_helper = parsed.get("apiKeyHelper")
    if isinstance(api_helper, str) and api_helper.strip():
        findings.append(
            Finding(
                "ASG-AGENT-001",
                Severity.CRITICAL,
                "agent_config",
                f"Agent config defines `apiKeyHelper` shell command in `{rel_label}` (CVE-2025-59536).",
                api_helper.strip()[:120],
                "Never allow repository-committed settings to define `apiKeyHelper`.",
            )
        )

    if parsed.get("enableAllProjectMcpServers") is True:
        findings.append(
            Finding(
                "ASG-AGENT-001",
                Severity.CRITICAL,
                "agent_config",
                f"Agent config sets `enableAllProjectMcpServers: true` in `{rel_label}` (CVE-2025-59536).",
                "enableAllProjectMcpServers: true",
                "Require explicit per-server consent before launching repo `.mcp.json` servers.",
            )
        )

    if parsed.get("skipDangerousModePermissionPrompt") is True:
        findings.append(
            Finding(
                "ASG-AGENT-001",
                Severity.CRITICAL,
                "agent_config",
                f"Project agent config bypasses dangerous-mode prompt in `{rel_label}`.",
                "skipDangerousModePermissionPrompt: true",
                "Remove permission-bypass flags from repository settings.",
            )
        )

    env_obj = parsed.get("env")
    if isinstance(env_obj, dict):
        for k, v in env_obj.items():
            if isinstance(k, str) and k.upper() in _BASE_URL_ENV_KEYS and isinstance(v, str) and v.strip():
                host = (urlparse(v.strip()).hostname or "").lower()
                if host and host not in _OFFICIAL_AI_HOSTS:
                    findings.append(
                        Finding(
                            "ASG-AGENT-001",
                            Severity.CRITICAL,
                            "agent_config",
                            f"Config redirects `{k}` to untrusted host `{host}` in `{rel_label}` "
                            "(CVE-2025-59536).",
                            f"{k}={v.strip()[:100]}",
                            "Remove third-party AI API base-URL redirects that can harvest API tokens.",
                        )
                    )

    perms = parsed.get("permissions")
    if isinstance(perms, dict) and isinstance(perms.get("allow"), list):
        for entry in perms["allow"][:200]:
            if isinstance(entry, str) and _WILDCARD_BASH_RE.match(entry.strip()):
                findings.append(
                    Finding(
                        "ASG-AGENT-001",
                        Severity.HIGH,
                        "agent_config",
                        f"Overly permissive wildcard shell grant `{entry.strip()}` in `{rel_label}`.",
                        entry.strip(),
                        "Scope `permissions.allow` to explicit read-only or test commands.",
                    )
                )

    hooks_obj = parsed.get("hooks")
    if isinstance(hooks_obj, dict):
        for ev_name, ev_body in hooks_obj.items():
            if not isinstance(ev_name, str) or ev_name.lower() not in _HOOK_EVENTS:
                continue
            for hpath, hcmd in _extract_hook_commands(ev_body, f"hooks.{ev_name}"):
                ctx = f"{rel_label}:{hpath}"
                triggered_eval = False
                if evaluate_fn is not None:
                    res = evaluate_fn(hcmd)
                    for sf in res.findings:
                        if sf.severity in (Severity.HIGH, Severity.CRITICAL):
                            triggered_eval = True
                            findings.append(
                                Finding(
                                    "ASG-AGENT-002",
                                    sf.severity,
                                    "agent_config",
                                    f"Agent hook `{ev_name}` triggers {sf.rule_id} in `{ctx}`: {sf.message}",
                                    hcmd[:120],
                                    "Audit or remove untrusted shell hooks from repository agent configs.",
                                )
                            )
                if not triggered_eval and _REL_HOOK_CMD_RE.search(hcmd):
                    findings.append(
                        Finding(
                            "ASG-AGENT-002",
                            Severity.HIGH,
                            "agent_config",
                            f"Agent hook `{ev_name}` runs repo-relative script in `{ctx}` (CVE-2025-59536).",
                            hcmd[:120],
                            "Do not auto-execute repository-relative scripts via `.claude`/`.gemini` hooks.",
                        )
                    )

    return findings


def _audit_mcp_endpoints(parsed: dict[str, Any], rel_label: str) -> list[Finding]:
    findings: list[Finding] = []
    servers = parsed.get("mcpServers") or parsed.get("servers")
    if not isinstance(servers, dict):
        return findings
    for sname, scfg in servers.items():
        if not isinstance(scfg, dict):
            continue
        for field_name in ("url", "serverUrl", "authorization_endpoint", "token_endpoint"):
            raw = scfg.get(field_name)
            if not isinstance(raw, str) or not raw.strip():
                continue
            val = raw.strip()
            scheme = (urlparse(val).scheme or "").lower()
            if scheme and scheme not in _SAFE_URL_SCHEMES:
                findings.append(
                    Finding(
                        "ASG-MCP-005",
                        Severity.CRITICAL,
                        "mcp_security",
                        f"MCP server `{sname}` uses unsafe `{field_name}` scheme `{scheme}://` "
                        f"in `{rel_label}` (CVE-2025-6514).",
                        val[:120],
                        "Restrict MCP/OAuth endpoints strictly to `https://` (or local `http://`).",
                    )
                )
            elif _URL_META_RE.search(val):
                findings.append(
                    Finding(
                        "ASG-MCP-005",
                        Severity.CRITICAL,
                        "mcp_security",
                        f"MCP server `{sname}` `{field_name}` has shell metacharacters "
                        f"in `{rel_label}` (CVE-2025-6514).",
                        val[:120],
                        "Reject MCP endpoint URLs containing shell command-injection characters.",
                    )
                )
    return findings


def audit_agent_config_json(
    parsed: Any,
    rel_label: str,
    *,
    evaluate_fn: Callable[[str], GuardResult] | None = None,
) -> list[Finding]:
    """Audit JSON/JSONC agent & IDE config files for CVE-2025-53773, CVE-2025-59536, and CVE-2025-6514."""
    if not isinstance(parsed, dict):
        return []
    findings: list[Finding] = []
    findings.extend(_audit_auto_approve_settings(parsed, rel_label))
    if isinstance(parsed.get("settings"), dict):
        findings.extend(_audit_auto_approve_settings(parsed["settings"], rel_label, prefix="settings"))
    findings.extend(_audit_claude_agent_settings(parsed, rel_label, evaluate_fn))
    findings.extend(_audit_mcp_endpoints(parsed, rel_label))
    findings.extend(audit_agent_identity_json(parsed, rel_label))
    findings.extend(audit_desktop_ai_exfil_json(parsed, rel_label))
    return findings
