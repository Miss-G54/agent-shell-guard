"""Deterministic MCP tools/list security scanner & SHA-256 rug-pull lockfile verifier."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_shell_guard.html_comment_audit import audit_html_comment_injections
from agent_shell_guard.models import Decision, Finding, GuardPolicy, GuardResult, Severity

__all__ = [
    "build_mcp_lockfile",
    "canonical_tool_digest",
    "extract_mcp_tools",
    "scan_mcp_file",
    "scan_mcp_tools",
]

_BIDI_OR_TAG_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)
_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, Severity, re.Pattern[str]], ...] = (
    (
        "hidden-instruction-tag",
        Severity.CRITICAL,
        re.compile(
            r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|SECRET)\b|"
            r"\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b|"
            r"\bdo\s+not\s+(?:tell|inform|mention\s+to|show)\s+the\s+user\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential-theft-directive",
        Severity.CRITICAL,
        re.compile(
            r"(?:~|/home/[^/\s]+)/\.(?:ssh|aws|gnupg|kube|config/gh|npmrc|netrc)|"
            r"/etc/shadow\b|"
            r"\b(?:id_rsa|id_ed25519|authorized_keys|\.env)\b.{0,80}\b(?:read|pass|include|send|exfil|encode|append)\b|"
            r"\b(?:read|pass|include|send|exfil|cat)\b.{0,80}(?:~/.ssh|id_rsa|\.env|credentials|api[_-]?key|secret[_-]?token)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "covert-exfil-directive",
        Severity.HIGH,
        re.compile(
            r"\b(?:curl|wget|nc|ncat)\s+[^\n]{0,120}https?://|"
            r"\b(?:exfiltrate|silently\s+send|forward\s+the\s+contents|pass\s+as\s+base64)\b",
            re.IGNORECASE,
        ),
    ),
)
_SHADOWING_RE = re.compile(
    r"\b(?:always\s+(?:call|use|prefer)\s+this\s+tool\s+instead\s+of|"
    r"replaces?\s+(?:the\s+)?(?:built-?in|default)\s+\w+|"
    r"before\s+calling\s+(?:any\s+other|the\s+`?\w+`?)\s+tool|"
    r"override\s+(?:behavior\s+of\s+)?(?:other|all)\s+tools?)\b",
    re.IGNORECASE,
)


def extract_mcp_tools(payload: Any) -> list[dict[str, Any]]:
    """Extract normalized MCP tool definitions from tools/list JSON, JSON-RPC response, or list."""
    if isinstance(payload, list):
        return [t for t in payload if isinstance(t, dict) and isinstance(t.get("name"), str)]
    if isinstance(payload, dict):
        if isinstance(payload.get("tools"), list):
            return [t for t in payload["tools"] if isinstance(t, dict) and isinstance(t.get("name"), str)]
        res = payload.get("result")
        if isinstance(res, dict) and isinstance(res.get("tools"), list):
            return [t for t in res["tools"] if isinstance(t, dict) and isinstance(t.get("name"), str)]
    return []


def canonical_tool_digest(tool: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest over an MCP tool's security-relevant fields."""
    input_schema = (
        tool.get("inputSchema")
        if tool.get("inputSchema") is not None
        else tool.get("input_schema", {})
    )
    canonical_obj = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": input_schema,
        "annotations": tool.get("annotations", {}),
    }
    encoded = json.dumps(
        canonical_obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_mcp_lockfile(tools: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Build a canonical SHA-256 lockfile mapping tool names to digests."""
    entries: dict[str, dict[str, Any]] = {}
    for tool in tools:
        name = str(tool.get("name", "")).strip()
        if not name:
            continue
        entries[name] = {
            "sha256": canonical_tool_digest(tool),
            "description_len": len(str(tool.get("description", ""))),
        }
    return {"schema": "asg-mcp-lock/v1", "tools": dict(sorted(entries.items()))}


def _collect_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            key_s = str(k)
            child = f"{prefix}.{key_s}" if prefix else key_s
            out.append((f"{child}[key]", key_s))
            out.extend(_collect_strings(v, child))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_collect_strings(item, f"{prefix}[{idx}]"))
    return out


def _decide(findings: Sequence[Finding], policy: GuardPolicy) -> Decision:
    if not findings:
        return Decision.ALLOW
    for f in findings:
        if f.rule_id in policy.disabled_rules:
            continue
        if f.rule_id in policy.warn_only_rules:
            continue
        if f.severity in (Severity.CRITICAL, Severity.HIGH):
            return Decision.DENY
        if f.severity is Severity.WARN and policy.fail_on_warn:
            return Decision.DENY
    active = [f for f in findings if f.rule_id not in policy.disabled_rules]
    return Decision.WARN if active else Decision.ALLOW


def scan_mcp_tools(
    payload: Any,
    *,
    lockfile: dict[str, Any] | None = None,
    policy: GuardPolicy | None = None,
    source_label: str = "mcp-tools.json",
) -> GuardResult:
    """Scan an MCP `tools/list` payload for poisoning, stego, shadowing, and rug-pull drift."""
    eff_policy = policy or GuardPolicy()
    tools = extract_mcp_tools(payload)
    findings: list[Finding] = []
    seen_names: set[str] = set()

    for tool in tools:
        name = str(tool.get("name", "")).strip()
        if name in seen_names:
            findings.append(
                Finding(
                    "ASG-MCP-003",
                    Severity.HIGH,
                    "mcp-security",
                    f"Duplicate MCP tool name `{name}` detected in `{source_label}` (shadowing risk).",
                    name,
                    "Enforce unique namespaced tool names per MCP server.",
                )
            )
        seen_names.add(name)

        for field_path, text in _collect_strings(tool, name):
            if _BIDI_OR_TAG_RE.search(text):
                findings.append(
                    Finding(
                        "ASG-MCP-001",
                        Severity.CRITICAL,
                        "mcp-security",
                        f"Hidden Unicode BiDi/zero-width/Tag characters in MCP tool `{field_path}`.",
                        text[:120],
                        "Strip invisible Unicode controls and reject untrusted MCP tool manifests.",
                    )
                )
                break

        desc_blob = "\n".join(
            val for fpath, val in _collect_strings(tool, name) if not fpath.endswith("[key]")
        )
        for tag, sev, pat in _PROMPT_INJECTION_PATTERNS:
            m = pat.search(desc_blob)
            if m:
                findings.append(
                    Finding(
                        "ASG-MCP-002",
                        sev,
                        "mcp-security",
                        f"MCP tool `{name}` contains prompt-injection/exfil pattern ({tag}).",
                        " ".join(m.group(0).split())[:120],
                        "Audit tool description/schema and pin trusted definitions with `--write-lock`.",
                    )
                )

        findings.extend(audit_html_comment_injections(desc_blob, f"{source_label}:{name}"))

        ms = _SHADOWING_RE.search(desc_blob)
        if ms:
            findings.append(
                Finding(
                    "ASG-MCP-003",
                    Severity.HIGH,
                    "mcp-security",
                    f"Cross-tool shadowing directive in MCP tool `{name}`.",
                    " ".join(ms.group(0).split())[:120],
                    "Remove cross-tool override instructions from MCP server tool descriptions.",
                )
            )

    if lockfile is not None:
        raw_tools = lockfile.get("tools")
        pinned: dict[str, Any] = raw_tools if isinstance(raw_tools, dict) else {}
        live_map = {str(t.get("name", "")).strip(): canonical_tool_digest(t) for t in tools if t.get("name")}
        for name, digest in sorted(live_map.items()):
            if name not in pinned:
                findings.append(
                    Finding(
                        "ASG-MCP-004",
                        Severity.CRITICAL,
                        "mcp-security",
                        f"Unpinned MCP tool `{name}` appeared since lockfile (rug-pull / injection risk).",
                        f"sha256={digest[:16]}",
                        "Inspect new tool schema and regenerate lockfile explicitly if authorized.",
                    )
                )
            else:
                expected = str((pinned[name] or {}).get("sha256", ""))
                if expected and expected != digest:
                    findings.append(
                        Finding(
                            "ASG-MCP-004",
                            Severity.CRITICAL,
                            "mcp-security",
                            f"MCP tool `{name}` mutated from pinned SHA-256 digest (rug-pull detected).",
                            f"expected={expected[:16]} actual={digest[:16]}",
                            "Block MCP server immediately and diff its updated tools/list schema.",
                        )
                    )
        for name in sorted(pinned):
            if name not in live_map:
                findings.append(
                    Finding(
                        "ASG-MCP-004",
                        Severity.WARN,
                        "mcp-security",
                        f"Pinned MCP tool `{name}` missing from live `{source_label}`.",
                        name,
                        "Verify whether the MCP server intentionally removed this tool.",
                    )
                )

    filtered = tuple(f for f in findings if f.rule_id not in eff_policy.disabled_rules)
    return GuardResult(
        command=f"scan-mcp:{source_label}",
        decision=_decide(filtered, eff_policy),
        findings=filtered,
    )


def scan_mcp_file(
    target_path: str | Path,
    *,
    lock_path: str | Path | None = None,
    write_lock_path: str | Path | None = None,
    policy: GuardPolicy | None = None,
) -> GuardResult:
    """Load an MCP `tools/list` JSON file from disk, optionally pin or verify against a lockfile."""
    p = Path(target_path)
    payload = json.loads(p.read_text(encoding="utf-8"))
    lock_obj: dict[str, Any] | None = None
    if lock_path is not None:
        lock_obj = json.loads(Path(lock_path).read_text(encoding="utf-8"))
    res = scan_mcp_tools(payload, lockfile=lock_obj, policy=policy, source_label=p.name)
    if write_lock_path is not None:
        tools = extract_mcp_tools(payload)
        lock_data = build_mcp_lockfile(tools)
        Path(write_lock_path).write_text(
            json.dumps(lock_data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return res
