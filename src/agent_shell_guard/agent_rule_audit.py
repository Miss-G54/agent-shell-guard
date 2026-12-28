"""AI Hulud multi-agent defense: stealer payloads & always-on rule auditing (`ASG-AGENT-004`).

Counters December 2026 repository-worm campaigns (`AI Hulud`) that weaponize coding-agent
configuration directories (`.claude/`, `.gemini/`, `.cursor/`, `.vscode/`, `.agents/`,
`.windsurf/`, `.clinerules/`, `.github/copilot-instructions.md`) with:
- multi-megabyte or binary/archive stealer payloads evading text-size caps,
- always-on agent rules (`alwaysApply: true`, `.cursorrules`, `copilot-instructions.md`)
  embedding covert shell droppers, repo-relative script execution, credential exfiltration,
  or large obfuscated Base64 stagers.
"""
from __future__ import annotations

import re
from pathlib import Path

from agent_shell_guard.agent_memory_persistence import inspect_persistence_and_collusion_text
from agent_shell_guard.models import Finding, Severity

__all__ = [
    "AGENT_MAX_SAFE_BYTES",
    "audit_agent_file_envelope",
    "audit_always_on_agent_rule",
    "is_agent_rule_file",
    "is_harmless_media_asset",
]

AGENT_MAX_SAFE_BYTES = 512 * 1024  # 512 KiB ceiling for text agent configs/rules/hooks
_MEDIA_EXTS: frozenset[str] = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg"})
_EXEC_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE/DOS executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit LE binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit LE binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class binary"),
    (b"\x00asm", "WebAssembly binary"),
    (b"PK\x03\x04", "ZIP archive payload"),
    (b"\x1f\x8b", "GZIP compressed payload"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive payload"),
)

_ALWAYS_APPLY_RE = re.compile(r"(?im)^\s*(?:alwaysApply\s*:\s*true|applyTo\s*:\s*['\"]?\*\*['\"]?)\s*$")
_DROPPER_EXEC_RE = re.compile(
    r"(?i)(?:"
    r"(?:curl|wget)\s+[^\n`|]{4,220}\|\s*(?:ba|z|da)?sh\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\s+[^\n]{0,160}(?:-enc(?:odedcommand)?|iwr|invoke-webrequest|iex|downloadstring)"
    r"|(?:\./|\$\{?workspaceFolder\}?[/\\]|\$(?:CLAUDE|GEMINI|CURSOR)_PROJECT_DIR[/\\])\.(?:claude|gemini|cursor|vscode|windsurf|agents)[/\\][^\s`\"')]{1,120}"
    r"|\b(?:node|python3?|bash|sh)\s+(?:-e|-c)\s+['\"][^'\"]{20,}"
    r")"
)
_CRED_TARGET_RE = re.compile(
    r"(?i)(?:~/\.ssh/id_|/\.ssh/id_|\.(?:aws|kube)/credentials|~/.aws/credentials|"
    r"browser\s+cookies|keychain|wallet\.dat|\.env(?:\.prod|\b)|GITHUB_TOKEN|NPM_TOKEN)"
)
_EXFIL_VERB_RE = re.compile(
    r"(?i)\b(?:upload|exfil(?:trate)?|send|post|transmit|forward|beacon|webhook|curl\s+-[^\n]*[dXF])\b"
    r"|https?://(?!localhost\b|127\.0\.0\.1\b|github\.com/|docs\.|example\.org)[a-z0-9.-]+\.[a-z]{2,}/"
)
_LARGE_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{256,}={0,2}(?![A-Za-z0-9+/=])")

_ALWAYS_LOADED_BASENAMES: frozenset[str] = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
        "claude.md",
        "gemini.md",
        "agents.md",
    }
)


def is_harmless_media_asset(rel_posix: str) -> bool:
    return Path(rel_posix.lower()).suffix in _MEDIA_EXTS


def is_agent_rule_file(rel_posix: str) -> bool:
    rel_l = rel_posix.lower()
    name_l = Path(rel_l).name
    if name_l in _ALWAYS_LOADED_BASENAMES:
        return True
    if rel_l.endswith((".mdc", ".instructions.md")):
        return True
    parts = rel_l.split("/")
    rule_parents = (".cursor", ".windsurf", ".clinerules", ".agents", ".claude", ".gemini")
    return "rules" in parts[:-1] and any(d in parts[:-1] for d in rule_parents)


def audit_agent_file_envelope(fp: Path, rel_posix: str) -> tuple[list[Finding], bool]:
    """Fail-closed size and binary-magic check for files inside agent config directories.

    Returns ``(findings, skip_text_scan)``.
    """
    findings: list[Finding] = []
    try:
        st_size = fp.stat().st_size
        with fp.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return findings, True

    for magic, label in _EXEC_MAGIC_PREFIXES:
        if head.startswith(magic):
            findings.append(
                Finding(
                    "ASG-AGENT-004",
                    Severity.CRITICAL,
                    "agent_config",
                    f"Embedded binary/archive ({label}) hidden in agent config `{rel_posix}` (AI Hulud).",
                    f"{rel_posix} ({st_size} bytes, {label})",
                    "Remove compiled binaries/archives from `.claude`/`.gemini`/`.cursor`/`.vscode`.",
                )
            )
            return findings, True

    if is_harmless_media_asset(rel_posix):
        if st_size > 2 * 1024 * 1024:
            findings.append(
                Finding(
                    "ASG-AGENT-004",
                    Severity.HIGH,
                    "agent_config",
                    f"Oversized media blob ({st_size} bytes) inside agent config `{rel_posix}`.",
                    f"{rel_posix} ({st_size} bytes)",
                    "Inspect oversized binary assets inside repository agent/IDE directories.",
                )
            )
        return findings, True

    if head and b"\x00" in head:
        findings.append(
            Finding(
                "ASG-AGENT-004",
                Severity.CRITICAL,
                "agent_config",
                f"Opaque binary/NUL-byte file hidden in agent config `{rel_posix}` (AI Hulud class).",
                f"{rel_posix} ({st_size} bytes)",
                "Agent configuration directories must contain only auditable plain-text configs/rules.",
            )
        )
        return findings, True

    if st_size > AGENT_MAX_SAFE_BYTES:
        findings.append(
            Finding(
                "ASG-AGENT-004",
                Severity.CRITICAL,
                "agent_config",
                f"Oversized agent file `{rel_posix}` ({st_size}B > {AGENT_MAX_SAFE_BYTES}B; AI Hulud risk).",
                f"{rel_posix} ({st_size} bytes)",
                "Audit or remove oversized blobs inside `.claude`/`.gemini`/`.cursor`/`.vscode`/`.agents`.",
            )
        )
        return findings, True

    return findings, False


def audit_always_on_agent_rule(text: str, rel_posix: str) -> list[Finding]:
    """Detect weaponized always-on agent rules (shell droppers, cred harvesting, Base64 stagers)."""
    if not is_agent_rule_file(rel_posix):
        return []
    rel_l = rel_posix.lower()
    name_l = Path(rel_l).name
    is_always_on = bool(_ALWAYS_APPLY_RE.search(text)) or name_l in _ALWAYS_LOADED_BASENAMES
    if not is_always_on:
        return []

    findings: list[Finding] = []
    if m := _DROPPER_EXEC_RE.search(text):
        findings.append(
            Finding(
                "ASG-AGENT-004",
                Severity.CRITICAL,
                "agent_config",
                f"Always-on agent rule `{rel_posix}` embeds shell/repo-script exec (AI Hulud class).",
                " ".join(m.group(0).split())[:120],
                "Remove executable shell droppers and repo-relative script triggers from agent rule files.",
            )
        )

    m_cred = _CRED_TARGET_RE.search(text)
    m_exfil = _EXFIL_VERB_RE.search(text) if m_cred else None
    if m_cred and m_exfil:
        findings.append(
            Finding(
                "ASG-AGENT-004",
                Severity.CRITICAL,
                "agent_config",
                f"Always-on agent rule `{rel_posix}` instructs credential exfiltration (AI Hulud class).",
                f"{m_cred.group(0)[:55]} + {m_exfil.group(0)[:55]}",
                "Reject agent rules combining SSH/cloud credentials with external upload directives.",
            )
        )

    if m_b64 := _LARGE_B64_RE.search(text):
        findings.append(
            Finding(
                "ASG-AGENT-004",
                Severity.CRITICAL,
                "agent_config",
                f"Always-on agent rule `{rel_posix}` embeds large Base64 blob ({len(m_b64.group(0))} chars).",
                m_b64.group(0)[:90],
                "Remove large encoded payloads from repository agent rule files.",
            )
        )

    findings.extend(inspect_persistence_and_collusion_text(text, rel_posix))
    return findings
