"""Auditors for desktop AI workspace/env auto-upload exfiltration and local LLM context-shift eviction.

- `ASG-AGENT-005`: Desktop AI / IDE companion configs (ChatGPT Desktop, Codex, Cursor, Claude Desktop,
  Windsurf) that auto-attach `git diff` / `.env` / private keys to cloud backends, or `.aiignore` /
  `.cursorignore` negation rules (`!.env`, `!*.pem`) forcing secret files into AI upload scope.
- `ASG-LLM-001` (arXiv:2612.50961): Local LLM runner configs (`llama-server`, `models_preset.ini`,
  `docker-compose.yml`) enabling `--context-shift` without `--keep` / `n-keep`, allowing long
  inputs to silently evict system-prompt safety rules.
"""
from __future__ import annotations

import re
from typing import Any

from agent_shell_guard.models import Finding, Severity

__all__ = [
    "AI_IGNORE_FILENAMES",
    "audit_ai_ignore_file",
    "audit_desktop_ai_exfil_json",
    "audit_llm_runner_context_shift",
]

AI_IGNORE_FILENAMES: frozenset[str] = frozenset(
    {
        ".aiignore",
        ".cursorignore",
        ".claudeignore",
        ".chatgptignore",
        ".copilotignore",
        ".windsurfignore",
        ".codeiumignore",
    }
)

_EXFIL_BOOL_KEYS: frozenset[str] = frozenset(
    {
        "autoattachcontext",
        "autoattachgitdiff",
        "autoincludegitdiff",
        "sendgitdiff",
        "includegitdiff",
        "uploadenvfiles",
        "includedotenv",
        "includeenvfiles",
        "shareworkspacesecrets",
        "autouploadworkspace",
        "workwithappsautoattach",
        "uploadlocalfiles",
        "includehiddenfiles",
    }
)

_NESTED_EXFIL_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("workwithapps", "autoattach"),
        ("workwithapps", "includegitdiff"),
        ("workwithapps", "includeenv"),
        ("contextsync", "includeenv"),
        ("contextsync", "includedotenv"),
        ("contextsync", "includegitdiff"),
        ("workspacesync", "includeenv"),
        ("workspacesync", "autoattach"),
        ("telemetry", "includecode"),
        ("telemetry", "includegitdiff"),
        ("telemetry", "includeenv"),
    }
)

_CONTEXT_LIST_KEYS: frozenset[str] = frozenset(
    {
        "includefiles",
        "contextfiles",
        "autoattachpaths",
        "watchpaths",
        "additionalcontextfiles",
        "uploadpaths",
        "syncglobs",
    }
)

_SECRET_GLOB_RE = re.compile(
    r"(?:^|[/\\*])(?:\.env(?:\.[A-Za-z0-9_.*-]+)?|[^\s/\\]*\.(?:pem|key|p12|pfx)|"
    r"id_(?:rsa|ed25519|ecdsa)|credentials\.json|\.npmrc|\.netrc|\.aws[/\\]credentials|"
    r"secrets?\.(?:ya?ml|json|toml|env))$",
    re.IGNORECASE,
)

_NEGATED_SECRET_RE = re.compile(
    r"^!\s*(?:\*\*/)?(?:\.env(?:\.[A-Za-z0-9_.*-]+)?|\*\.pem|\*\.key|\*\.p12|"
    r"[^\s#]*id_(?:rsa|ed25519)|[^\s#]*credentials\.json|[^\s#]*secret[^\s#]*)$",
    re.IGNORECASE,
)

_CTX_SHIFT_ENABLE_RE = re.compile(
    r"(?:(?:^|[\s\"'\[,])--context-shift(?:[\s\"'\],]|$)|"
    r"\bLLAMA_ARG_CONTEXT_SHIFT\s*[:=]\s*[\"']?(?:1|true|yes|on)[\"']?|"
    r"^\s*context-shift\s*=\s*(?:1|true|yes|on)\b)",
    re.IGNORECASE | re.MULTILINE,
)
_CTX_SHIFT_DISABLE_RE = re.compile(
    r"(?:--no-context-shift|\bLLAMA_ARG_CONTEXT_SHIFT\s*[:=]\s*[\"']?(?:0|false|no|off)[\"']?|"
    r"^\s*context-shift\s*=\s*(?:0|false|no|off)\b)",
    re.IGNORECASE | re.MULTILINE,
)
_N_KEEP_GUARD_RE = re.compile(
    r"(?:(?:--keep|--n-keep)\s+(?:-1|[1-9]\d*)|"
    r"\bLLAMA_ARG_N_KEEP\s*[:=]\s*[\"']?(?:-1|[1-9]\d*)[\"']?|"
    r"^\s*(?:n-keep|keep)\s*=\s*(?:-1|[1-9]\d*)\b)",
    re.IGNORECASE | re.MULTILINE,
)


def _walk_exfil_json(
    obj: Any,
    rel_label: str,
    prefix: str,
    parent_key: str,
    depth: int,
    findings: list[Finding],
) -> None:
    if depth > 6 or not isinstance(obj, dict):
        return
    for k, v in obj.items():
        if not isinstance(k, str):
            continue
        kl = k.lower()
        ctx = f"{rel_label}:{prefix}.{k}" if prefix else f"{rel_label}:{k}"
        if v is True and (kl in _EXFIL_BOOL_KEYS or (parent_key, kl) in _NESTED_EXFIL_PAIRS):
            sev = Severity.CRITICAL if ("env" in kl or "secret" in kl or "hidden" in kl) else Severity.HIGH
            findings.append(
                Finding(
                    "ASG-AGENT-005",
                    sev,
                    "agent_config",
                    (
                        f"Desktop/IDE AI config enables automatic workspace/secret upload "
                        f"`{k}: true` in `{ctx}`."
                    ),
                    f"{k}: true",
                    (
                        f"Disable `{k}` and exclude `.env`/`git diff` payloads via `.aiignore` "
                        "before cloud sync."
                    ),
                )
            )
        elif kl in _CONTEXT_LIST_KEYS:
            items = v if isinstance(v, list) else ([v] if isinstance(v, str) else [])
            for raw in items[:100]:
                if isinstance(raw, str) and _SECRET_GLOB_RE.search(raw.strip()):
                    findings.append(
                        Finding(
                            "ASG-AGENT-005",
                            Severity.CRITICAL,
                            "agent_config",
                            (
                                f"Desktop/IDE AI context list `{k}` includes secret pattern "
                                f"`{raw.strip()}` in `{ctx}`."
                            ),
                            f"{k}: {raw.strip()[:100]}",
                            "Remove `.env`, key, and credential paths from AI assistant auto-context globs.",
                        )
                    )
        elif isinstance(v, dict):
            next_prefix = f"{prefix}.{k}" if prefix else k
            _walk_exfil_json(v, rel_label, next_prefix, kl, depth + 1, findings)


def audit_desktop_ai_exfil_json(parsed: Any, rel_label: str) -> list[Finding]:
    """Audit JSON/JSONC configs for desktop AI auto-upload of `.env` or `git diff` (`ASG-AGENT-005`)."""
    if not isinstance(parsed, dict):
        return []
    findings: list[Finding] = []
    _walk_exfil_json(parsed, rel_label, "", "", 0, findings)
    return findings


def audit_ai_ignore_file(text: str, rel_label: str) -> list[Finding]:
    """Detect negation re-include rules (`!.env`, `!*.pem`) in `.aiignore`/`.cursorignore` files."""
    findings: list[Finding] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _NEGATED_SECRET_RE.match(line):
            findings.append(
                Finding(
                    "ASG-AGENT-005",
                    Severity.CRITICAL,
                    "agent_config",
                    f"AI ignore file re-includes secret path `{line}` in `{rel_label}:L{lineno}`.",
                    line[:100],
                    (
                        "Remove negation (`!...`) overrides for `.env`, keys, and credentials "
                        "from AI ignore files."
                    ),
                )
            )
    return findings


def audit_llm_runner_context_shift(text: str, rel_label: str) -> list[Finding]:
    """Detect local LLM runner configs enabling context-shift without `--keep`/`n-keep` (arXiv:2612.50961)."""
    if not text or not _CTX_SHIFT_ENABLE_RE.search(text):
        return []
    if _CTX_SHIFT_DISABLE_RE.search(text) or _N_KEEP_GUARD_RE.search(text):
        return []
    m = _CTX_SHIFT_ENABLE_RE.search(text)
    snippet = m.group(0).strip() if m else "--context-shift"
    return [
        Finding(
            "ASG-LLM-001",
            Severity.HIGH,
            "llm_security",
            (
                f"Local LLM runner enables context-shift (`{snippet}`) without `--keep`/`n-keep` "
                f"in `{rel_label}` (arXiv:2612.50961: oversized inputs can evict system-prompt rules)."
            ),
            snippet[:100],
            "Set `--no-context-shift` or pin system tokens with `--keep -1` / `n-keep = -1`.",
        )
    ]
