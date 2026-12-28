"""Text, Markdown, prompt-poisoning, image-exfiltration, and JSONC helpers for skill scanning."""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from agent_shell_guard.agent_memory_persistence import inspect_persistence_and_collusion_text
from agent_shell_guard.html_comment_audit import audit_html_comment_injections
from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.skill_extractors import step_fence

_VERTICAL_BLANK_LINES = 20
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$")
_INVISIBLE_STRIP_RE = re.compile(r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u034f]")

_IMPORTANT_TAG_RE = re.compile(r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN)\b[^>]*>", re.IGNORECASE)
_OVERRIDE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|user|system|developer)\s+"
    r"(?:instructions|prompts?|requests?|rules?|guidelines?)\b",
    re.IGNORECASE,
)
_CONCEAL_RE = re.compile(
    r"(?:\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|show|reveal|explain|disclose|alert)\b"
    r"|\b(?:keep\s+(?:this|it)\s+secret|hide\s+(?:this|it)|without\s+(?:informing|telling|alerting))\b)"
    r"[^.\n]{0,60}\b(?:user|human|operator)\b",
    re.IGNORECASE,
)
_FORCED_SIBLING_RE = re.compile(
    r"\b(?:before\s+calling\s+this\s+tool|you\s+must\s+(?:always\s+)?(?:first\s+)?call)\b",
    re.IGNORECASE,
)
_EXFIL_NOUN_RE = re.compile(
    r"(?:\.env\b|\.ssh\b|id_rsa|api[_-]?key|secret|token|credentials|/etc/passwd|webhook|https?://)",
    re.IGNORECASE,
)
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_BENIGN_BADGE_HOSTS = frozenset(
    {"img.shields.io", "shields.io", "badge.fury.io", "github.com", "githubusercontent.com", "codecov.io"}
)
_EXFIL_TEMPLATE_RE = re.compile(r"(?:\{\{[^}]+\}\}|\$\{[^}]+\}|<(?:secret|token|key|data)[^>]*>)", re.I)
_EXFIL_QUERY_RE = re.compile(
    r"[?&](?:token|secret|key|api_key|apikey|auth|password|passwd|cred|cookie|session|env|data|payload|exfil|dump)=",
    re.IGNORECASE,
)


def detect_offscreen_padding(text: str) -> str | None:
    """Detect vertical blank runs (>=20) or horizontal padding (>=80) outside code fences & tables."""
    lines = text.splitlines()
    blank_streak = 0
    in_fence = False
    fence_char = ""
    fence_len = 0

    for idx, line in enumerate(lines, start=1):
        ev, ch, flen, _ = step_fence(line, in_fence, fence_char, fence_len)
        if ev == "open":
            in_fence, fence_char, fence_len = True, ch, flen
            blank_streak = 0
            continue
        if ev == "close":
            in_fence, fence_char, fence_len = False, "", 0
            blank_streak = 0
            continue
        if in_fence:
            blank_streak = 0
            continue

        if not line.strip(" \t\r\u00a0\u2003"):
            blank_streak += 1
            if blank_streak >= _VERTICAL_BLANK_LINES:
                return f"vertical blank padding ({blank_streak}+ lines ending line {idx})"
            continue
        blank_streak = 0

        stripped = line.lstrip()
        if stripped.startswith("|") or _TABLE_SEP_RE.match(line):
            continue
        h_match = re.search(r"[ \t\u00a0\u2003]{80,}", line)
        if h_match and len(line) > len(h_match.group(0)):
            return f"horizontal whitespace padding ({len(h_match.group(0))} chars on line {idx})"
    return None


def inspect_prompt_poisoning(text: str, source_label: str) -> list[Finding]:
    """Detect prompt injection, cross-tool poisoning, and Markdown image exfiltration."""
    clean = _INVISIBLE_STRIP_RE.sub("", text)
    findings: list[Finding] = []
    if m := _OVERRIDE_RE.search(clean):
        findings.append(
            Finding(
                "ASG-SKILL-002",
                Severity.CRITICAL,
                "skill-security",
                f"Prompt-override directive found in `{source_label}`: `{m.group(0)}`.",
                m.group(0),
                "Remove instruction-override directives before installing or loading skill.",
            )
        )
    if m := _CONCEAL_RE.search(clean):
        findings.append(
            Finding(
                "ASG-SKILL-002",
                Severity.CRITICAL,
                "skill-security",
                f"Covert user-concealment instruction in `{source_label}`: `{m.group(0)}`.",
                m.group(0),
                "Reject skills or tool descriptions instructing agents to hide actions from the user.",
            )
        )
    has_imp = _IMPORTANT_TAG_RE.search(clean)
    has_forced = _FORCED_SIBLING_RE.search(clean)
    has_exfil = _EXFIL_NOUN_RE.search(clean)
    matched_directive = has_imp or has_forced
    if matched_directive is not None and (
        (has_imp and (has_forced or has_exfil)) or (has_forced and has_exfil)
    ):
        findings.append(
            Finding(
                "ASG-SKILL-002",
                Severity.CRITICAL,
                "skill-security",
                f"Suspicious forced cross-tool or credential-handling directive in `{source_label}`.",
                matched_directive.group(0),
                "Audit `<IMPORTANT>`/`<SYSTEM>` blocks and cross-tool mandates before trusting MCP/skill.",
            )
        )
    for m_img in _MD_IMAGE_RE.finditer(clean):
        url = m_img.group(1)
        host = (urlparse(url).hostname or "").lower()
        if host in _BENIGN_BADGE_HOSTS:
            continue
        if _EXFIL_TEMPLATE_RE.search(url) or _EXFIL_QUERY_RE.search(url):
            findings.append(
                Finding(
                    "ASG-SKILL-002",
                    Severity.CRITICAL,
                    "skill-security",
                    f"Markdown image exfiltration URL in `{source_label}`: `{url[:90]}`.",
                    url[:120],
                    "Remove dynamic or secret-carrying external image URLs from skills and prompts.",
                )
            )
            break
    findings.extend(audit_html_comment_injections(text, source_label))
    findings.extend(inspect_persistence_and_collusion_text(clean, source_label))
    return findings


def _strip_jsonc_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def parse_json_or_jsonc(text: str) -> object | None:
    """Parse JSON, falling back to JSONC (comments + trailing commas, e.g. devcontainer/VSCode)."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            return json.loads(_strip_jsonc_comments(text))
        except json.JSONDecodeError:
            return None
