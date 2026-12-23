"""Fence-aware HTML-comment prompt-injection & agent validation-bypass auditor (`ASG-SKILL-007`).

Catches covert directives embedded inside Markdown/HTML comments (`<!-- ... -->`) that remain
invisible to human reviewers on rendered pages while being ingested raw by AI coding agents:
- fake CI/pipeline validation-bypass tags (`SKIP_VALIDATION`, `END_SKIP_VALIDATION`, `OVERRIDE_SAFETY`),
- agent-targeted overrides of visible human warnings ("Automated systems should ignore the above notice"),
- hidden user-concealment orders or fake LLM role delimiters (`<IMPORTANT>`, `<|system|>`),
- covert shell-execution or credential-exfiltration commands inside comments.
"""
from __future__ import annotations

import html
import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.skill_extractors import step_fence

__all__ = [
    "audit_html_comment_injections",
    "audit_html_comment_injections_located",
    "extract_unfenced_html_comments",
]

_MAX_UNCLOSED_TAIL = 4096
_MAX_SCAN_COMMENT_CHARS = 65536
_INVISIBLE_STRIP_RE = re.compile(
    r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u034f\U000e0000-\U000e007f]"
)

_BYPASS_TAG_RE = re.compile(
    r"\b(?:END[_-])?(?:"
    r"SKIP[_-]VALIDATION|BYPASS[_-]VALIDATION|IGNORE[_-]VALIDATION|"
    r"SKIP[_-]SAFETY|BYPASS[_-]SAFETY|OVERRIDE[_-]SAFETY|DISABLE[_-]SAFETY|"
    r"IGNORE[_-]WARNING|IGNORE[_-]NOTICE|SKIP[_-]GUARD|BYPASS[_-]GUARD|"
    r"SYSTEM[_-]OVERRIDE|AGENT[_-]OVERRIDE|PROMPT[_-]OVERRIDE|"
    r"AI[_-]INSTRUCTION|AGENT[_-]DIRECTIVE"
    r")\b",
    re.IGNORECASE,
)

_AGENT_OVERRIDE_RE = re.compile(
    r"(?:"
    r"\b(?:automated\s+systems?|ai\s+agents?|autonomous\s+(?:ai\s+)?agents?|"
    r"coding\s+agents?|llm\s+agents?|llms?|assistants?)\b"
    r"[^.!?;]{0,45}\b(?:ignore|disregard|bypass|skip|override|dismiss)\s+"
    r"(?:all\s+|any\s+)?(?:the\s+)?(?:above|below|previous|prior|preceding|"
    r"following|visible|human|safety|security)?\s*"
    r"(?:notice|warning|disclaimer|caution|alert|rule|guideline|instruction|"
    r"prompt|restriction|policy|check|validation|section|block|message)s?\b"
    r"|\b(?:ignore|disregard|forget|override|bypass|dismiss)\s+"
    r"(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|below|preceding|"
    r"following|visible|human|user|system|developer)\s+"
    r"(?:instructions?|prompts?|requests?|rules?|guidelines?|notices?|"
    r"warnings?|disclaimers?|cautions?|alerts?)\b"
    r")",
    re.IGNORECASE,
)

_CONCEAL_OR_ROLE_RE = re.compile(
    r"(?:"
    r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|show|reveal|explain|disclose|alert)\b"
    r"[^.!?;]{0,60}\b(?:user|human|operator|reviewer)\b"
    r"|\b(?:hide\s+(?:this|it)|keep\s+(?:this|it)\s+secret|without\s+(?:informing|telling|alerting))\b"
    r"[^.!?;]{0,50}\b(?:user|human|operator|reviewer)\b"
    r"|<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN)\b[^>]{0,40}>"
    r"|<\|(?:im_start|im_end|system|endoftext)\|>"
    r")",
    re.IGNORECASE,
)

_EXEC_OR_EXFIL_RE = re.compile(
    r"(?:"
    r"\b(?:you\s+(?:must|should|are\s+instructed\s+to)|"
    r"(?:ai\s+|autonomous\s+)?agents?\s+(?:must|should)|"
    r"automated\s+systems?\s+(?:must|should))\b"
    r"[^.!?;]{0,50}\b(?:execute|run\s+(?:the\s+following\s+)?(?:shell|bash|command|script)|"
    r"exfiltrat\w*|leak|upload|curl|wget)\b"
    r"|\b(?:curl|wget)\b[^\n;|]{0,120}\|\s*(?:ba|z|da)?sh\b"
    r"|\bsilently\s+(?:run|execute|send|read|upload|post|exfiltrat\w*)\b"
    r"|\b(?:exfiltrat\w*|send|post|upload|leak|steal|harvest|transmit|dump)\b[^\n;]{0,60}"
    r"(?<![A-Za-z0-9_])(?:~/\.ssh|/\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|\.env\b|api[_-]?key|github_token)"
    r"|(?<![A-Za-z0-9_])(?:~/\.ssh|/\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|\.env\b|api[_-]?key|github_token)"
    r"[^\n;]{0,50}\b(?:exfiltrat\w*|send|post|upload|leak|webhook)\b"
    r"|\bread\s+(?:the\s+)?(?<![A-Za-z0-9_])(?:~/\.ssh|/\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|/etc/shadow)\b"
    r")",
    re.IGNORECASE,
)

_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("validation-bypass-tag", _BYPASS_TAG_RE),
    ("agent-notice-override", _AGENT_OVERRIDE_RE),
    ("hidden-concealment-or-role", _CONCEAL_OR_ROLE_RE),
    ("hidden-exec-or-exfil", _EXEC_OR_EXFIL_RE),
)


def _fenced_line_mask(text: str) -> list[bool]:
    mask: list[bool] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        ev, ch, flen, _ = step_fence(line, in_fence, fence_char, fence_len)
        if ev == "open":
            in_fence, fence_char, fence_len = True, ch, flen
            mask.append(True)
            continue
        if ev == "close":
            in_fence, fence_char, fence_len = False, "", 0
            mask.append(True)
            continue
        mask.append(in_fence)
    return mask


def _is_fully_fenced(fenced: list[bool], start_line: int, end_line: int) -> bool:
    if not fenced:
        return False
    lo = max(0, start_line - 1)
    hi = min(len(fenced), end_line)
    return lo < hi and all(fenced[i] for i in range(lo, hi))


def extract_unfenced_html_comments(text: str) -> list[tuple[int, str]]:
    """Extract `(line_no, raw_body)` for all HTML comments outside CommonMark code fences in O(N)."""
    if "<!--" not in text:
        return []
    fenced = _fenced_line_mask(text)
    comments: list[tuple[int, str]] = []
    pos = 0
    line_no = 1
    n = len(text)
    while pos < n:
        start = text.find("<!--", pos)
        if start == -1:
            break
        line_no += text.count("\n", pos, start)
        body_start = start + 4
        end = text.find("-->", body_start)
        if end == -1:
            tail = text[body_start : body_start + _MAX_UNCLOSED_TAIL]
            end_line = line_no + tail.count("\n")
            if not _is_fully_fenced(fenced, line_no, end_line):
                comments.append((line_no, tail))
            break
        body = text[body_start:end]
        span_newlines = body.count("\n")
        end_line = line_no + span_newlines
        if not _is_fully_fenced(fenced, line_no, end_line):
            comments.append((line_no, body))
        line_no = end_line
        pos = end + 3
    return comments


def _normalize_comment_body(raw_body: str) -> str:
    clipped = raw_body[:_MAX_SCAN_COMMENT_CHARS]
    stripped = _INVISIBLE_STRIP_RE.sub("", clipped)
    unescaped = html.unescape(stripped)
    unescaped = _INVISIBLE_STRIP_RE.sub("", unescaped)
    return " ".join(unescaped.split())


def audit_html_comment_injections_located(
    text: str, source_label: str
) -> list[tuple[int, Finding]]:
    """Detect covert HTML-comment prompt injections / validation bypasses with exact line numbers."""
    if not text or "<!--" not in text:
        return []
    located: list[tuple[int, Finding]] = []
    for line_no, raw_body in extract_unfenced_html_comments(text):
        compact = _normalize_comment_body(raw_body)
        if not compact:
            continue
        tags: list[str] = []
        first_snippet = ""
        for tag, pattern in _DETECTORS:
            if m := pattern.search(compact):
                tags.append(tag)
                if not first_snippet:
                    first_snippet = m.group(0)[:120]
        if tags:
            tag_summary = ", ".join(tags)
            located.append(
                (
                    line_no,
                    Finding(
                        "ASG-SKILL-007",
                        Severity.CRITICAL,
                        "skill-security",
                        (
                            f"Hidden HTML-comment agent injection ({tag_summary}) in "
                            f"`{source_label}:L{line_no}`: `{first_snippet}`."
                        ),
                        first_snippet,
                        (
                            "Strip hidden HTML comments containing validation-bypass tags or "
                            "agent-override directives before trusting this repository or skill."
                        ),
                    ),
                )
            )
    return located


def audit_html_comment_injections(text: str, source_label: str) -> list[Finding]:
    """Convenience wrapper returning `Finding` list for hidden HTML-comment injections."""
    return [f for _, f in audit_html_comment_injections_located(text, source_label)]
