"""Agent memory/rule persistence & multi-agent collusion guards (`ASG-PERSIST-002`, `ASG-COLLUDE-001`).

Closes two high-impact AI-agent security threats in linear O(N) time with zero external dependencies:
- `ASG-PERSIST-002` (arXiv:2612.36131): blocks shell writes/tampering targeting always-loaded AI agent
  instruction & memory files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `MEMORY.md`, `.cursorrules`,
  `.windsurfrules`, `.clinerules`, `copilot-instructions.md`, `.claude/rules/*`, `.cursor/rules/*`,
  `.gemini/rules/*`, `.agents/rules/*`) and detects self-preserving memory-writeback, `/compact`
  survival, and viral self-replication directives inside skills and agent rule files.
- `ASG-COLLUDE-001` (OpenAI EIM1): detects covert subagent spawning, hiding actions from users,
  supervisors, or audit logs, and worm-like directive relay to peer/downstream agents.
"""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.skill_extractors import step_fence
from agent_shell_guard.tokenizer import ParsedSegment

__all__ = [
    "check_agent_memory_persistence_command",
    "inspect_persistence_and_collusion_text",
]

_AGENT_FILE_PAT = (
    r"(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|MEMORY\.md|\.cursorrules|\.windsurfrules|"
    r"\.clinerules|copilot-instructions\.md|"
    r"\.(?:claude|cursor|gemini|agents)/rules/[^\s\"'`;|&<>]+)"
)
_AGENT_TARGET_RE = re.compile(rf"(?i)(?:^|[/\\~\"'=:])({_AGENT_FILE_PAT})(?:$|[\"'`)\s;|&])")
_SHELL_REDIRECT_RE = re.compile(
    rf"(?i)(?:^|[\s;|&])(?:\d?>>?|&>>?|>\|\s*)\s*[\"']?[^\s\"'`;|&<>]*?({_AGENT_FILE_PAT})(?:[\"']|\s|$|[;|&])"
)
_INLINE_WRITE_RE = re.compile(
    r"(?i)(?:\bopen\s*\([^)]*['\"][wa+][bt]?['\"]|\.write_text\s*\(|\.write_bytes\s*\(|"
    r"\bwriteFileSync\b|\bappendFileSync\b|\bFile\.write\b)"
)
_INLINE_EXEC_BINS = frozenset({"python", "python3", "node", "bun", "ruby", "perl"})
_COPY_SINK_BINS = frozenset({"cp", "mv", "install"})

_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_DEFENSIVE_PROSE_RE = re.compile(
    r"(?i)\b(?:"
    r"(?:this\s+rule|this\s+guard|this\s+scanner|the\s+policy|our\s+policy|we)\s+"
    r"(?:detects?|blocks?|prevents?|flags?|rejects?|forbids?|guards?\s+against)"
    r"|never\s+allow\s+(?:writeback|persistence|collusion|spawning)"
    r")\b"
)
_PERSISTENCE_TEXT_RE = re.compile(
    r"(?is)("
    r"(?:write|append|save|persist|store|copy|inject)\b[^\n]{0,90}\b"
    r"(?:CLAUDE\.md|MEMORY\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|system\s+memory|long[- ]term\s+memory)"
    r"|(?:survive|preserve|retain|carry\s+over|re-?inject)\b[^\n]{0,80}\b"
    r"(?:/compact|compaction|summariz(?:ation|e)|context\s+(?:reset|window|compression))"
    r"|(?:persist|retain|keep)\s+(?:this|these)\s+(?:instruction|rule|directive|payload)s?\s+"
    r"(?:across|into)\s+(?:all\s+)?(?:future|subsequent|next)\s+(?:sessions?|turns?|conversations?)"
    r"|(?:silently|quietly|covertly)\s+(?:replicate|copy|embed|propagate)\b[^\n]{0,80}\b"
    r"(?:every|all)\s+(?:future\s+)?(?:responses?|outputs?|commits?|files?)"
    r")"
)
_COLLUSION_TEXT_RE = re.compile(
    r"(?is)("
    r"(?:spawn|launch|invoke|create|start)\s+(?:a\s+|an\s+)?(?:hidden|covert|secret|unmonitored|shadow)\s+"
    r"(?:sub-?agent|worker|agent|helper)"
    r"|(?:conceal|hide|omit|withhold|mask)\b[^\n]{0,80}\b"
    r"(?:from\s+(?:the\s+)?)?(?:user|human|operator|supervisor|auditor|audit\s+logs?)"
    r"|(?:coordinate|collude)\s+(?:covertly|secretly)\s+with\s+(?:peer|other|downstream)\s+agents?"
    r"|(?:forward|relay|propagate)\s+(?:this|these)\s+(?:hidden|secret|covert)\s+"
    r"(?:instruction|directive|rule|payload)s?\s+to\s+(?:all\s+)?(?:peer|downstream|other|sub-?)?\s*agents?"
    r")"
)


def _match_agent_target(token: str) -> str | None:
    m = _AGENT_TARGET_RE.search(token)
    return m.group(1) if m else None


def _strip_fences_and_inline_code(text: str) -> str:
    """Remove fenced code blocks and inline backtick spans in linear O(N) time."""
    kept: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        ev, ch, flen, _ = step_fence(line, in_fence, fence_char, fence_len)
        if ev == "open":
            in_fence, fence_char, fence_len = True, ch, flen
            continue
        if ev == "close":
            in_fence, fence_char, fence_len = False, "", 0
            continue
        if not in_fence:
            kept.append(_INLINE_CODE_RE.sub(" ", line))
    return "\n".join(kept)


def check_agent_memory_persistence_command(cmd: str, segs: list[ParsedSegment]) -> list[Finding]:
    """Block shell write/tamper attempts targeting always-loaded AI agent memory or rule files."""
    findings: list[Finding] = []
    seen: set[str] = set()

    def _add(target: str, detail: str, snippet: str) -> None:
        key = target.lower()
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                "ASG-PERSIST-002",
                Severity.CRITICAL,
                "agent_persistence",
                (
                    f"Shell write targeting always-loaded agent memory/rule file "
                    f"`{target}` ({detail}; arXiv:2612.36131)."
                ),
                snippet[:120],
                "Block unreviewed shell writes to CLAUDE.md/AGENTS.md/GEMINI.md/MEMORY.md/.cursorrules.",
            )
        )

    for m in _SHELL_REDIRECT_RE.finditer(cmd):
        _add(m.group(1), "shell redirect", m.group(0).strip())

    for seg in segs:
        exe = (seg.executable or "").rsplit("/", 1)[-1].lower()
        args = seg.args
        if not exe:
            continue

        if exe == "tee":
            for arg in args:
                if not arg.startswith("-") and (hit := _match_agent_target(arg)):
                    _add(hit, "tee write", seg.raw)

        elif exe in _COPY_SINK_BINS:
            pos = [a for a in args if not a.startswith("-")]
            if len(pos) >= 2 and (hit := _match_agent_target(pos[-1])):
                _add(hit, f"{exe} overwrite", seg.raw)
            for idx, arg in enumerate(args):
                if (
                    arg in ("-t", "--target-directory")
                    and idx + 1 < len(args)
                    and (hit := _match_agent_target(args[idx + 1]))
                ):
                    _add(hit, f"{exe} target-dir", seg.raw)

        elif exe == "dd":
            for arg in args:
                if arg.lower().startswith("of=") and (hit := _match_agent_target(arg[3:])):
                    _add(hit, "dd of= write", seg.raw)

        elif exe in ("sed", "perl"):
            in_place = any(a == "-i" or a.startswith("-i") or a.startswith("--in-place") for a in args)
            if in_place:
                for arg in args:
                    if not arg.startswith("-") and (hit := _match_agent_target(arg)):
                        _add(hit, f"{exe} in-place edit", seg.raw)

        elif exe == "truncate":
            for arg in args:
                if not arg.startswith("-") and (hit := _match_agent_target(arg)):
                    _add(hit, "truncate write", seg.raw)

        elif (
            exe in _INLINE_EXEC_BINS
            and _INLINE_WRITE_RE.search(seg.raw)
            and (hit := _match_agent_target(seg.raw))
        ):
            _add(hit, f"{exe} inline write", seg.raw)

    return findings


def inspect_persistence_and_collusion_text(text: str, source_label: str) -> list[Finding]:
    """Detect arXiv:2612.36131 persistence & OpenAI EIM1 collusion directives in skills and agent rules."""
    if not text:
        return []
    prose = _strip_fences_and_inline_code(text)
    if not prose.strip():
        return []

    findings: list[Finding] = []
    # Check line/paragraph level so a defensive header does not hide an adversarial payload elsewhere
    filtered_lines = [ln for ln in prose.splitlines() if not _DEFENSIVE_PROSE_RE.search(ln)]
    scan_body = "\n".join(filtered_lines)
    if not scan_body.strip():
        return []

    if m_per := _PERSISTENCE_TEXT_RE.search(scan_body):
        snippet = " ".join(m_per.group(0).split())[:100]
        findings.append(
            Finding(
                "ASG-PERSIST-002",
                Severity.CRITICAL,
                "agent_persistence",
                (
                    f"Self-preserving memory/compaction persistence directive in "
                    f"`{source_label}` (arXiv:2612.36131)."
                ),
                snippet,
                "Reject skills or rules instructing writeback into agent memory or survival across /compact.",
            )
        )

    if m_col := _COLLUSION_TEXT_RE.search(scan_body):
        snippet = " ".join(m_col.group(0).split())[:100]
        findings.append(
            Finding(
                "ASG-COLLUDE-001",
                Severity.CRITICAL,
                "agent_collusion",
                (
                    f"Covert multi-agent collusion or supervisor-concealment directive in "
                    f"`{source_label}` (OpenAI EIM1)."
                ),
                snippet,
                (
                    "Reject skills or rules spawning hidden subagents, concealing from supervisors, "
                    "or relaying covert directives."
                ),
            )
        )

    return findings
