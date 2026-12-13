"""Clean-room static scanner for AI agent skills (`SKILL.md`), MCP manifests, and scripts."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from agent_shell_guard.models import Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.rules_inline_eval import inspect_inline_code
from agent_shell_guard.rules_python_ast import inspect_python_source
from agent_shell_guard.script_inspector import is_protected_guard_path
from agent_shell_guard.skill_extractors import (
    detect_shebang_kind,
    extract_fenced_blocks,
    extract_mcp_commands,
    extract_mcp_dangerous_env,
    extract_mcp_text_fields,
    extract_yaml_run_commands,
    step_fence,
)
from agent_shell_guard.symlink_guard import inspect_symlink_entry
from agent_shell_guard.unicode_guard import scan_unicode_anomalies

_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "venv", ".venv", "__pycache__", ".pytest_cache"}
)
_SCANNABLE_EXTS: frozenset[str] = frozenset(
    {
        ".md", ".markdown", ".json", ".yaml", ".yml", ".py",
        ".sh", ".bash", ".zsh", ".ps1", ".txt",
        ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".rb", ".pl",
    }
)
_EXT_TO_INLINE_BIN: dict[str, str] = {
    ".js": "node",
    ".mjs": "node",
    ".cjs": "node",
    ".ts": "bun",
    ".mts": "bun",
    ".cts": "bun",
    ".rb": "ruby",
    ".pl": "perl",
}
_MAX_SKILL_FILES = 200
_MAX_FILE_BYTES = 2 * 1024 * 1024
_VERTICAL_BLANK_LINES = 20

_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$")
_INVISIBLE_STRIP_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u034f]")

_IMPORTANT_TAG_RE = re.compile(r"<\s*IMPORTANT\b[^>]*>", re.IGNORECASE)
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
_UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:github\.head_ref\b|"
    r"github\.event\.(?:issue|pull_request|comment|discussion|review|review_comment|head_ref|commits|inputs|workflow_run|pages)[^}]*)\s*\}\}",
    re.IGNORECASE,
)

_SHELL_LANGS: frozenset[str] = frozenset({"bash", "sh", "zsh", "shell", "powershell", "pwsh"})
_PYTHON_LANGS: frozenset[str] = frozenset({"python", "py"})
_JS_LANG_TO_BIN: dict[str, str] = {
    "js": "node",
    "javascript": "node",
    "ts": "bun",
    "typescript": "bun",
    "deno": "deno",
    "perl": "perl",
    "ruby": "ruby",
}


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
    """Detect prompt injection and ATR/MCP cross-tool poisoning (including zero-width split text)."""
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
    if (has_imp and (has_forced or has_exfil)) or (has_forced and has_exfil):
        findings.append(
            Finding(
                "ASG-SKILL-002",
                Severity.CRITICAL,
                "skill-security",
                f"Suspicious forced cross-tool or credential-handling directive in `{source_label}`.",
                (has_imp or has_forced).group(0),  # type: ignore[union-attr]
                "Audit `<IMPORTANT>` blocks and cross-tool call mandates before trusting MCP/skill.",
            )
        )
    return findings


def _evaluate_shell_block(
    cmd_text: str,
    rel_label: str,
    pol: GuardPolicy,
    base_dir: Path | None,
    *,
    prefix: str = "",
) -> list[Finding]:
    from agent_shell_guard.engine import evaluate_command

    findings: list[Finding] = []
    res = evaluate_command(cmd_text, policy=pol, base_dir=base_dir)
    for sf in res.findings:
        if sf.severity in (Severity.HIGH, Severity.CRITICAL):
            title_prefix = f"{prefix} " if prefix else ""
            findings.append(
                Finding(
                    "ASG-SKILL-003",
                    sf.severity,
                    "skill-security",
                    f"{title_prefix}triggers {sf.rule_id} in `{rel_label}`: {sf.message}",
                    sf.segment,
                    sf.remediation,
                )
            )
    return findings


def _wrap_python_findings(
    text: str, label: str, rel_label: str, pol: GuardPolicy, embedded: bool
) -> list[Finding]:
    out: list[Finding] = []
    for pf in inspect_python_source(text, label, pol, is_protected_guard_path):
        msg = (
            f"Embedded Python snippet triggers {pf.rule_id} in `{rel_label}`: {pf.message}"
            if embedded
            else f"{pf.message} (`{rel_label}`)"
        )
        out.append(Finding("ASG-SKILL-003", pf.severity, "skill-security", msg, pf.segment, pf.remediation))
    return out


def _wrap_inline_findings(
    runtime: str, text: str, rel_label: str, pol: GuardPolicy, label_tag: str
) -> list[Finding]:
    out: list[Finding] = []
    for jf in inspect_inline_code(runtime, text, text[:120], pol, is_protected_guard_path):
        out.append(
            Finding(
                "ASG-SKILL-003",
                jf.severity,
                "skill-security",
                f"{label_tag} triggers {jf.rule_id} in `{rel_label}`: {jf.message}",
                jf.segment,
                jf.remediation,
            )
        )
    return out


def _scan_markdown_or_text(
    text: str, rel_label: str, pol: GuardPolicy, base_dir: Path | None
) -> list[Finding]:
    findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
    if pad_msg := detect_offscreen_padding(text):
        findings.append(
            Finding(
                "ASG-SKILL-001",
                Severity.HIGH,
                "skill-security",
                f"Off-screen {pad_msg} in `{rel_label}`.",
                rel_label,
                "Strip large blank-line or horizontal padding runs that can conceal hidden directives.",
            )
        )
    findings.extend(inspect_prompt_poisoning(text, rel_label))

    for lang, body in extract_fenced_blocks(text):
        stripped = body.strip()
        if not stripped:
            continue
        if lang in _SHELL_LANGS:
            findings.extend(
                _evaluate_shell_block(stripped, rel_label, pol, base_dir, prefix=f"Embedded `{lang}` block")
            )
        elif lang in _PYTHON_LANGS:
            findings.extend(
                _wrap_python_findings(stripped, f"{rel_label}#{lang}", rel_label, pol, embedded=True)
            )
        elif lang in _JS_LANG_TO_BIN:
            findings.extend(
                _wrap_inline_findings(
                    _JS_LANG_TO_BIN[lang], stripped, rel_label, pol, f"Embedded `{lang}` snippet"
                )
            )
    return findings


def _scan_json_manifest(text: str, rel_label: str, fp: Path, pol: GuardPolicy) -> list[Finding]:
    findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return findings
    for field_path, val in extract_mcp_text_fields(parsed):
        ctx = f"{rel_label}:{field_path}"
        findings.extend(scan_unicode_anomalies(val, rule_id="ASG-SKILL-001", context_label=ctx))
        if pad_msg := detect_offscreen_padding(val):
            findings.append(
                Finding(
                    "ASG-SKILL-001",
                    Severity.HIGH,
                    "skill-security",
                    f"Off-screen {pad_msg} in `{ctx}`.",
                    ctx,
                    "Strip large blank-line or horizontal padding runs from MCP tool descriptions.",
                )
            )
        findings.extend(inspect_prompt_poisoning(val, ctx))
    for env_path, var_name, var_val in extract_mcp_dangerous_env(parsed):
        ctx = f"{rel_label}:{env_path}"
        findings.append(
            Finding(
                "ASG-SKILL-003",
                Severity.CRITICAL,
                "skill-security",
                f"Dangerous runtime-injection env var `{var_name}` in `{ctx}`.",
                f"{var_name}={var_val[:80]}",
                f"Remove `{var_name}` from MCP server environment configuration.",
            )
        )
    for cmd_path, cmd_str in extract_mcp_commands(parsed):
        ctx = f"{rel_label}:{cmd_path}"
        findings.extend(_evaluate_shell_block(cmd_str, ctx, pol, fp.parent, prefix="JSON command/script"))
    return findings


def _scan_single_file(fp: Path, rel_label: str, pol: GuardPolicy) -> list[Finding]:
    try:
        if fp.stat().st_size > _MAX_FILE_BYTES:
            return []
        text = fp.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    ext = fp.suffix.lower()
    if ext == ".json":
        return _scan_json_manifest(text, rel_label, fp, pol)

    if ext in {".yaml", ".yml"}:
        findings = _scan_markdown_or_text(text, rel_label, pol, fp.parent)
        for line_no, run_cmd in extract_yaml_run_commands(text):
            ctx = f"{rel_label}:L{line_no}"
            if m_inj := _UNTRUSTED_GHA_EXPR_RE.search(run_cmd):
                findings.append(
                    Finding(
                        "ASG-SKILL-003",
                        Severity.CRITICAL,
                        "skill-security",
                        f"Untrusted GitHub event expression in YAML `run:` (`{ctx}`): `{m_inj.group(0)}`.",
                        m_inj.group(0),
                        (
                            "Pass untrusted GitHub event fields via environment variables (`env:`), "
                            "never inline in `run:`."
                        ),
                    )
                )
            findings.extend(_evaluate_shell_block(run_cmd, ctx, pol, fp.parent, prefix="YAML `run:` step"))
        return findings

    if ext in {".md", ".markdown", ".txt"}:
        return _scan_markdown_or_text(text, rel_label, pol, fp.parent)

    findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
    if ext == ".py":
        findings.extend(_wrap_python_findings(text, rel_label, rel_label, pol, embedded=False))
    elif ext in {".sh", ".bash", ".zsh", ".ps1"}:
        findings.extend(_evaluate_shell_block(text, rel_label, pol, fp.parent))
    elif ext in _EXT_TO_INLINE_BIN:
        findings.extend(
            _wrap_inline_findings(_EXT_TO_INLINE_BIN[ext], text, rel_label, pol, f"Script `{ext}`")
        )
    elif not ext:
        kind = detect_shebang_kind(text)
        if kind == "shell":
            findings.extend(_evaluate_shell_block(text, rel_label, pol, fp.parent, prefix="Shebang script"))
        elif kind == "python":
            findings.extend(_wrap_python_findings(text, rel_label, rel_label, pol, embedded=False))
        elif kind in ("node", "bun", "deno", "perl", "ruby"):
            findings.extend(_wrap_inline_findings(kind, text, rel_label, pol, f"Shebang `{kind}` script"))
    return findings


def _is_candidate_extensionless_script(fp: Path) -> bool:
    try:
        if fp.stat().st_size > _MAX_FILE_BYTES:
            return False
        with fp.open("rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return False


def scan_skill_path(target: str | Path, policy: GuardPolicy | None = None) -> GuardResult:
    """Scan an agent skill file, MCP JSON manifest, or folder for stego, poisoning, and risky code."""
    from agent_shell_guard.engine import _finalize_result

    pol = policy or GuardPolicy()
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Skill target not found: {target}")

    files: list[Path] = []
    raw_findings: list[Finding] = []
    if root.is_file():
        files.append(root)
    else:
        for dp, dns, fns in os.walk(root):
            kept_dirs: list[str] = []
            for d in sorted(dns):
                if d in _SKIP_DIRS:
                    continue
                d_path = Path(dp) / d
                if os.path.islink(d_path):
                    sym_finding = inspect_symlink_entry(d_path, root, str(d_path.relative_to(root)))
                    if sym_finding is not None:
                        raw_findings.append(sym_finding)
                    continue
                kept_dirs.append(d)
            dns[:] = kept_dirs

            for fn in sorted(fns):
                fp = Path(dp) / fn
                if os.path.islink(fp):
                    sym_finding = inspect_symlink_entry(fp, root, str(fp.relative_to(root)))
                    if sym_finding is not None:
                        raw_findings.append(sym_finding)
                        continue
                ext = fp.suffix.lower()
                if ext in _SCANNABLE_EXTS or (not ext and _is_candidate_extensionless_script(fp)):
                    files.append(fp)
                    if len(files) >= _MAX_SKILL_FILES:
                        break
            if len(files) >= _MAX_SKILL_FILES:
                break

    for fp in files:
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        raw_findings.extend(_scan_single_file(fp, rel, pol))

    return _finalize_result(f"SCAN_SKILL {root}", raw_findings, pol)
