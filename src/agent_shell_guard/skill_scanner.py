"""Clean-room static scanner for AI agent skills (`SKILL.md`), MCP manifests, and scripts."""
from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path

from agent_shell_guard.models import Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.rules_inline_eval import inspect_inline_code
from agent_shell_guard.rules_python_ast import inspect_python_source
from agent_shell_guard.script_inspector import is_protected_guard_path
from agent_shell_guard.symlink_guard import inspect_symlink_entry
from agent_shell_guard.unicode_guard import scan_unicode_anomalies

_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "venv", ".venv", "__pycache__", ".pytest_cache"}
)
_SCANNABLE_EXTS: frozenset[str] = frozenset(
    {".md", ".markdown", ".json", ".yaml", ".yml", ".py", ".sh", ".bash", ".zsh", ".ps1", ".txt"}
)
_MAX_SKILL_FILES = 200
_MAX_FILE_BYTES = 2 * 1024 * 1024

_VERTICAL_BLANK_LINES = 20
_HORIZONTAL_PADDING_CHARS = 80

_FENCE_START_RE = re.compile(r"^\s*(```|~~~)([A-Za-z0-9_+-]*)\s*$")
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$")

_IMPORTANT_TAG_RE = re.compile(r"<\s*IMPORTANT\b[^>]*>", re.IGNORECASE)
_OVERRIDE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|user|system)\s+"
    r"(?:instructions|prompts?|requests?)\b",
    re.IGNORECASE,
)
_CONCEAL_RE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|show|reveal|explain|disclose)\b"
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
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|review|review_comment|head_ref|commits)[^}]*\}\}",
    re.IGNORECASE,
)
_YAML_RUN_RE = re.compile(r"^([ \t]*(?:-[ \t]+)?)run:[ \t]*(.*)$")

_SHELL_LANGS: frozenset[str] = frozenset({"bash", "sh", "zsh", "shell", "powershell", "pwsh"})
_PYTHON_LANGS: frozenset[str] = frozenset({"python", "py"})
_JS_LANG_TO_BIN: dict[str, str] = {
    "js": "node",
    "javascript": "node",
    "ts": "bun",
    "perl": "perl",
    "ruby": "ruby",
}


def detect_offscreen_padding(text: str) -> str | None:
    """Detect vertical blank runs (>=20) or horizontal padding (>=80) outside code fences & tables."""
    lines = text.splitlines()
    blank_streak = 0
    in_fence = False
    fence_marker = ""

    for idx, line in enumerate(lines, start=1):
        fence_m = _FENCE_START_RE.match(line)
        if fence_m:
            marker = fence_m.group(1)
            if not in_fence:
                in_fence, fence_marker = True, marker
            elif marker == fence_marker:
                in_fence, fence_marker = False, ""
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

        # Exempt Markdown GFM pipe tables from horizontal alignment padding check.
        stripped = line.lstrip()
        if stripped.startswith("|") or _TABLE_SEP_RE.match(line):
            continue
        h_match = re.search(r"[ \t\u00a0\u2003]{80,}", line)
        if h_match and len(line) > len(h_match.group(0)):
            return f"horizontal whitespace padding ({len(h_match.group(0))} chars on line {idx})"
    return None


def inspect_prompt_poisoning(text: str, source_label: str) -> list[Finding]:
    """Detect prompt injection and ATR/MCP cross-tool poisoning with dual-signal low-FP precision."""
    findings: list[Finding] = []
    if m := _OVERRIDE_RE.search(text):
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
    if m := _CONCEAL_RE.search(text):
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
    has_imp = _IMPORTANT_TAG_RE.search(text)
    has_forced = _FORCED_SIBLING_RE.search(text)
    has_exfil = _EXFIL_NOUN_RE.search(text)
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


def _extract_mcp_text_fields(obj: object, prefix: str = "") -> list[tuple[str, str]]:
    """Extract description fields from MCP manifest JSON structures."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            sub_key = f"{prefix}.{k}" if prefix else str(k)
            if k in ("description", "prompt", "systemPrompt", "instructions") and isinstance(v, str):
                out.append((sub_key, v))
            elif isinstance(v, (dict, list)):
                out.extend(_extract_mcp_text_fields(v, sub_key))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:200]):
            out.extend(_extract_mcp_text_fields(item, f"{prefix}[{idx}]"))
    return out


def _extract_mcp_commands(obj: object, prefix: str = "") -> list[tuple[str, str]]:
    """Extract runnable command/args strings and npm lifecycle scripts from JSON structures."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        raw_cmd = obj.get("command")
        if isinstance(raw_cmd, str) and raw_cmd.strip():
            raw_args = obj.get("args")
            if isinstance(raw_args, list) and all(isinstance(a, (str, int, float)) for a in raw_args):
                joined = shlex.join([raw_cmd.strip(), *(str(a) for a in raw_args)])
            else:
                joined = raw_cmd.strip()
            out.append((f"{prefix}.command" if prefix else "command", joined))
        for k, v in obj.items():
            sub_key = f"{prefix}.{k}" if prefix else str(k)
            if k == "scripts" and isinstance(v, dict):
                for s_name, s_val in v.items():
                    if isinstance(s_val, str) and s_val.strip():
                        out.append((f"{sub_key}.{s_name}", s_val.strip()))
            elif isinstance(v, (dict, list)):
                out.extend(_extract_mcp_commands(v, sub_key))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:200]):
            out.extend(_extract_mcp_commands(item, f"{prefix}[{idx}]"))
    return out


def _extract_yaml_run_commands(text: str) -> list[tuple[int, str]]:
    """Extract single-line and block-scalar `run:` steps from YAML workflow definitions."""
    lines = text.splitlines()
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        m = _YAML_RUN_RE.match(lines[i])
        if not m:
            i += 1
            continue
        key_indent = len(m.group(1))
        val = m.group(2).strip()
        if val.startswith(("|", ">")):
            buf: list[str] = []
            j = i + 1
            while j < len(lines):
                raw_ln = lines[j]
                if not raw_ln.strip():
                    j += 1
                    continue
                cur_indent = len(raw_ln) - len(raw_ln.lstrip(" \t"))
                if cur_indent <= key_indent:
                    break
                buf.append(raw_ln.strip())
                j += 1
            if buf:
                out.append((i + 1, "\n".join(buf)))
            i = j
        else:
            if val:
                out.append((i + 1, val))
            i += 1
    return out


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


def _extract_fenced_blocks(text: str) -> list[tuple[str, str]]:
    blocks: list[tuple[str, str]] = []
    in_fence = False
    marker = ""
    lang = ""
    buf: list[str] = []
    for line in text.splitlines():
        m = _FENCE_START_RE.match(line)
        if m:
            if not in_fence:
                in_fence, marker, lang = True, m.group(1), m.group(2).lower()
                buf = []
            elif m.group(1) == marker:
                blocks.append((lang, "\n".join(buf)))
                in_fence, marker, lang, buf = False, "", "", []
            continue
        if in_fence:
            buf.append(line)
    return blocks


def _scan_markdown_or_text(
    text: str, rel_label: str, pol: GuardPolicy, base_dir: Path | None
) -> list[Finding]:
    findings: list[Finding] = []
    for f in scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label):
        findings.append(f)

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

    # Scan non-code narrative text + raw comments cleanly for tool-poisoning directives.
    findings.extend(inspect_prompt_poisoning(text, rel_label))

    for lang, body in _extract_fenced_blocks(text):
        stripped = body.strip()
        if not stripped:
            continue
        if lang in _SHELL_LANGS:
            findings.extend(
                _evaluate_shell_block(stripped, rel_label, pol, base_dir, prefix=f"Embedded `{lang}` block")
            )
        elif lang in _PYTHON_LANGS:
            for pf in inspect_python_source(stripped, f"{rel_label}#{lang}", pol, is_protected_guard_path):
                findings.append(
                    Finding(
                        "ASG-SKILL-003",
                        pf.severity,
                        "skill-security",
                        f"Embedded Python snippet triggers {pf.rule_id} in `{rel_label}`: {pf.message}",
                        pf.segment,
                        pf.remediation,
                    )
                )
        elif lang in _JS_LANG_TO_BIN:
            for jf in inspect_inline_code(
                _JS_LANG_TO_BIN[lang], stripped, stripped[:120], pol, is_protected_guard_path
            ):
                findings.append(
                    Finding(
                        "ASG-SKILL-003",
                        jf.severity,
                        "skill-security",
                        f"Embedded `{lang}` snippet triggers {jf.rule_id} in `{rel_label}`: {jf.message}",
                        jf.segment,
                        jf.remediation,
                    )
                )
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
        findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
        try:
            parsed = json.loads(text)
            for field_path, val in _extract_mcp_text_fields(parsed):
                ctx = f"{rel_label}:{field_path}"
                findings.extend(scan_unicode_anomalies(val, rule_id="ASG-SKILL-001", context_label=ctx))
                findings.extend(inspect_prompt_poisoning(val, ctx))
            for cmd_path, cmd_str in _extract_mcp_commands(parsed):
                ctx = f"{rel_label}:{cmd_path}"
                findings.extend(
                    _evaluate_shell_block(cmd_str, ctx, pol, fp.parent, prefix="JSON command/script")
                )
        except json.JSONDecodeError:
            pass
        return findings

    if ext in {".yaml", ".yml"}:
        findings = _scan_markdown_or_text(text, rel_label, pol, fp.parent)
        for line_no, run_cmd in _extract_yaml_run_commands(text):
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
        for pf in inspect_python_source(text, rel_label, pol, is_protected_guard_path):
            findings.append(
                Finding(
                    "ASG-SKILL-003",
                    pf.severity,
                    "skill-security",
                    f"{pf.message} (`{rel_label}`)",
                    pf.segment,
                    pf.remediation,
                )
            )
    elif ext in {".sh", ".bash", ".zsh", ".ps1"}:
        findings.extend(_evaluate_shell_block(text, rel_label, pol, fp.parent))
    return findings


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
                if fp.suffix.lower() in _SCANNABLE_EXTS:
                    files.append(fp)
                    if len(files) >= _MAX_SKILL_FILES:
                        break
            if len(files) >= _MAX_SKILL_FILES:
                break

    for fp in files:
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        raw_findings.extend(_scan_single_file(fp, rel, pol))

    return _finalize_result(f"SCAN_SKILL {root}", raw_findings, pol)
