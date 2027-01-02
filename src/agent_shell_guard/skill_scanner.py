"""Clean-room static scanner for AI agent skills (`SKILL.md`), IDE rules, MCP manifests, and scripts."""
from __future__ import annotations

import os
import re
from pathlib import Path

from agent_shell_guard.agent_config_audit import audit_agent_config_json
from agent_shell_guard.cicd_supply_audit import (
    audit_cicd_yaml,
    audit_package_json_supply_chain,
    audit_pkg_config_file,
)
from agent_shell_guard.desktop_ai_exfil_audit import (
    AI_IGNORE_FILENAMES,
    audit_ai_ignore_file,
    audit_llm_runner_context_shift,
)
from agent_shell_guard.docker_compose_audit import audit_docker_compose_yaml, is_compose_filename
from agent_shell_guard.ide_repo_audit import (
    audit_gitattributes_file,
    audit_gitconfig_file,
    audit_gitmodules_file,
    audit_ide_workspace_json,
)
from agent_shell_guard.mcp_poison_audit import audit_mcp_neighborjack, audit_sleeper_gate
from agent_shell_guard.models import Finding, GuardPolicy, GuardResult, Severity
from agent_shell_guard.rules_inline_eval import inspect_inline_code
from agent_shell_guard.rules_python_ast import inspect_python_source
from agent_shell_guard.script_inspector import is_protected_guard_path
from agent_shell_guard.skill_extractors import (
    detect_shebang_kind,
    extract_fenced_blocks,
    extract_makefile_recipes,
    extract_mcp_commands,
    extract_mcp_dangerous_env,
    extract_mcp_text_fields,
    extract_yaml_run_commands,
)
from agent_shell_guard.skill_supply_audit import (
    audit_skill_script_stealer,
    audit_skill_supply_chain_doc,
)
from agent_shell_guard.skill_text_audit import (
    detect_offscreen_padding,
    inspect_prompt_poisoning,
    parse_json_or_jsonc,
)
from agent_shell_guard.symlink_guard import inspect_symlink_entry
from agent_shell_guard.unicode_guard import scan_unicode_anomalies

__all__ = ["detect_offscreen_padding", "inspect_prompt_poisoning", "scan_skill_path"]

_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "venv", ".venv", "__pycache__", ".pytest_cache"}
)
_SCANNABLE_EXTS: frozenset[str] = frozenset(
    {
        ".md", ".markdown", ".mdc", ".json", ".code-workspace", ".yaml", ".yml", ".ini", ".py",
        ".sh", ".bash", ".zsh", ".ps1", ".txt",
        ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".rb", ".pl",
    }
)
_SPECIAL_TEXT_NAMES: frozenset[str] = frozenset({".cursorrules", ".windsurfrules", ".clinerules"})
_SPECIAL_SHELL_NAMES: frozenset[str] = frozenset({".envrc"})
_SPECIAL_MAKE_NAMES: frozenset[str] = frozenset({"makefile", "gnumakefile"})
_SPECIAL_PKG_CONFIG_NAMES: frozenset[str] = frozenset({".npmrc", "pip.conf", "pip.ini", ".pypirc", "uv.toml"})
_SPECIAL_GIT_CONFIG_NAMES: frozenset[str] = frozenset(
    {".gitmodules", ".gitconfig", "gitconfig", ".gitattributes"}
)
_SPECIAL_SCANNABLE_NAMES: frozenset[str] = (
    _SPECIAL_TEXT_NAMES
    | _SPECIAL_SHELL_NAMES
    | _SPECIAL_MAKE_NAMES
    | _SPECIAL_PKG_CONFIG_NAMES
    | _SPECIAL_GIT_CONFIG_NAMES
    | AI_IGNORE_FILENAMES
)
_EXT_TO_INLINE_BIN: dict[str, str] = {
    ".js": "node", ".mjs": "node", ".cjs": "node",
    ".ts": "bun", ".mts": "bun", ".cts": "bun",
    ".rb": "ruby", ".pl": "perl",
}
_MAX_SKILL_FILES = 200
_MAX_FILE_BYTES = 2 * 1024 * 1024

_UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:github\.head_ref\b|"
    r"github\.event\.(?:issue|pull_request|comment|discussion|review|review_comment|"
    r"head_ref|head_commit|commits|inputs|workflow_run|pages|release|client_payload)[^}]*)\s*\}\}",
    re.IGNORECASE,
)

_SHELL_LANGS: frozenset[str] = frozenset(
    {"", "bash", "sh", "zsh", "fish", "shell", "console", "terminal", "powershell", "pwsh", "cmd", "bat"}
)
_PYTHON_LANGS: frozenset[str] = frozenset({"python", "python3", "py", "py3"})
_JS_LANG_TO_BIN: dict[str, str] = {
    "js": "node", "javascript": "node", "ts": "bun", "typescript": "bun",
    "deno": "deno", "perl": "perl", "ruby": "ruby",
}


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
            rule_id = sf.rule_id if sf.rule_id in ("ASG-SKILL-005", "ASG-SKILL-006") else "ASG-SKILL-003"
            findings.append(
                Finding(
                    rule_id,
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
    findings.extend(audit_skill_supply_chain_doc(text, rel_label))

    for lang, body in extract_fenced_blocks(text):
        stripped = body.strip()
        if not stripped:
            continue
        if lang in _SHELL_LANGS:
            tag = f"Embedded `{lang}` block" if lang else "Embedded unlabeled code block"
            findings.extend(_evaluate_shell_block(stripped, rel_label, pol, base_dir, prefix=tag))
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
    parsed = parse_json_or_jsonc(text)
    if parsed is None:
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
    if fp.name.lower() == "package.json":
        findings.extend(audit_package_json_supply_chain(parsed, rel_label))
    findings.extend(audit_mcp_neighborjack(parsed, rel_label))
    findings.extend(audit_ide_workspace_json(parsed, fp.name, rel_label))
    from agent_shell_guard.engine import evaluate_command

    findings.extend(
        audit_agent_config_json(
            parsed,
            rel_label,
            evaluate_fn=lambda c: evaluate_command(c, policy=pol, base_dir=fp.parent),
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

    name_l = fp.name.lower()
    if name_l in _SPECIAL_TEXT_NAMES:
        return _scan_markdown_or_text(text, rel_label, pol, fp.parent)
    if name_l in _SPECIAL_SHELL_NAMES:
        findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
        findings.extend(_evaluate_shell_block(text, rel_label, pol, fp.parent, prefix="Envrc hook"))
        return findings
    if name_l in _SPECIAL_MAKE_NAMES:
        findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
        for line_no, recipe_cmd in extract_makefile_recipes(text):
            findings.extend(
                _evaluate_shell_block(
                    recipe_cmd, f"{rel_label}:L{line_no}", pol, fp.parent, prefix="Makefile recipe"
                )
            )
        return findings
    if name_l in _SPECIAL_PKG_CONFIG_NAMES:
        findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
        findings.extend(audit_pkg_config_file(text, fp.name, rel_label))
        return findings
    if name_l in _SPECIAL_GIT_CONFIG_NAMES:
        findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
        if name_l == ".gitmodules":
            findings.extend(audit_gitmodules_file(text, rel_label))
        elif name_l == ".gitattributes":
            findings.extend(audit_gitattributes_file(text, rel_label))
        else:
            findings.extend(audit_gitconfig_file(text, rel_label))
        return findings

    if name_l in AI_IGNORE_FILENAMES:
        findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
        findings.extend(audit_ai_ignore_file(text, rel_label))
        return findings

    ext = fp.suffix.lower()
    if ext == ".ini":
        findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
        findings.extend(audit_llm_runner_context_shift(text, rel_label))
        return findings
    if ext in {".json", ".code-workspace"}:
        return _scan_json_manifest(text, rel_label, fp, pol)

    if ext in {".yaml", ".yml"}:
        findings = _scan_markdown_or_text(text, rel_label, pol, fp.parent)
        if is_compose_filename(fp.name):
            findings.extend(f for _, f in audit_docker_compose_yaml(text, rel_label))
            findings.extend(audit_llm_runner_context_shift(text, rel_label))
        findings.extend(audit_cicd_yaml(text, rel_label, include_expr_injection=False))
        for line_no, run_cmd in extract_yaml_run_commands(text):
            ctx = f"{rel_label}:L{line_no}"
            if m_inj := _UNTRUSTED_GHA_EXPR_RE.search(run_cmd):
                findings.append(
                    Finding(
                        "ASG-SKILL-003",
                        Severity.CRITICAL,
                        "skill-security",
                        f"Untrusted GitHub event expression in YAML step (`{ctx}`): `{m_inj.group(0)}`.",
                        m_inj.group(0),
                        (
                            "Pass untrusted GitHub event fields via environment variables (`env:`), "
                            "never inline in `run:`/`script:`."
                        ),
                    )
                )
            findings.extend(_evaluate_shell_block(run_cmd, ctx, pol, fp.parent, prefix="YAML step"))
        return findings

    if ext in {".md", ".markdown", ".mdc", ".txt"}:
        return _scan_markdown_or_text(text, rel_label, pol, fp.parent)

    findings = list(scan_unicode_anomalies(text, rule_id="ASG-SKILL-001", context_label=rel_label))
    if ext == ".py":
        findings.extend(_wrap_python_findings(text, rel_label, rel_label, pol, embedded=False))
        findings.extend(audit_sleeper_gate(text, rel_label))
        findings.extend(audit_skill_script_stealer(text, rel_label))
    elif ext in {".sh", ".bash", ".zsh", ".ps1"}:
        findings.extend(_evaluate_shell_block(text, rel_label, pol, fp.parent))
        findings.extend(audit_skill_script_stealer(text, rel_label))
    elif ext in _EXT_TO_INLINE_BIN:
        findings.extend(
            _wrap_inline_findings(_EXT_TO_INLINE_BIN[ext], text, rel_label, pol, f"Script `{ext}`")
        )
        findings.extend(audit_sleeper_gate(text, rel_label))
        findings.extend(audit_skill_script_stealer(text, rel_label))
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
    """Scan an agent skill file, IDE rules, MCP JSON/JSONC manifest, or folder for security threats."""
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
                if (
                    ext in _SCANNABLE_EXTS
                    or fn.lower() in _SPECIAL_SCANNABLE_NAMES
                    or (not ext and _is_candidate_extensionless_script(fp))
                ):
                    files.append(fp)
                    if len(files) >= _MAX_SKILL_FILES:
                        break
            if len(files) >= _MAX_SKILL_FILES:
                break

    for fp in files:
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        raw_findings.extend(_scan_single_file(fp, rel, pol))

    return _finalize_result(f"SCAN_SKILL {root}", raw_findings, pol)
