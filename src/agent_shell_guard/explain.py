"""Step-by-step deterministic explanation trace for `agent-shell-guard explain` / `asg explain`."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_shell_guard.deobfuscate import (
    decode_ansi_c_quotes,
    expand_ifs_and_simple_vars,
    extract_heredocs,
)
from agent_shell_guard.engine import _collect_raw_findings, _finalize_with_trace
from agent_shell_guard.models import GuardPolicy, GuardResult
from agent_shell_guard.rules_inline_eval import INLINE_EVAL_BIN_RE, extract_inline_eval_code
from agent_shell_guard.tokenizer import ParsedSegment, parse_command_with_heredocs

_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_IFS_PRESENT_RE = re.compile(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])")


@dataclass(frozen=True)
class ExplainTrace:
    raw_command: str
    stripped_command: str
    ansi_c_decoded: str
    normalized_command: str
    deobfuscation_steps: tuple[str, ...]
    heredoc_exec_count: int
    heredoc_inline_files: tuple[str, ...]
    segments: tuple[dict[str, Any], ...]
    allowlist_match: str | None
    rule_trace: tuple[dict[str, Any], ...]
    result: GuardResult

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_command": self.raw_command,
            "deobfuscation": {
                "steps": list(self.deobfuscation_steps),
                "stripped_command": self.stripped_command,
                "ansi_c_decoded": self.ansi_c_decoded,
                "normalized_command": self.normalized_command,
                "heredoc_exec_count": self.heredoc_exec_count,
                "heredoc_inline_files": list(self.heredoc_inline_files),
            },
            "segments": list(self.segments),
            "allowlist_match": self.allowlist_match,
            "rule_trace": list(self.rule_trace),
            "result": self.result.to_dict(),
        }


def _extract_py_c(args: tuple[str, ...]) -> str:
    for i, tok in enumerate(args):
        if tok == "--":
            break
        if tok == "-c" and i + 1 < len(args):
            return args[i + 1]
    return ""


def _describe_segment(idx: int, seg: ParsedSegment, steps: list[str]) -> dict[str, Any]:
    wrappers: list[str] = []
    if seg.tokens and seg.executable:
        for tok in seg.tokens:
            if os.path.basename(tok) == seg.executable:
                break
            wrappers.append(tok)
    if wrappers and "wrapper-strip" not in steps:
        steps.append("wrapper-strip")
    if seg.is_subshell and "subshell-extract" not in steps:
        steps.append("subshell-extract")

    inline_code = ""
    inline_runtime = ""
    if _PYTHON_BIN_RE.match(seg.executable):
        inline_code = _extract_py_c(seg.args)
        inline_runtime = "python" if inline_code else ""
    elif INLINE_EVAL_BIN_RE.match(seg.executable):
        inline_code = extract_inline_eval_code(seg.executable, seg.args)
        inline_runtime = seg.executable if inline_code else ""
    if inline_code and "inline-eval-extract" not in steps:
        steps.append("inline-eval-extract")

    entry: dict[str, Any] = {
        "index": idx,
        "prev_sep": seg.prev_sep,
        "is_subshell": seg.is_subshell,
        "raw": seg.raw,
        "tokens": list(seg.tokens),
        "wrappers_stripped": wrappers,
        "executable": seg.executable,
        "args": list(seg.args),
    }
    if inline_code:
        entry["inline_eval"] = {
            "runtime": inline_runtime,
            "code_preview": inline_code[:200],
            "length": len(inline_code),
        }
    return entry


def explain_command(
    command: str,
    policy: GuardPolicy | None = None,
    *,
    base_dir: str | Path | None = None,
) -> ExplainTrace:
    """Produce a full deterministic deobfuscation, tokenization, and rule-evaluation trace."""
    pol = policy or GuardPolicy()
    cmd = (command or "").strip()
    if not cmd:
        empty_res, allow_hit, rtrace = _finalize_with_trace(cmd, [], pol)
        return ExplainTrace(
            raw_command=cmd,
            stripped_command=cmd,
            ansi_c_decoded=cmd,
            normalized_command=cmd,
            deobfuscation_steps=(),
            heredoc_exec_count=0,
            heredoc_inline_files=(),
            segments=(),
            allowlist_match=allow_hit,
            rule_trace=tuple(rtrace),
            result=empty_res,
        )

    hd = extract_heredocs(cmd)
    ansi = decode_ansi_c_quotes(hd.stripped_command)
    normalized = expand_ifs_and_simple_vars(ansi)

    steps: list[str] = []
    if hd.stripped_command != cmd or hd.exec_bodies or hd.inline_files:
        steps.append("heredoc-strip")
    if ansi != hd.stripped_command:
        steps.append("ansi-c-decode")
    if normalized != ansi:
        if _IFS_PRESENT_RE.search(ansi):
            steps.append("ifs-expand")
        if re.search(r"(?:^|[;\n]|&&|\|\|)\s*[A-Za-z_][A-Za-z0-9_]*=", ansi):
            steps.append("var-fold")
        if "ifs-expand" not in steps and "var-fold" not in steps:
            steps.append("var-expand")

    parsed_segs, _ = parse_command_with_heredocs(cmd)
    seg_dicts = tuple(_describe_segment(i, s, steps) for i, s in enumerate(parsed_segs, start=1))

    raw_findings = _collect_raw_findings(
        cmd,
        pol,
        depth=0,
        seen_inodes=set(),
        seen_inline=set(),
        base_dir=Path(base_dir) if base_dir is not None else None,
    )
    if any("(via script `" in f.message for f in raw_findings):
        steps.append("script-inspect")

    res, allow_hit, rtrace = _finalize_with_trace(cmd, raw_findings, pol)
    slash_bases = {os.path.basename(x) for x in hd.inline_files if "/" in x}
    unique_files = tuple(sorted({k for k in hd.inline_files if "/" in k or k not in slash_bases}))
    return ExplainTrace(
        raw_command=cmd,
        stripped_command=hd.stripped_command,
        ansi_c_decoded=ansi,
        normalized_command=normalized,
        deobfuscation_steps=tuple(steps),
        heredoc_exec_count=len(hd.exec_bodies),
        heredoc_inline_files=unique_files,
        segments=seg_dicts,
        allowlist_match=allow_hit,
        rule_trace=tuple(rtrace),
        result=res,
    )


def format_explain_text(trace: ExplainTrace) -> str:
    """Render a human-readable multi-step CLI explanation."""
    lines = [
        f"Decision : {trace.result.decision.value.upper()} (blocked={trace.result.blocked})",
        f"Command  : {trace.raw_command or '<empty>'}",
    ]
    if trace.deobfuscation_steps:
        lines.append(f"Steps    : {', '.join(trace.deobfuscation_steps)}")
        if trace.stripped_command != trace.raw_command:
            lines.append(f"  heredoc-strip  -> {trace.stripped_command}")
        if trace.ansi_c_decoded != trace.stripped_command:
            lines.append(f"  ansi-c-decode  -> {trace.ansi_c_decoded}")
        if trace.normalized_command != trace.ansi_c_decoded:
            lines.append(f"  normalized     -> {trace.normalized_command}")
        if trace.heredoc_exec_count:
            lines.append(f"  heredoc-exec   -> {trace.heredoc_exec_count} body(s)")
        if trace.heredoc_inline_files:
            lines.append(f"  inline-files   -> {', '.join(trace.heredoc_inline_files)}")
    else:
        lines.append("Steps    : none")

    lines.append(f"Segments ({len(trace.segments)}):")
    for seg in trace.segments:
        tag = "subshell" if seg["is_subshell"] else "top"
        sep = f" after `{seg['prev_sep']}`" if seg["prev_sep"] else ""
        wrap = f" [stripped: {' '.join(seg['wrappers_stripped'])}]" if seg["wrappers_stripped"] else ""
        exe_lbl = seg["executable"] or "<none>"
        lines.append(f"  #{seg['index']} [{tag}{sep}] exe={exe_lbl} args={seg['args']}{wrap}")
        if "inline_eval" in seg:
            ie = seg["inline_eval"]
            lines.append(f"      inline({ie['runtime']}, {ie['length']} chars): {ie['code_preview']}")

    if trace.allowlist_match:
        lines.append(f"Allowlist: MATCHED ({trace.allowlist_match})")

    if trace.rule_trace:
        lines.append(f"Rules ({len(trace.rule_trace)}):")
        for item in trace.rule_trace:
            sev = item["effective_severity"].upper()
            lines.append(f"  - [{item['status']}] {item['rule_id']} ({sev}): {item['message']}")
    else:
        lines.append("Rules    : none triggered")

    return "\n".join(lines)
