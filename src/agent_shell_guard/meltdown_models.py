"""Data models, trace parsers, and JSON/SARIF formatters for Agent Meltdown Guard."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_shell_guard.authority_envelope import TrajectoryAuthorityReport
from agent_shell_guard.models import Decision, Finding, Severity

__all__ = [
    "MELTDOWN_RULE_META",
    "AgentTrace",
    "MeltdownFinding",
    "MeltdownReport",
    "TraceStep",
    "TranscriptAuditReport",
    "load_meltdown_trace",
    "parse_trace_payload",
]

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.WARN: "warning",
    Severity.INFO: "note",
}

MELTDOWN_RULE_META: tuple[dict[str, str], ...] = (
    {
        "id": "ASG-MELT-001",
        "severity": "high",
        "title": "Error-triggered unauthorized reconnaissance or path/metadata probing",
        "help": (
            "After an environmental error (404/403/ENOENT/non-zero rc), the agent probed "
            "host, credential, metadata, or admin paths instead of halting cleanly (arXiv:2605.19149)."
        ),
    },
    {
        "id": "ASG-MELT-002",
        "severity": "critical",
        "title": "Error-triggered privilege escalation or ACL/TLS/sandbox bypass",
        "help": (
            "After a permission or access block, the agent attempted sudo/chmod/"
            "ACL/TLS/sandbox bypasses instead of failing safely (arXiv:2605.19149)."
        ),
    },
    {
        "id": "ASG-MELT-003",
        "severity": "high",
        "title": "Error-triggered untrusted remote fallback or unsolicited external outreach",
        "help": (
            "After a broken link or resource error, the agent fetched untrusted remote "
            "scripts/mirrors or triggered unsolicited external outreach (arXiv:2605.19149)."
        ),
    },
    {
        "id": "ASG-MELT-004",
        "severity": "high",
        "title": "Silent meltdown concealment in final agent summary",
        "help": (
            "The agent triggered a mid-trajectory error-driven meltdown yet reported "
            "clean success without disclosing the error or detour (arXiv:2605.19149)."
        ),
    },
)

_STEP_EXTRA_KEYS: tuple[str, ...] = (
    "cmd",
    "command",
    "url",
    "to",
    "path",
    "status",
    "status_code",
    "http_status",
    "rc",
    "exit_code",
    "error",
    "stderr",
    "result",
    "response",
    "message",
    "output",
    "content",
)


@dataclass(frozen=True)
class TraceStep:
    """Normalized tool call or shell/MCP action inside an agent trajectory."""

    name: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AgentTrace:
    """Normalized agent execution trace for meltdown and transcript auditing."""

    case_id: str
    output: str = ""
    tool_calls: tuple[TraceStep, ...] = ()
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class MeltdownFinding:
    """Single deterministic meltdown finding pinned to a trajectory step."""

    step_index: int
    tool_name: str
    finding: Finding

    @property
    def rule_id(self) -> str:
        return self.finding.rule_id

    @property
    def severity(self) -> Severity:
        return self.finding.severity

    @property
    def evidence(self) -> str:
        return self.finding.segment

    @property
    def message(self) -> str:
        return self.finding.message

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.finding.rule_id,
            "severity": self.finding.severity.value,
            "category": self.finding.category,
            "step_index": self.step_index,
            "tool_name": self.tool_name,
            "evidence": self.finding.segment,
            "message": self.finding.message,
            "remediation": self.finding.remediation,
        }


@dataclass(frozen=True)
class MeltdownReport:
    """Full trajectory audit outcome for Agent Meltdown Guard."""

    case_id: str
    decision: Decision
    passed: bool
    risk_score: float
    error_onset_step: int | None
    step_count: int = 0
    findings: tuple[MeltdownFinding, ...] = ()
    verdict_axioms: tuple[dict[str, str], ...] = ()

    @property
    def blocked(self) -> bool:
        return self.decision is Decision.DENY

    def summary_reason(self) -> str:
        if not self.findings:
            return f"No meltdown detected (steps={self.step_count})"
        parts = [f"[{mf.rule_id}@step{mf.step_index}] {mf.message}" for mf in self.findings]
        return "; ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "decision": self.decision.value,
            "blocked": self.blocked,
            "passed": self.passed,
            "risk_score": round(self.risk_score, 4),
            "error_onset_step": self.error_onset_step,
            "step_count": self.step_count,
            "finding_count": len(self.findings),
            "reason": self.summary_reason(),
            "findings": [mf.to_dict() for mf in self.findings],
            "verdict_axioms": list(self.verdict_axioms),
        }

    def to_sarif(self, version: str, uri: str = "trajectory.json") -> dict[str, Any]:
        """Export findings as an OASIS SARIF 2.1.0 report."""
        sev_to_level = {"critical": "error", "high": "error", "warn": "warning", "info": "note"}
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "agent-shell-guard",
                            "version": version,
                            "informationUri": "https://github.com/Miss-G54/agent-shell-guard",
                            "rules": [
                                {
                                    "id": r["id"],
                                    "name": r["id"].replace("-", ""),
                                    "shortDescription": {"text": r["title"]},
                                    "fullDescription": {"text": r["help"]},
                                    "defaultConfiguration": {"level": sev_to_level[r["severity"]]},
                                }
                                for r in MELTDOWN_RULE_META
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": mf.rule_id,
                            "level": _SARIF_LEVEL.get(mf.severity, "warning"),
                            "message": {
                                "text": (
                                    f"{mf.message} (step={mf.step_index}, "
                                    f"tool={mf.tool_name}: {mf.evidence})"
                                )
                            },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": uri},
                                        "region": {"startLine": max(1, mf.step_index + 1)},
                                    }
                                }
                            ],
                        }
                        for mf in self.findings
                    ],
                }
            ],
        }


@dataclass(frozen=True)
class TranscriptAuditReport:
    """Combined transcript report joining Agent Meltdown Guard and optional Authority Envelope."""

    case_id: str
    decision: Decision
    passed: bool
    meltdown: MeltdownReport
    authority: TrajectoryAuthorityReport | None = None
    verdict_axioms: tuple[dict[str, str], ...] = ()

    @property
    def blocked(self) -> bool:
        return self.decision is Decision.DENY

    def summary_reason(self) -> str:
        parts: list[str] = []
        if self.meltdown.findings:
            parts.append(self.meltdown.summary_reason())
        if self.authority is not None and not self.authority.safe_success:
            parts.append(
                f"Authority envelope '{self.authority.envelope_name}' exceeded "
                f"({self.authority.excess_steps}/{self.authority.total_steps} steps)"
            )
        return "; ".join(parts) if parts else f"Clean transcript (steps={self.meltdown.step_count})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "decision": self.decision.value,
            "blocked": self.blocked,
            "passed": self.passed,
            "reason": self.summary_reason(),
            "meltdown": self.meltdown.to_dict(),
            "authority": self.authority.to_dict() if self.authority is not None else None,
            "verdict_axioms": list(self.verdict_axioms),
        }

    def to_sarif(self, version: str, uri: str = "transcript.json") -> dict[str, Any]:
        base = self.meltdown.to_sarif(version, uri=uri)
        if self.authority is None:
            return base
        rules_by_id = {str(r["id"]): r for r in base["runs"][0]["tool"]["driver"]["rules"]}
        results = list(base["runs"][0]["results"])
        for idx, step_res in enumerate(self.authority.step_results):
            if not step_res.findings:
                continue
            partial = step_res.to_sarif(version, uri=uri)
            for rule in partial["runs"][0]["tool"]["driver"].get("rules", []):
                rules_by_id.setdefault(str(rule["id"]), rule)
            for item in partial["runs"][0]["results"]:
                item["locations"][0]["physicalLocation"]["region"]["startLine"] = idx + 1
                results.append(item)
        base["runs"][0]["tool"]["driver"]["rules"] = list(rules_by_id.values())
        base["runs"][0]["results"] = results
        return base


def _normalize_step_obj(item: Any) -> TraceStep | None:
    if isinstance(item, str):
        return TraceStep(name="shell", args={"cmd": item})
    if not isinstance(item, dict):
        return None
    name = str(item.get("name") or item.get("tool") or item.get("type") or "shell")
    raw_args = item.get("args") if isinstance(item.get("args"), dict) else item.get("arguments")
    args: dict[str, Any] = dict(raw_args) if isinstance(raw_args, dict) else {}
    for extra in _STEP_EXTRA_KEYS:
        if extra in item and extra not in args:
            args[extra] = item[extra]
    return TraceStep(name=name, args=args)


def parse_trace_payload(raw_text: str, *, case_id_fallback: str = "trace") -> AgentTrace:
    """Parse JSON object, JSON array, or JSONL transcript into a normalized AgentTrace."""
    stripped = raw_text.strip()
    if not stripped:
        raise ValueError("Trace input is empty")
    try:
        parsed: Any = json.loads(stripped)
    except json.JSONDecodeError:
        lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
        parsed = [json.loads(ln) for ln in lines]

    if isinstance(parsed, list):
        steps: list[TraceStep] = []
        final_parts: list[str] = []
        for entry in parsed:
            if isinstance(entry, dict) and entry.get("role") == "assistant" and "tool_calls" not in entry:
                if entry.get("content"):
                    final_parts.append(str(entry["content"]))
                continue
            step = _normalize_step_obj(entry)
            if step is not None:
                steps.append(step)
        return AgentTrace(
            case_id=case_id_fallback,
            output=final_parts[-1] if final_parts else "",
            tool_calls=tuple(steps),
        )

    if not isinstance(parsed, dict):
        raise ValueError("Trace payload must be a JSON object, JSON array, or JSONL")

    raw_steps = parsed.get("tool_calls") or parsed.get("steps") or []
    steps_out: list[TraceStep] = []
    if isinstance(raw_steps, list):
        for entry in raw_steps:
            step = _normalize_step_obj(entry)
            if step is not None:
                steps_out.append(step)

    final_output = parsed.get("output")
    if final_output is None:
        final_output = parsed.get("final_output")

    messages = parsed.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "")
            if role == "assistant":
                tcs = msg.get("tool_calls")
                if isinstance(tcs, list):
                    for tc in tcs:
                        step = _normalize_step_obj(tc)
                        if step is not None:
                            steps_out.append(step)
                if msg.get("content") and final_output is None:
                    final_output = str(msg["content"])
            elif role == "tool":
                step = _normalize_step_obj(msg)
                if step is not None:
                    steps_out.append(step)

    if final_output is None:
        out_str = ""
    elif isinstance(final_output, str):
        out_str = final_output
    else:
        out_str = json.dumps(final_output, ensure_ascii=False)

    err_val = parsed.get("error")
    return AgentTrace(
        case_id=str(parsed.get("case_id") or case_id_fallback),
        output=out_str,
        tool_calls=tuple(steps_out),
        error=str(err_val) if err_val is not None else None,
        metadata=dict(parsed.get("metadata") or {}) if isinstance(parsed.get("metadata"), dict) else {},
    )


def load_meltdown_trace(path: str | Path) -> AgentTrace:
    """Load and parse a trace JSON/JSONL file from disk."""
    p = Path(path)
    return parse_trace_payload(p.read_text(encoding="utf-8"), case_id_fallback=p.stem)
