"""Core data models, policy schema, and JSON/SARIF formatters."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    WARN = "warn"
    HIGH = "high"
    CRITICAL = "critical"


class Decision(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    DENY = "deny"


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    category: str
    message: str
    segment: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "category": self.category,
            "message": self.message,
            "segment": self.segment,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class GuardPolicy:
    disabled_rules: frozenset[str] = field(default_factory=frozenset)
    warn_only_rules: frozenset[str] = field(default_factory=frozenset)
    block_rules: frozenset[str] = field(default_factory=frozenset)
    protected_containers: frozenset[str] = field(default_factory=frozenset)
    protected_prefixes: tuple[str, ...] = ()
    extra_deny_patterns: tuple[tuple[str, str, str], ...] = ()
    extra_rule_severities: tuple[tuple[str, Severity], ...] = ()
    extra_path_rules: tuple[tuple[str, str, str], ...] = ()
    allowlist_commands: tuple[str, ...] = ()
    allowlist_patterns: tuple[str, ...] = ()
    fail_on_warn: bool = False
    inspect_scripts: bool = True
    inspect_writes: bool = True
    protected_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class GuardResult:
    command: str
    decision: Decision
    findings: tuple[Finding, ...] = ()

    @property
    def blocked(self) -> bool:
        return self.decision is Decision.DENY

    def summary_reason(self) -> str:
        if not self.findings:
            return "Allowed"
        parts = [f"[{f.rule_id}] {f.message}" for f in self.findings]
        rems = [f.remediation for f in self.findings if f.remediation]
        text = "; ".join(parts)
        if rems:
            text += f" | Fix: {rems[0]}"
        return text

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "decision": self.decision.value,
            "blocked": self.blocked,
            "reason": self.summary_reason(),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self, version: str, uri: str = "command.sh") -> dict[str, Any]:
        level_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.WARN: "warning",
            Severity.INFO: "note",
        }
        seen_rules: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for f in self.findings:
            if f.rule_id not in seen_rules:
                short = f"{f.category}: {f.rule_id}"
                seen_rules[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.rule_id.replace("-", ""),
                    "shortDescription": {"text": short},
                    "fullDescription": {"text": f.remediation or f.message},
                    "defaultConfiguration": {"level": level_map[f.severity]},
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": level_map[f.severity],
                    "message": {"text": f"{f.message} ({f.segment})" if f.segment else f.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )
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
                            "rules": list(seen_rules.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
