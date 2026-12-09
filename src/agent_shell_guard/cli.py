"""Command-line interface for agent-shell-guard (`agent-shell-guard` / `asg`)."""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from agent_shell_guard import __version__
from agent_shell_guard.engine import (
    discover_policy_path,
    evaluate_command,
    evaluate_hook_payload,
    load_policy,
)
from agent_shell_guard.explain import explain_command, format_explain_text
from agent_shell_guard.models import GuardPolicy
from agent_shell_guard.rules import BUILTIN_RULES
from agent_shell_guard.shim import render_shim, write_shim
from agent_shell_guard.skill_scanner import scan_skill_path

_POLICY_HELP = (
    "Path to JSON or TOML policy file (`.agent-shell-guard.toml`, `pyproject.toml`, `policy.json`), "
    "or `auto` to discover in the current directory."
)


def _load_effective_policy(
    policy_path: str | None, strict: bool, *, no_inspect_scripts: bool = False
) -> GuardPolicy:
    if policy_path == "auto":
        found = discover_policy_path()
        base = load_policy(found) if found is not None else GuardPolicy()
    elif policy_path:
        base = load_policy(policy_path)
    else:
        base = GuardPolicy()
    fail_warn = True if strict else base.fail_on_warn
    inspect_scripts = False if no_inspect_scripts else base.inspect_scripts
    if fail_warn != base.fail_on_warn or inspect_scripts != base.inspect_scripts:
        return dataclasses.replace(base, fail_on_warn=fail_warn, inspect_scripts=inspect_scripts)
    return base


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-shell-guard",
        description="Zero-dependency deterministic shell guard & PreToolUse hook for AI coding agents.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"agent-shell-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Evaluate a single shell command string.")
    p_check.add_argument("cmd", help="Shell command string to inspect (use '-' to read from stdin).")
    p_check.add_argument("--policy", help=_POLICY_HELP)
    p_check.add_argument("--strict", action="store_true", help="Treat WARN findings as DENY.")
    p_check.add_argument(
        "--no-inspect-scripts",
        action="store_true",
        help="Disable write-then-execute inspection of referenced local shell scripts.",
    )
    p_check.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON result.")
    p_check.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 report.")

    p_explain = sub.add_parser(
        "explain",
        help="Show step-by-step tokenization, deobfuscation, and rule-evaluation trace for a command.",
    )
    p_explain.add_argument("cmd", help="Shell command string to trace (use '-' to read from stdin).")
    p_explain.add_argument("--policy", help=_POLICY_HELP)
    p_explain.add_argument("--strict", action="store_true", help="Treat WARN findings as DENY.")
    p_explain.add_argument(
        "--no-inspect-scripts",
        action="store_true",
        help="Disable disk inspection of referenced local scripts.",
    )
    p_explain.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON trace.")

    p_hook = sub.add_parser("hook", help="Run as a PreToolUse JSON stdin/stdout hook.")
    p_hook.add_argument("--policy", help=_POLICY_HELP)
    p_hook.add_argument("--strict", action="store_true", help="Treat WARN findings as DENY.")
    p_hook.add_argument(
        "--no-inspect-scripts",
        action="store_true",
        help="Disable disk inspection of referenced shell scripts.",
    )
    p_hook.add_argument(
        "--format",
        choices=("generic", "claude", "gemini", "cursor", "codex"),
        default="generic",
        help="Hook output schema ('generic', 'claude', 'gemini', 'cursor', 'codex').",
    )

    p_audit = sub.add_parser("audit", help="Audit a shell script or command log line-by-line.")
    p_audit.add_argument("file", help="Path to script/log file (use '-' for stdin).")
    p_audit.add_argument("--policy", help=_POLICY_HELP)
    p_audit.add_argument("--strict", action="store_true", help="Treat WARN findings as DENY.")
    p_audit.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")

    p_rules = sub.add_parser("rules", help="List built-in guard rules.")
    p_rules.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON rule catalog.")

    p_shim = sub.add_parser("shim", help="Generate an executable PATH wrapper shim for a binary.")
    p_shim.add_argument("binary", help="Binary name to wrap (e.g. 'docker', 'git', 'rm').")
    p_shim.add_argument("--real-bin", help="Absolute path to the real underlying executable.")
    p_shim.add_argument("--policy", help="Optional path to JSON/TOML policy file enforced by the shim.")
    p_shim.add_argument("--out", help="Output file path (writes executable 0755 file; omit for stdout).")
    p_shim.add_argument("--strict", action="store_true", help="Treat WARN findings as DENY inside the shim.")

    p_skill = sub.add_parser(
        "scan-skill",
        help="Scan a SKILL.md, MCP JSON manifest, or skill folder for stego, poisoning, and risky code.",
    )
    p_skill.add_argument("target", help="Path to SKILL.md, MCP manifest JSON, or skill directory.")
    p_skill.add_argument("--policy", help=_POLICY_HELP)
    p_skill.add_argument("--strict", action="store_true", help="Treat WARN findings as DENY.")
    p_skill.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON result.")
    p_skill.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 report.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        if args.as_json:
            payload = [
                {
                    "rule_id": r.rule_id,
                    "title": r.title,
                    "severity": r.severity.value,
                    "category": r.category,
                    "description": r.description,
                }
                for r in BUILTIN_RULES
            ]
            print(json.dumps(payload, indent=2))
        else:
            for r in BUILTIN_RULES:
                print(f"{r.rule_id:15s} [{r.severity.value.upper():8s}] {r.title} — {r.description}")
        return 0

    if args.command == "shim":
        if args.out:
            dest = write_shim(
                args.binary,
                output_path=args.out,
                real_bin=args.real_bin,
                policy_path=args.policy,
                strict=args.strict,
            )
            print(f"Wrote executable shim: {dest}")
        else:
            print(
                render_shim(
                    args.binary,
                    real_bin=args.real_bin,
                    policy_path=args.policy,
                    strict=args.strict,
                ),
                end="",
            )
        return 0

    try:
        policy = _load_effective_policy(
            args.policy,
            args.strict,
            no_inspect_scripts=bool(getattr(args, "no_inspect_scripts", False)),
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"agent-shell-guard: policy error: {exc}\n")
        return 2

    if args.command == "check":
        cmd = sys.stdin.read() if args.cmd == "-" else args.cmd
        res = evaluate_command(cmd, policy=policy)
        if args.sarif:
            print(json.dumps(res.to_sarif(__version__), indent=2))
        elif args.as_json:
            print(json.dumps(res.to_dict(), indent=2))
        else:
            print(f"[{res.decision.value.upper()}] {res.summary_reason()}")
        return 1 if res.blocked else 0

    if args.command == "explain":
        cmd = sys.stdin.read() if args.cmd == "-" else args.cmd
        trace = explain_command(cmd, policy=policy)
        if args.as_json:
            print(json.dumps(trace.to_dict(), indent=2))
        else:
            print(format_explain_text(trace))
        return 1 if trace.result.blocked else 0

    if args.command == "hook":
        raw = sys.stdin.read().strip()
        try:
            payload = json.loads(raw) if raw else {}
            if not isinstance(payload, dict):
                payload = {}
        except json.JSONDecodeError:
            payload = {}
        out, _ = evaluate_hook_payload(payload, policy=policy, hook_format=args.format)
        print(json.dumps(out))
        return 0

    if args.command == "audit":
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        flagged: list[dict[str, object]] = []
        blocked_any = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            res = evaluate_command(stripped, policy=policy)
            if res.findings:
                if res.blocked:
                    blocked_any = True
                flagged.append({"line": lineno, **res.to_dict()})
        if args.as_json:
            print(json.dumps({"file": args.file, "flagged": flagged, "blocked": blocked_any}, indent=2))
        else:
            if not flagged:
                print(f"[PASS] {args.file}: no flagged commands")
            for item in flagged:
                print(f"line {item['line']}: [{str(item['decision']).upper()}] {item['reason']}")
        return 1 if blocked_any else 0

    if args.command == "scan-skill":
        try:
            res = scan_skill_path(args.target, policy=policy)
        except OSError as exc:
            sys.stderr.write(f"agent-shell-guard: scan-skill error: {exc}\n")
            return 2
        if args.sarif:
            print(json.dumps(res.to_sarif(__version__), indent=2))
        elif args.as_json:
            print(json.dumps(res.to_dict(), indent=2))
        else:
            print(f"[{res.decision.value.upper()}] {res.summary_reason()}")
        return 1 if res.blocked else 0

    return 2
