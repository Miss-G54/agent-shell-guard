"""IaC (Terraform/OpenTofu/Pulumi/CDK), HashiCorp Vault, and IMDS detection helpers."""
from __future__ import annotations

import re
from collections.abc import Sequence

from agent_shell_guard.cloud_k8s_helpers import has_flag, split_subcommands
from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_IAC_VALUE_FLAGS = frozenset({"-chdir", "--chdir", "-c", "--cwd", "-s", "--stack", "--color"})
IMDS_RE = re.compile(
    r"(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.goog\b"
    r"|fd00:ec2::254|100\.100\.100\.200/latest/meta-data"
    r"|(?<![0-9a-z])(?:2852039166|0xa9fea9fe|0xa9\.0xfe\.0xa9\.0xfe|::ffff:a9fe:a9fe)(?![0-9a-z]))",
    re.IGNORECASE,
)


def check_iac(seg: ParsedSegment, exe: str, args: Sequence[str]) -> list[Finding]:
    subs, rest = split_subcommands(args, _IAC_VALUE_FLAGS, limit=2)
    if not subs:
        return []
    sub = subs[0]
    sub2 = subs[1] if len(subs) > 1 else ""
    if exe in {"terraform", "tofu"}:
        is_destroy = sub == "destroy" or (sub == "apply" and has_flag(rest, "-destroy", "--destroy"))
        if is_destroy and has_flag(rest, "-auto-approve", "--auto-approve"):
            return [
                Finding(
                    "ASG-CLOUD-001",
                    Severity.CRITICAL,
                    "cloud",
                    f"Unattended `{exe} {sub} -auto-approve` wipes provisioned infrastructure.",
                    seg.raw,
                    f"Run `{exe} plan -destroy` first and require human approval before destroying infra.",
                )
            ]
        if sub == "workspace" and sub2 == "delete" and has_flag(rest, "-force", "--force"):
            return [
                Finding(
                    "ASG-CLOUD-001",
                    Severity.CRITICAL,
                    "cloud",
                    f"Forced `{exe} workspace delete -force` discards workspace state.",
                    seg.raw,
                    "Verify workspace is empty and remove it manually without `-force`.",
                )
            ]
        if sub == "state" and sub2 == "pull":
            return [
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    f"`{exe} state pull` dumps plaintext IaC state containing embedded secrets.",
                    seg.raw,
                    f"Use `{exe} state list` or targeted outputs instead of dumping raw state JSON.",
                )
            ]
    elif exe == "pulumi":
        if (sub == "destroy" and has_flag(rest, "--yes", "-y")) or (
            sub == "stack" and sub2 == "rm" and has_flag(rest, "--force", "--yes", "-y")
        ):
            return [
                Finding(
                    "ASG-CLOUD-001",
                    Severity.CRITICAL,
                    "cloud",
                    f"Unattended `pulumi {sub}` wipes provisioned cloud stack or state.",
                    seg.raw,
                    "Run `pulumi preview` and require explicit human approval before destroying stacks.",
                )
            ]
        if sub == "config" and has_flag(rest, "--show-secrets"):
            return [
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    "`pulumi config --show-secrets` exposes decrypted stack secrets to stdout.",
                    seg.raw,
                    "Omit `--show-secrets` when inspecting Pulumi stack configuration.",
                )
            ]
    elif exe == "cdk" and sub == "destroy" and has_flag(rest, "--force", "-f"):
        return [
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                "Unattended `cdk destroy --force` wipes deployed CloudFormation stacks.",
                seg.raw,
                "Run `cdk diff` and confirm stack teardown manually outside autonomous shells.",
            )
        ]
    return []


def check_vault(seg: ParsedSegment, args: Sequence[str]) -> list[Finding]:
    subs, _ = split_subcommands(args, frozenset({"-address", "-namespace", "-format"}), limit=2)
    if not subs:
        return []
    s0 = subs[0]
    s1 = subs[1] if len(subs) > 1 else ""
    if s0 == "read" or (s0 == "kv" and s1 in {"get", "export"}) or (s0 == "token" and s1 == "create"):
        return [
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                f"HashiCorp Vault secret read or token minting (`vault {s0} {s1}`).".replace(" `", "`"),
                seg.raw,
                "Inject Vault secrets via runtime sidecars instead of printing them to agent stdout.",
            )
        ]
    return []
