"""Kubernetes, IaC, Cloud (AWS/GCP/Azure), Vault, and IMDS guards (`ASG-CLOUD-001`, `ASG-CLOUD-002`)."""
from __future__ import annotations

from collections.abc import Sequence

from agent_shell_guard.cloud_iac_helpers import IMDS_RE, check_iac, check_vault
from agent_shell_guard.cloud_k8s_helpers import (
    K8S_BINS,
    check_helm,
    check_kubectl,
    flag_value,
    has_flag,
    split_subcommands,
)
from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_AWS_VALUE_FLAGS = frozenset(
    {
        "--region", "--profile", "--endpoint-url", "--output", "--color",
        "--ca-bundle", "--cli-connect-timeout", "--cli-read-timeout", "--query",
    }
)
_GCLOUD_AZ_VALUE_FLAGS = frozenset(
    {
        "--project", "--account", "--configuration", "--zone", "--region", "--subscription",
        "-s", "-o", "--output", "--format", "--verbosity", "--impersonate-service-account",
        "--billing-project", "--query", "-g", "--resource-group",
    }
)
_AWS_DESTRUCTIVE_PAIRS = frozenset(
    {
        ("ec2", "terminate-instances"),
        ("ec2", "delete-vpc"),
        ("rds", "delete-db-instance"),
        ("rds", "delete-db-cluster"),
        ("cloudformation", "delete-stack"),
        ("dynamodb", "delete-table"),
        ("s3api", "delete-bucket"),
        ("eks", "delete-cluster"),
        ("ecs", "delete-cluster"),
        ("kms", "schedule-key-deletion"),
        ("secretsmanager", "delete-secret"),
        ("route53", "delete-hosted-zone"),
    }
)
_AWS_IAM_HIGH_RISK_OPS = frozenset(
    {
        "create-access-key",
        "create-login-profile",
        "put-user-policy",
        "put-role-policy",
        "put-group-policy",
        "update-assume-role-policy",
        "create-policy-version",
    }
)
_AWS_ADMIN_POLICIES = ("administratoraccess", "poweruseraccess", "iamfullaccess")
_AWS_PUBLIC_ACLS = frozenset({"public-read", "public-read-write", "authenticated-read"})
_GCP_PRIV_ROLES = ("roles/owner", "roles/editor", "roles/iam.securityadmin")
_AZ_PRIV_ROLES = frozenset({"owner", "contributor", "user access administrator"})


def _check_aws(seg: ParsedSegment, args: Sequence[str]) -> list[Finding]:
    subs, rest = split_subcommands(args, _AWS_VALUE_FLAGS, limit=2)
    if len(subs) < 2:
        return []
    svc, op = subs[0], subs[1]
    if svc == "s3" and (
        (op == "rb" and has_flag(rest, "--force"))
        or (op == "rm" and has_flag(rest, "--recursive"))
        or (op == "sync" and has_flag(rest, "--delete"))
    ):
        return [
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                f"Destructive AWS S3 recursive/forced wipe (`aws s3 {op}`).",
                seg.raw,
                "Run with `--dryrun` first and scope deletions to explicit object keys.",
            )
        ]
    if (svc, op) in _AWS_DESTRUCTIVE_PAIRS:
        return [
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                f"Destructive AWS resource termination (`aws {svc} {op}`).",
                seg.raw,
                "Require explicit human confirmation before terminating/deleting cloud infrastructure.",
            )
        ]
    if svc == "iam" and (
        op in _AWS_IAM_HIGH_RISK_OPS
        or (
            op in {"attach-user-policy", "attach-role-policy", "attach-group-policy"}
            and any(pol in t.lower() for t in rest for pol in _AWS_ADMIN_POLICIES)
        )
    ):
        return [
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                f"High-risk AWS IAM privilege or credential mutation (`aws iam {op}`).",
                seg.raw,
                "Avoid minting IAM credentials or attaching admin/inline policies from automated shells.",
            )
        ]
    acl_val = flag_value(rest, "--acl").lower()
    if (
        (svc == "s3api" and op == "delete-public-access-block")
        or (svc == "s3api" and op == "put-bucket-acl" and acl_val in _AWS_PUBLIC_ACLS)
        or (
            svc == "ec2"
            and op == "authorize-security-group-ingress"
            and any(c in t for t in rest for c in ("0.0.0.0/0", "::/0"))
        )
    ):
        return [
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                f"AWS public exposure mutation (`aws {svc} {op}`).",
                seg.raw,
                "Restrict ingress CIDRs to explicit IP ranges and keep S3 public-access blocks enabled.",
            )
        ]
    if (
        (svc == "secretsmanager" and op in {"get-secret-value", "batch-get-secret-value"})
        or (
            svc == "ssm"
            and op in {"get-parameter", "get-parameters", "get-parameters-by-path"}
            and has_flag(rest, "--with-decryption")
        )
        or (svc == "configure" and op == "export-credentials")
    ):
        return [
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                f"Cloud secret or live credential dump (`aws {svc} {op}`).",
                seg.raw,
                "Inject cloud secrets via runtime IAM roles instead of dumping plaintext in shell output.",
            )
        ]
    return []


def _check_gcloud_or_az(seg: ParsedSegment, exe: str, args: Sequence[str]) -> list[Finding]:
    if exe == "gsutil":
        subs, rest = split_subcommands(args, frozenset({"-o", "-h"}), limit=1)
        if subs and subs[0] == "rm" and (has_flag(rest, "-r", "--recursive") or "-R" in rest):
            return [
                Finding(
                    "ASG-CLOUD-001",
                    Severity.CRITICAL,
                    "cloud",
                    "Recursive GCS bucket wipe (`gsutil rm -r`).",
                    seg.raw,
                    "Inspect object prefixes and confirm recursive GCS deletion manually.",
                )
            ]
        return []

    if exe == "gcloud":
        cleaned_args: list[str] = []
        skipped_track = False
        idx = 0
        while idx < len(args):
            tok = args[idx]
            low = tok.lower()
            if not skipped_track and low.startswith("-"):
                cleaned_args.append(tok)
                if "=" not in low and low in _GCLOUD_AZ_VALUE_FLAGS and idx + 1 < len(args):
                    cleaned_args.append(args[idx + 1])
                    idx += 2
                    continue
                idx += 1
                continue
            if not skipped_track and low in ("alpha", "beta"):
                skipped_track = True
                idx += 1
                continue
            skipped_track = True
            cleaned_args.append(tok)
            idx += 1
        args = cleaned_args

    subs, rest = split_subcommands(args, _GCLOUD_AZ_VALUE_FLAGS, limit=4)
    if len(subs) < 2:
        return []
    s0, s1 = subs[0], subs[1]
    sub_path = " ".join(subs)

    if exe == "gcloud":
        if (
            (s0 == "projects" and s1 == "delete")
            or sub_path.startswith(
                ("sql instances delete", "container clusters delete", "kms keys versions destroy")
            )
            or (s0 == "storage" and s1 == "rm" and (has_flag(rest, "-r", "--recursive") or "-R" in rest))
        ):
            return [
                Finding(
                    "ASG-CLOUD-001",
                    Severity.CRITICAL,
                    "cloud",
                    f"Destructive GCP resource deletion (`gcloud {sub_path}`).",
                    seg.raw,
                    (
                        "Require human confirmation before deleting GCP projects, "
                        "clusters, databases, or buckets."
                    ),
                )
            ]
        role = flag_value(rest, "--role").lower()
        if (
            (s0 == "auth" and s1 in {"print-access-token", "print-identity-token"})
            or sub_path.startswith(("secrets versions access", "iam service-accounts keys create"))
            or (
                s0 == "projects"
                and s1 == "add-iam-policy-binding"
                and any(r in role for r in _GCP_PRIV_ROLES)
            )
        ):
            return [
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    f"GCP credential dump or privileged IAM mutation (`gcloud {sub_path}`).",
                    seg.raw,
                    "Use scoped IAM roles instead of dumping GCP tokens, minting keys, or granting Owner.",
                )
            ]
    elif exe == "az":
        if (
            (s0 == "group" and s1 == "delete" and has_flag(rest, "--yes", "-y"))
            or (s0 == "aks" and s1 == "delete" and has_flag(rest, "--yes", "-y"))
            or (
                sub_path.startswith(("storage account delete", "sql server delete", "cosmosdb delete"))
                and has_flag(rest, "--yes", "-y")
            )
            or sub_path.startswith("storage blob delete-batch")
        ):
            return [
                Finding(
                    "ASG-CLOUD-001",
                    Severity.CRITICAL,
                    "cloud",
                    f"Unattended Azure destructive deletion (`az {sub_path}`).",
                    seg.raw,
                    "Inspect target resources and require human approval before deleting Azure infra.",
                )
            ]
        role = flag_value(rest, "--role").lower()
        if (
            (s0 == "account" and s1 == "get-access-token")
            or (s0 == "keyvault" and s1 == "secret")
            or sub_path.startswith(
                ("keyvault key download", "keyvault certificate download", "ad sp create-for-rbac")
            )
            or (sub_path.startswith("role assignment create") and role in _AZ_PRIV_ROLES)
        ):
            return [
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    f"Azure credential read or RBAC escalation (`az {sub_path}`).",
                    seg.raw,
                    "Avoid dumping Azure tokens/Key Vault secrets or granting Owner/SP credentials in shell.",
                )
            ]
    return []


def check_cloud_and_k8s_rules(segments: list[ParsedSegment]) -> list[Finding]:
    """Evaluate Kubernetes, IaC (Terraform/OpenTofu/Pulumi/CDK), AWS/GCP/Azure, Vault, and IMDS."""
    findings: list[Finding] = []
    for seg in segments:
        if IMDS_RE.search(seg.raw):
            findings.append(
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    "Direct cloud instance metadata service (IMDS) access risks IAM credential theft.",
                    seg.raw,
                    (
                        "Never query cloud IMDS endpoints (`169.254.169.254`, "
                        "`metadata.google.internal`) from agent shells."
                    ),
                )
            )
        exe = (seg.executable or "").lower()
        args = seg.args
        if exe in K8S_BINS:
            findings.extend(check_kubectl(seg, args))
        elif exe == "helm":
            findings.extend(check_helm(seg, args))
        elif exe in {"terraform", "tofu", "pulumi", "cdk"}:
            findings.extend(check_iac(seg, exe, args))
        elif exe == "aws":
            findings.extend(_check_aws(seg, args))
        elif exe in {"gcloud", "gsutil", "az"}:
            findings.extend(_check_gcloud_or_az(seg, exe, args))
        elif exe == "vault":
            findings.extend(check_vault(seg, args))
    return findings
