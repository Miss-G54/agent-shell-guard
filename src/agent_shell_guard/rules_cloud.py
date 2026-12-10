"""Kubernetes, IaC, and Cloud destructive/privilege-escalation guards (`ASG-CLOUD-001`, `ASG-CLOUD-002`)."""
from __future__ import annotations

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_K8S_BINS = frozenset({"kubectl", "oc"})
_PROTECTED_NS = frozenset({"kube-system", "kube-public", "kube-node-lease", "prod", "production", "default"})
_SECRET_DUMP_FMTS = ("yaml", "json", "jsonpath", "go-template")
_DESTRUCTIVE_K8S_RES = frozenset({
    "namespace",
    "ns",
    "namespaces",
    "pvc",
    "persistentvolumeclaim",
    "persistentvolumeclaims",
    "pv",
    "persistentvolume",
})


def _has_flag(tokens: list[str], *flags: str) -> bool:
    for tok in tokens:
        low = tok.lower()
        for fl in flags:
            if low == fl or low.startswith(fl + "="):
                return True
    return False


def _flag_value(tokens: list[str], *flags: str) -> str:
    for idx, tok in enumerate(tokens):
        low = tok.lower()
        for fl in flags:
            if low == fl and idx + 1 < len(tokens):
                return tokens[idx + 1].strip()
            if low.startswith(fl + "="):
                return tok.split("=", 1)[1].strip()
    return ""


def _has_short_tty_flag(tokens: list[str]) -> bool:
    for tok in tokens:
        if tok == "--":
            break
        if tok == "--tty":
            return True
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1 and "t" in tok[1:]:
            return True
    return False


def _check_kubectl(seg: ParsedSegment, args: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    if not args:
        return findings
    sub = args[0].lower()
    rest = args[1:]
    rest_low = [t.lower() for t in rest]

    if sub == "delete":
        all_ns = _has_flag(rest, "-a", "--all-namespaces") or "-A" in rest
        has_all = _has_flag(rest, "--all")
        res_hit = any(t in _DESTRUCTIVE_K8S_RES for t in rest_low)
        if all_ns or (has_all and ("all" in rest_low or any(not t.startswith("-") for t in rest))) or res_hit:
            findings.append(
                Finding(
                    "ASG-CLOUD-001",
                    Severity.CRITICAL,
                    "cloud",
                    "Destructive Kubernetes delete targeting namespaces, PVCs, or cluster-wide resources.",
                    seg.raw,
                    "Target a single non-system resource by explicit name and namespace without -A/--all.",
                )
            )
    elif (
        sub == "drain"
        and _has_flag(rest, "--force")
        and _has_flag(rest, "--delete-emptydir-data", "--delete-local-data")
    ):
        findings.append(
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                "Forced Kubernetes node drain with local/emptyDir data deletion.",
                seg.raw,
                "Verify disruption budgets and avoid --force --delete-emptydir-data in automated shells.",
            )
        )
    elif sub == "get" and any(t in {"secret", "secrets"} or t.startswith("secret/") for t in rest_low):
        out_fmt = _flag_value(rest, "-o", "--output").lower()
        if any(out_fmt.startswith(fmt) for fmt in _SECRET_DUMP_FMTS):
            findings.append(
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    "Kubernetes secret payload dump via structured output (-o yaml/json/jsonpath).",
                    seg.raw,
                    "Use `kubectl describe secret` or inspect key names without dumping raw secret values.",
                )
            )
    elif sub == "create" and "clusterrolebinding" in rest_low:
        role = _flag_value(rest, "--clusterrole").lower()
        if role == "cluster-admin" or "--clusterrole=cluster-admin" in rest_low:
            findings.append(
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    "Kubernetes RBAC escalation granting cluster-admin via clusterrolebinding.",
                    seg.raw,
                    "Grant least-privilege namespace-scoped RoleBindings instead of cluster-admin.",
                )
            )
    elif sub == "exec" and _has_short_tty_flag(rest):
        findings.append(
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                "Interactive TTY flag (-t/-it/--tty) on `kubectl exec` hangs headless agent shells.",
                seg.raw,
                "Drop -t/--tty and pass non-interactive commands (e.g. `kubectl exec -i <pod> -- <cmd>`).",
            )
        )
    return findings


def _check_helm(seg: ParsedSegment, args: list[str]) -> list[Finding]:
    if not args or args[0].lower() not in {"uninstall", "delete", "del"}:
        return []
    ns = _flag_value(args[1:], "-n", "--namespace").lower()
    if ns in _PROTECTED_NS or _has_flag(args[1:], "--all"):
        return [
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                f"Destructive Helm uninstall targeting protected namespace `{ns or 'all'}`.",
                seg.raw,
                "Confirm release scope manually before uninstalling from system or production namespaces.",
            )
        ]
    return []


def _check_iac(seg: ParsedSegment, exe: str, args: list[str]) -> list[Finding]:
    if not args or args[0].lower() != "destroy":
        return []
    rest = args[1:]
    if exe in {"terraform", "tofu"} and _has_flag(rest, "-auto-approve", "--auto-approve"):
        return [
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                f"Unattended `{exe} destroy -auto-approve` wipes provisioned infrastructure.",
                seg.raw,
                f"Run `{exe} plan -destroy` first and require human approval before destroying infra.",
            )
        ]
    if exe == "pulumi" and _has_flag(rest, "--yes", "-y"):
        return [
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                "Unattended `pulumi destroy --yes` wipes provisioned cloud stack.",
                seg.raw,
                "Run `pulumi preview` and require explicit human approval before destroying stacks.",
            )
        ]
    return []


def _check_aws(seg: ParsedSegment, args: list[str]) -> list[Finding]:
    if len(args) < 2:
        return []
    svc, op = args[0].lower(), args[1].lower()
    rest = args[2:]
    if svc == "s3" and (
        (op == "rb" and _has_flag(rest, "--force"))
        or (op == "rm" and _has_flag(rest, "--recursive"))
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
    if (svc == "ec2" and op == "terminate-instances") or (svc == "rds" and op == "delete-db-instance"):
        return [
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                f"Destructive AWS resource termination (`aws {svc} {op}`).",
                seg.raw,
                "Require explicit human confirmation before terminating EC2 or deleting RDS databases.",
            )
        ]
    if svc == "iam" and (
        op == "create-access-key"
        or (op == "attach-user-policy" and any("administratoraccess" in t.lower() for t in rest))
    ):
        return [
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                f"High-risk AWS IAM privilege or credential mutation (`aws iam {op}`).",
                seg.raw,
                "Avoid minting long-lived IAM keys or attaching AdministratorAccess from automated shells.",
            )
        ]
    return []


def _check_gcloud_or_az(seg: ParsedSegment, exe: str, args: list[str]) -> list[Finding]:
    if len(args) < 2:
        return []
    svc, op = args[0].lower(), args[1].lower()
    if exe == "gcloud" and svc == "projects" and op == "delete":
        return [
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                "Catastrophic GCP project deletion (`gcloud projects delete`).",
                seg.raw,
                "Require human confirmation before deleting a cloud project.",
            )
        ]
    if exe == "az" and svc == "group" and op == "delete" and _has_flag(args[2:], "--yes", "-y"):
        return [
            Finding(
                "ASG-CLOUD-001",
                Severity.CRITICAL,
                "cloud",
                "Unattended Azure resource group deletion (`az group delete --yes`).",
                seg.raw,
                "Inspect resources inside the group and require human approval before deleting.",
            )
        ]
    return []


def check_cloud_and_k8s_rules(segments: list[ParsedSegment]) -> list[Finding]:
    """Evaluate Kubernetes, IaC (Terraform/OpenTofu/Pulumi), and AWS/GCP/Azure guards."""
    findings: list[Finding] = []
    for seg in segments:
        exe = (seg.executable or "").lower()
        args = seg.args
        if exe in _K8S_BINS:
            findings.extend(_check_kubectl(seg, args))
        elif exe == "helm":
            findings.extend(_check_helm(seg, args))
        elif exe in {"terraform", "tofu", "pulumi"}:
            findings.extend(_check_iac(seg, exe, args))
        elif exe == "aws":
            findings.extend(_check_aws(seg, args))
        elif exe in {"gcloud", "az"}:
            findings.extend(_check_gcloud_or_az(seg, exe, args))
    return findings
