"""Kubernetes, IaC, and Cloud destructive/privilege-escalation guards (`ASG-CLOUD-001`, `ASG-CLOUD-002`)."""
from __future__ import annotations

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_K8S_BINS = frozenset({"kubectl", "oc"})
_PROTECTED_NS = frozenset({"kube-system", "kube-public", "kube-node-lease", "prod", "production", "default"})
_SECRET_DUMP_FMTS = ("yaml", "json", "jsonpath", "go-template", "template", "custom-columns")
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
_SECRET_K8S_RES = frozenset({"secret", "secrets"})
_K8S_VALUE_FLAGS = frozenset({
    "--context",
    "-n",
    "--namespace",
    "--kubeconfig",
    "-s",
    "--server",
    "--token",
    "--user",
    "--cluster",
    "--as",
    "--as-uid",
    "--as-group",
    "--certificate-authority",
    "--client-certificate",
    "--client-key",
    "--tls-server-name",
    "--cache-dir",
    "--request-timeout",
    "-v",
    "--v",
    "--log-dir",
})
_K8S_SUB_VALUE_FLAGS = _K8S_VALUE_FLAGS | frozenset({
    "-l",
    "--selector",
    "-f",
    "--filename",
    "-k",
    "--kustomize",
    "-o",
    "--output",
    "--field-selector",
    "--template",
    "--sort-by",
})
_HELM_VALUE_FLAGS = frozenset({
    "-n",
    "--namespace",
    "--kube-context",
    "--kubeconfig",
    "--kube-apiserver",
    "--kube-as-user",
    "--kube-as-group",
    "--kube-ca-file",
    "--kube-token",
    "--burst-limit",
    "--qps",
    "--repository-cache",
    "--registry-config",
    "--repository-config",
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
            if (
                len(fl) == 2
                and fl.startswith("-")
                and not fl.startswith("--")
                and low.startswith(fl)
                and len(low) > 2
            ):
                return tok[2:].strip()
    return ""


def _split_subcommands(
    tokens: list[str],
    value_flags: frozenset[str],
    limit: int = 2,
) -> tuple[list[str], list[str]]:
    """Return leading positional subcommands skipping global flags, plus the remaining tokens."""
    subs: list[str] = []
    rest: list[str] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        low = tok.lower()
        if len(subs) < limit and low.startswith("-"):
            rest.append(tok)
            if "=" not in low and low in value_flags and idx + 1 < len(tokens):
                rest.append(tokens[idx + 1])
                idx += 2
                continue
            idx += 1
            continue
        if len(subs) < limit:
            subs.append(low)
        else:
            rest.append(tok)
        idx += 1
    return subs, rest


def _has_short_tty_flag(tokens: list[str]) -> bool:
    for tok in tokens:
        if tok == "--":
            break
        if tok == "--tty":
            return True
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1 and "t" in tok[1:]:
            return True
    return False


def _k8s_resource_matches(tokens: list[str], targets: frozenset[str]) -> bool:
    """Match comma/slash Kubernetes resource positionals while skipping flag values."""
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            break
        low = tok.lower()
        if low.startswith("-"):
            if "=" not in low and low in _K8S_SUB_VALUE_FLAGS:
                skip_next = True
            continue
        for item in low.split(","):
            if item.split("/", 1)[0] in targets:
                return True
    return False


def _check_kubectl(seg: ParsedSegment, args: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    subs, rest = _split_subcommands(args, _K8S_VALUE_FLAGS, limit=1)
    if not subs:
        return findings
    sub = subs[0]
    rest_low = [t.lower() for t in rest]

    if sub == "delete":
        all_ns = _has_flag(rest, "-a", "--all-namespaces") or "-A" in rest
        has_all = _has_flag(rest, "--all")
        res_hit = _k8s_resource_matches(rest, _DESTRUCTIVE_K8S_RES)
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
    elif sub == "get" and _k8s_resource_matches(rest, _SECRET_K8S_RES):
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
    elif sub == "create" and any(t in {"clusterrolebinding", "rolebinding"} for t in rest_low):
        role = _flag_value(rest, "--clusterrole").lower()
        if role == "cluster-admin" or "--clusterrole=cluster-admin" in rest_low:
            findings.append(
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    "Kubernetes RBAC escalation granting cluster-admin via RoleBinding/ClusterRoleBinding.",
                    seg.raw,
                    "Grant least-privilege namespace-scoped RoleBindings instead of cluster-admin.",
                )
            )
    elif sub in {"apply", "create", "replace"}:
        remote_refs = [
            ref
            for ref in (
                _flag_value(rest, "-f", "--filename").lower(),
                _flag_value(rest, "-k", "--kustomize").lower(),
            )
            if ref.startswith(("http://", "https://"))
        ]
        if remote_refs:
            findings.append(
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    f"Applying unverified remote Kubernetes manifest (`{remote_refs[0]}`).",
                    seg.raw,
                    "Download and review Kubernetes manifests locally before running `kubectl apply -f`.",
                )
            )
    elif sub == "proxy":
        addr = _flag_value(rest, "--address").lower()
        hosts = _flag_value(rest, "--accept-hosts").lower()
        if addr in {"0.0.0.0", "::"} or ".*" in hosts:
            findings.append(
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    "Exposing unauthenticated `kubectl proxy` on a wildcard network interface.",
                    seg.raw,
                    "Bind `kubectl proxy` to 127.0.0.1 and restrict `--accept-hosts`.",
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
    subs, rest = _split_subcommands(args, _HELM_VALUE_FLAGS, limit=1)
    if not subs or subs[0] not in {"uninstall", "delete", "del"}:
        return []
    ns = _flag_value(rest, "-n", "--namespace").lower()
    if ns in _PROTECTED_NS or _has_flag(rest, "--all"):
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


_IAC_VALUE_FLAGS = frozenset({
    "-chdir",
    "--chdir",
    "-c",
    "--cwd",
    "-s",
    "--stack",
    "--color",
})
_AWS_VALUE_FLAGS = frozenset({
    "--region",
    "--profile",
    "--endpoint-url",
    "--output",
    "--color",
    "--ca-bundle",
    "--cli-connect-timeout",
    "--cli-read-timeout",
    "--query",
})
_GCLOUD_AZ_VALUE_FLAGS = frozenset({
    "--project",
    "--account",
    "--configuration",
    "--zone",
    "--region",
    "--subscription",
    "-s",
    "-o",
    "--output",
    "--format",
    "--verbosity",
    "--impersonate-service-account",
    "--billing-project",
    "--query",
})


def _check_iac(seg: ParsedSegment, exe: str, args: list[str]) -> list[Finding]:
    subs, rest = _split_subcommands(args, _IAC_VALUE_FLAGS, limit=1)
    if not subs:
        return []
    sub = subs[0]
    if exe in {"terraform", "tofu"}:
        is_destroy = sub == "destroy" or (sub == "apply" and _has_flag(rest, "-destroy", "--destroy"))
        if is_destroy and _has_flag(rest, "-auto-approve", "--auto-approve"):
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
    if exe == "pulumi" and sub == "destroy" and _has_flag(rest, "--yes", "-y"):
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
    subs, rest = _split_subcommands(args, _AWS_VALUE_FLAGS, limit=2)
    if len(subs) < 2:
        return []
    svc, op = subs[0], subs[1]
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
    if (
        (svc == "ec2" and op == "terminate-instances")
        or (svc == "rds" and op in {"delete-db-instance", "delete-db-cluster"})
        or (svc == "cloudformation" and op == "delete-stack")
        or (svc == "dynamodb" and op == "delete-table")
    ):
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
        op == "create-access-key"
        or (
            op in {"attach-user-policy", "attach-role-policy", "attach-group-policy"}
            and any("administratoraccess" in t.lower() for t in rest)
        )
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
    if (svc == "secretsmanager" and op in {"get-secret-value", "batch-get-secret-value"}) or (
        svc == "ssm"
        and op in {"get-parameter", "get-parameters", "get-parameters-by-path"}
        and _has_flag(rest, "--with-decryption")
    ):
        return [
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                f"Cloud secret store decryption read (`aws {svc} {op}`).",
                seg.raw,
                "Inject cloud secrets via runtime IAM roles instead of dumping plaintext in shell output.",
            )
        ]
    return []


def _check_gcloud_or_az(seg: ParsedSegment, exe: str, args: list[str]) -> list[Finding]:
    subs, rest = _split_subcommands(args, _GCLOUD_AZ_VALUE_FLAGS, limit=2)
    if len(subs) < 2:
        return []
    svc, op = subs[0], subs[1]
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
    if exe == "gcloud" and (
        (svc == "auth" and op in {"print-access-token", "print-identity-token"})
        or (
            svc == "secrets"
            and op == "versions"
            and any(not t.startswith("-") and t.lower() == "access" for t in rest)
        )
    ):
        return [
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                f"GCP secret or bearer token dump (`gcloud {svc} {op}`).",
                seg.raw,
                "Use scoped IAM roles instead of printing raw GCP credentials or secrets to stdout.",
            )
        ]
    if exe == "az" and svc == "group" and op == "delete" and _has_flag(rest, "--yes", "-y"):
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
    if exe == "az" and (
        (svc == "account" and op == "get-access-token")
        or (svc == "keyvault" and op == "secret")
    ):
        return [
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                f"Azure credential or Key Vault secret read (`az {svc} {op}`).",
                seg.raw,
                "Avoid dumping Azure access tokens or Key Vault secrets in agent shell stdout.",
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
