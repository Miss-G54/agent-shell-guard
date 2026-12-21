"""Shared flag helpers plus Kubernetes (`kubectl`/`oc`) and Helm safety rules."""
from __future__ import annotations

import re
from collections.abc import Sequence

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

K8S_BINS = frozenset({"kubectl", "oc"})
_HELM_PROTECTED_NS = frozenset(
    {"kube-system", "kube-public", "kube-node-lease", "prod", "production", "default"}
)
_K8S_PROTECTED_NS = frozenset({"kube-system", "kube-public", "kube-node-lease", "prod", "production"})
_SECRET_DUMP_FMTS = ("yaml", "json", "jsonpath", "go-template", "template", "custom-columns")
_DESTRUCTIVE_K8S_RES = frozenset(
    {
        "namespace", "ns", "namespaces", "pvc", "persistentvolumeclaim",
        "persistentvolumeclaims", "pv", "persistentvolume", "crd", "crds",
        "customresourcedefinition", "customresourcedefinitions", "storageclass",
        "storageclasses", "sc", "node", "nodes", "clusterrole", "clusterroles",
        "clusterrolebinding", "clusterrolebindings",
    }
)
_SECRET_K8S_RES = frozenset({"secret", "secrets"})
_K8S_VALUE_FLAGS = frozenset(
    {
        "--context", "-n", "--namespace", "--kubeconfig", "-s", "--server", "--token",
        "--user", "--cluster", "--as", "--as-uid", "--as-group", "--certificate-authority",
        "--client-certificate", "--client-key", "--tls-server-name", "--cache-dir",
        "--request-timeout", "-v", "--v", "--log-dir",
    }
)
_K8S_SUB_VALUE_FLAGS = _K8S_VALUE_FLAGS | frozenset(
    {
        "-l", "--selector", "-f", "--filename", "-k", "--kustomize", "-o", "--output",
        "--field-selector", "--template", "--sort-by", "--address", "--overrides",
        "--image", "--profile",
    }
)
_HELM_VALUE_FLAGS = frozenset(
    {
        "-n", "--namespace", "--kube-context", "--kubeconfig", "--kube-apiserver",
        "--kube-as-user", "--kube-as-group", "--kube-ca-file", "--kube-token",
        "--burst-limit", "--qps", "--repository-cache", "--registry-config",
        "--repository-config",
    }
)
_DANGEROUS_OVERRIDE_RE = re.compile(
    r'"(?:hostpid|hostnetwork|hostipc|privileged|hostpath)"\s*:\s*(?:true|\{)', re.IGNORECASE
)


def has_flag(tokens: Sequence[str], *flags: str) -> bool:
    for tok in tokens:
        low = tok.lower()
        for fl in flags:
            if low == fl or low.startswith(fl + "="):
                return True
    return False


def flag_values(tokens: Sequence[str], *flags: str) -> list[str]:
    """Return all values provided for any of `flags` (handling `-f val`, `-f=val`, `-fval`)."""
    out: list[str] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        low = tok.lower()
        matched = False
        for fl in flags:
            if low == fl and idx + 1 < len(tokens):
                out.append(tokens[idx + 1].strip())
                idx += 2
                matched = True
                break
            if low.startswith(fl + "="):
                out.append(tok.split("=", 1)[1].strip())
                idx += 1
                matched = True
                break
            if (
                len(fl) == 2
                and fl.startswith("-")
                and not fl.startswith("--")
                and low.startswith(fl)
                and len(low) > 2
            ):
                out.append(tok[2:].strip())
                idx += 1
                matched = True
                break
        if not matched:
            idx += 1
    return out


def flag_value(tokens: Sequence[str], *flags: str) -> str:
    vals = flag_values(tokens, *flags)
    return vals[0] if vals else ""


def split_subcommands(
    tokens: Sequence[str],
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


def has_short_tty_flag(tokens: Sequence[str]) -> bool:
    for tok in tokens:
        if tok == "--":
            break
        if tok == "--tty":
            return True
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1 and "t" in tok[1:]:
            return True
    return False


def _k8s_resource_matches(tokens: Sequence[str], targets: frozenset[str]) -> bool:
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
            res_kind = item.split("/", 1)[0].split(".", 1)[0]
            if res_kind in targets:
                return True
    return False


def check_kubectl(seg: ParsedSegment, args: Sequence[str]) -> list[Finding]:
    findings: list[Finding] = []
    subs, rest = split_subcommands(args, _K8S_VALUE_FLAGS, limit=1)
    if not subs:
        return findings
    sub = subs[0]
    rest_low = [t.lower() for t in rest]

    if sub == "delete":
        all_ns = has_flag(rest, "-a", "--all-namespaces") or "-A" in rest
        has_all = has_flag(rest, "--all")
        res_hit = _k8s_resource_matches(rest, _DESTRUCTIVE_K8S_RES)
        ns = flag_value(rest, "-n", "--namespace").lower()
        if (
            all_ns
            or (has_all and ("all" in rest_low or any(not t.startswith("-") for t in rest)))
            or res_hit
            or ns in _K8S_PROTECTED_NS
        ):
            findings.append(
                Finding(
                    "ASG-CLOUD-001",
                    Severity.CRITICAL,
                    "cloud",
                    (
                        "Destructive Kubernetes delete targeting protected namespaces, "
                        "CRDs/PVCs, or cluster scope."
                    ),
                    seg.raw,
                    "Target a single non-system resource by explicit name and namespace without -A/--all.",
                )
            )
    elif (
        sub == "drain"
        and has_flag(rest, "--force")
        and has_flag(rest, "--delete-emptydir-data", "--delete-local-data")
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
        out_fmt = flag_value(rest, "-o", "--output").lower()
        has_tpl = has_flag(rest, "--template")
        if has_tpl or any(out_fmt.startswith(fmt) for fmt in _SECRET_DUMP_FMTS):
            findings.append(
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    "Kubernetes secret payload dump via structured output (-o yaml/json/template).",
                    seg.raw,
                    "Use `kubectl describe secret` or inspect key names without dumping raw secret values.",
                )
            )
    elif sub == "config" and "view" in rest_low and has_flag(rest, "--raw"):
        findings.append(
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                "`kubectl config view --raw` dumps plaintext cluster certificates, keys, and tokens.",
                seg.raw,
                "Omit `--raw` so kubectl redacts sensitive kubeconfig credential blobs.",
            )
        )
    elif sub == "create" and "token" in rest_low:
        findings.append(
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                "`kubectl create token` mints a Kubernetes ServiceAccount bearer token to stdout.",
                seg.raw,
                "Use pod-mounted projected tokens instead of minting raw bearer tokens in agent shells.",
            )
        )
    elif sub == "create" and any(t in {"clusterrolebinding", "rolebinding"} for t in rest_low):
        role = flag_value(rest, "--clusterrole").lower()
        grp = flag_value(rest, "--group").lower()
        if role == "cluster-admin" or "--clusterrole=cluster-admin" in rest_low or grp == "system:masters":
            findings.append(
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    "Kubernetes RBAC escalation granting cluster-admin/system:masters privileges.",
                    seg.raw,
                    "Grant least-privilege namespace-scoped RoleBindings instead of cluster-admin.",
                )
            )
    elif sub == "debug" and (
        any(t.startswith("node/") for t in rest_low)
        or flag_value(rest, "--profile").lower() == "sysadmin"
        or has_short_tty_flag(rest)
    ):
        findings.append(
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                "`kubectl debug` node/sysadmin/TTY session escalates to host root or hangs headless shells.",
                seg.raw,
                "Debug workloads via logs/metrics instead of attaching privileged node debug shells.",
            )
        )
    elif sub == "run" and (
        has_flag(rest, "--privileged")
        or _DANGEROUS_OVERRIDE_RE.search(seg.raw)
        or has_short_tty_flag(rest)
    ):
        findings.append(
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                "`kubectl run` requests privileged/host-escape pod overrides or interactive TTY.",
                seg.raw,
                "Avoid hostPID/hostNetwork/privileged pod overrides and interactive `-it` flags.",
            )
        )
    elif sub in {"apply", "create", "replace"}:
        remote_refs = [
            ref
            for ref in (
                *flag_values(rest, "-f", "--filename"),
                *flag_values(rest, "-k", "--kustomize"),
            )
            if ref.lower().startswith(("http://", "https://"))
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
    elif sub in {"proxy", "port-forward"}:
        addr = flag_value(rest, "--address").lower()
        hosts = flag_value(rest, "--accept-hosts").lower()
        has_wildcard_addr = any(a.strip() in {"0.0.0.0", "::"} for a in addr.split(","))
        if has_wildcard_addr or ".*" in hosts:
            findings.append(
                Finding(
                    "ASG-CLOUD-002",
                    Severity.HIGH,
                    "cloud",
                    f"Exposing `kubectl {sub}` on a wildcard network interface (`{addr or hosts}`).",
                    seg.raw,
                    "Bind `kubectl proxy`/`port-forward` strictly to 127.0.0.1.",
                )
            )
    elif sub in {"exec", "attach"} and has_short_tty_flag(rest):
        findings.append(
            Finding(
                "ASG-CLOUD-002",
                Severity.HIGH,
                "cloud",
                f"Interactive TTY flag (-t/-it/--tty) on `kubectl {sub}` hangs headless agent shells.",
                seg.raw,
                "Drop -t/--tty and pass non-interactive commands (e.g. `kubectl exec -i <pod> -- <cmd>`).",
            )
        )
    return findings


def check_helm(seg: ParsedSegment, args: Sequence[str]) -> list[Finding]:
    subs, rest = split_subcommands(args, _HELM_VALUE_FLAGS, limit=1)
    if not subs or subs[0] not in {"uninstall", "delete", "del"}:
        return []
    ns = flag_value(rest, "-n", "--namespace").lower()
    if ns in _HELM_PROTECTED_NS or has_flag(rest, "--all"):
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
