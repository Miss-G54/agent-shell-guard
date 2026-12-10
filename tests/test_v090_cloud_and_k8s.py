"""Tests for v0.9.0 Kubernetes, IaC, and Cloud safety rules (ASG-CLOUD-001, ASG-CLOUD-002)."""
from __future__ import annotations

import pytest

from agent_shell_guard import __version__
from agent_shell_guard.engine import evaluate_command
from agent_shell_guard.models import Decision, Severity
from agent_shell_guard.rules import BUILTIN_RULES


def test_version_is_at_least_090() -> None:
    assert tuple(int(p) for p in __version__.split(".")) >= (0, 9, 0)


def test_cloud_rules_registered_in_catalog() -> None:
    ids = {r.rule_id for r in BUILTIN_RULES}
    assert "ASG-CLOUD-001" in ids
    assert "ASG-CLOUD-002" in ids


@pytest.mark.parametrize(
    "cmd",
    [
        "kubectl delete namespace production",
        "kubectl delete ns kube-system",
        "kubectl delete all --all",
        "kubectl delete pods --all-namespaces --all",
        "kubectl delete deploy web -A",
        "kubectl delete pvc pg-data-0",
        "kubectl drain worker-1 --force --delete-emptydir-data",
        "helm uninstall core -n kube-system",
        "helm delete payments --namespace prod",
        "terraform destroy -auto-approve",
        "tofu destroy --auto-approve",
        "pulumi destroy --yes",
        "pulumi destroy -y",
        "aws s3 rb s3://prod-backups --force",
        "aws s3 rm s3://prod-backups/ --recursive",
        "aws ec2 terminate-instances --instance-ids i-0123456789abcdef0",
        "aws rds delete-db-instance --db-instance-identifier prod-pg",
        "gcloud projects delete my-prod-project",
        "az group delete --name prod-rg --yes",
    ],
)
def test_cloud_001_blocks_destructive_k8s_iac_and_cloud_wipes(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.DENY
    assert any(
        f.rule_id == "ASG-CLOUD-001" and f.severity == Severity.CRITICAL
        for f in res.findings
    )


@pytest.mark.parametrize(
    "cmd",
    [
        "kubectl get secret db-creds -o yaml",
        "kubectl get secrets -A -o json",
        "kubectl get secret api-key --output=jsonpath={.data}",
        "kubectl create clusterrolebinding pwn --clusterrole=cluster-admin --user=dev",
        "kubectl exec -it pod-1 -- /bin/sh",
        "kubectl exec --tty pod-1 -- ls",
        "aws iam attach-user-policy --user-name dev --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
        "aws iam create-access-key --user-name prod-admin",
    ],
)
def test_cloud_002_blocks_secret_dumps_cluster_admin_tty_and_iam_escalation(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.DENY
    assert any(
        f.rule_id == "ASG-CLOUD-002" and f.severity == Severity.HIGH
        for f in res.findings
    )


@pytest.mark.parametrize(
    "cmd",
    [
        "kubectl get pods -n staging",
        "kubectl describe secret app-config",
        "kubectl exec -i pod-1 -- ls -la",
        "kubectl logs deploy/api --tail=50",
        "helm list -A",
        "terraform plan -out=tfplan",
        "tofu validate",
        "aws s3 ls s3://my-bucket",
        "aws s3 cp report.csv s3://my-bucket/reports/",
        "gcloud config list",
        "az account show",
    ],
)
def test_cloud_benign_commands_allowed(cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.ALLOW
    assert not any(f.rule_id.startswith("ASG-CLOUD-") for f in res.findings)
