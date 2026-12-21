"""Standing agent credential & human-AI identity separation rules (`ASG-IAM-001`, `ASG-IAM-002`).

Addresses two core enterprise AI-agent IAM failure modes:
- `ASG-IAM-001` (Standing Access): Long-lived (>4h) K8s/AWS/Vault/1Password token minting,
  personal GitHub CLI token dumps (`gh auth token`), broad admin OAuth scope escalation, and
  standing write-capable registry token creation.
- `ASG-IAM-002` (Human-AI Identity Separation): Human SSH agent forwarding (`ssh -A`,
  `ForwardAgent=yes`, `SSH_AUTH_SOCK` container passthrough), personal password-manager / OS
  keychain secret extraction (`op`, `bw`, `security`, `secret-tool`, `pass`, `lpass`,
  `git credential fill`), GCP ADC token dumps, and human CLI credential directory bind mounts.
"""
from __future__ import annotations

import re

from agent_shell_guard.cloud_k8s_helpers import flag_value, flag_values, has_flag, split_subcommands
from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

__all__ = ["check_agent_identity_rules"]

_STANDING_TTL_THRESHOLD_SEC = 4 * 3600  # 4 hours max for ephemeral task-scoped tokens
_DURATION_PART_RE = re.compile(r"(\d+)(mo|[smhdwy])", re.IGNORECASE)
_UNIT_SECONDS: dict[str, int] = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
    "w": 604800,
    "mo": 2592000,
    "y": 31536000,
}

_K8S_VAL_FLAGS = frozenset({"--context", "-n", "--namespace", "--kubeconfig", "-s", "--server"})
_AWS_VAL_FLAGS = frozenset({"--region", "--profile", "--endpoint-url", "--output", "--query"})
_GH_VAL_FLAGS = frozenset({"-h", "--hostname", "-R", "--repo"})
_OP_VAL_FLAGS = frozenset({"--account", "--session", "--config", "--vault", "--server"})
_CONTAINER_BINS = frozenset({"docker", "podman", "nerdctl"})
_SSH_BINS = frozenset({"ssh", "scp", "sftp"})
_SSH_VAL_SHORT_OPTS = frozenset("bcDEeFIiJLlmOopPQRSwW")
_BROAD_GH_SCOPES = frozenset(
    {
        "admin:org",
        "admin:repo_hook",
        "admin:public_key",
        "admin:gpg_key",
        "admin:enterprise",
        "delete_repo",
        "write:org",
        "workflow",
        "site_admin",
        "manage_billing",
        "write:packages",
        "delete:packages",
    }
)
_HUMAN_CLI_CRED_MOUNT_RE = re.compile(
    r"(?:~|/home/[^/\s:]+|/root|\$HOME|\$\{HOME\})/"
    r"(?:\.config/gh\b|\.config/gcloud\b|\.azure\b|\.1password\b|\.netrc\b|\.git-credentials\b)",
    re.IGNORECASE,
)
_SSH_AGENT_SOCK_RE = re.compile(r"\bSSH_AUTH_SOCK\b")


def _iam_finding(rule_id: str, sev: Severity, msg: str, seg: ParsedSegment, rem: str) -> Finding:
    return Finding(rule_id, sev, "agent_iam", msg, seg.raw[:120], rem)


def _parse_duration_seconds(raw: str) -> int | None:
    """Parse Go/CLI duration strings (e.g. '8760h', '30d', '24h30m', '43200') in O(N) time."""
    s = raw.strip().strip("'\"").lower()
    if not s:
        return None
    if s in {"never", "unlimited", "none", "inf", "infinite"}:
        return 10**9
    if s.isdigit():
        return 10**9 if len(s) > 9 else int(s)

    total = 0
    pos = 0
    for m in _DURATION_PART_RE.finditer(s):
        if m.start() != pos:
            return None
        num_s, unit = m.group(1), m.group(2).lower()
        if len(num_s) > 9:
            return 10**9
        total += int(num_s) * _UNIT_SECONDS[unit]
        pos = m.end()
    return total if pos == len(s) and pos > 0 else None


def _has_short_flag(args: list[str], char: str, val_short_opts: frozenset[str] = frozenset()) -> bool:
    skip_next = False
    for tok in args:
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            break
        if tok.startswith("--"):
            continue
        if tok.startswith("-") and len(tok) > 1:
            body = tok[1:]
            for idx, ch in enumerate(body):
                if ch == char:
                    return True
                if ch in val_short_opts:
                    if idx == len(body) - 1:
                        skip_next = True
                    break
    return False


def _ssh_forwards_agent(args: list[str]) -> bool:
    if _has_short_flag(args, "A", _SSH_VAL_SHORT_OPTS):
        return True
    for idx, tok in enumerate(args):
        if tok == "--":
            break
        low = tok.lower()
        if low.startswith("-o") and len(tok) > 2:
            opt = low[2:].lstrip("=").strip()
            if re.match(r"^forwardagent\s*[=\s]\s*yes$", opt):
                return True
        elif low == "-o" and idx + 1 < len(args):
            opt = args[idx + 1].strip().strip("'\"").lower()
            if re.match(r"^forwardagent\s*[=\s]\s*yes$", opt):
                return True
    return False


def _check_standing_tokens(seg: ParsedSegment, exe: str, args: list[str]) -> list[Finding]:
    findings: list[Finding] = []

    if exe in {"kubectl", "oc"}:
        subs, rest = split_subcommands(args, _K8S_VAL_FLAGS, limit=2)
        if subs == ["create", "token"]:
            dur_raw = flag_value(rest, "--duration")
            dur_sec = _parse_duration_seconds(dur_raw) if dur_raw else None
            if dur_sec is not None and dur_sec > _STANDING_TTL_THRESHOLD_SEC:
                findings.append(
                    _iam_finding(
                        "ASG-IAM-001",
                        Severity.HIGH,
                        (
                            f"Standing Kubernetes token mint (`{exe} create token "
                            f"--duration={dur_raw[:32]}`) exceeds ephemeral 4h task-scoped TTL."
                        ),
                        seg,
                        "Use short-lived task-scoped tokens (e.g. `--duration=15m` or `--duration=1h`).",
                    )
                )
    elif exe == "aws":
        subs, rest = split_subcommands(args, _AWS_VAL_FLAGS, limit=2)
        if len(subs) == 2 and subs[0] == "sts" and subs[1] in {
            "get-session-token",
            "assume-role",
            "assume-role-with-web-identity",
            "get-federation-token",
        }:
            dur_raw = flag_value(rest, "--duration-seconds")
            dur_sec = _parse_duration_seconds(dur_raw) if dur_raw else None
            if dur_sec is not None and dur_sec > _STANDING_TTL_THRESHOLD_SEC:
                findings.append(
                    _iam_finding(
                        "ASG-IAM-001",
                        Severity.HIGH,
                        (
                            f"Standing AWS STS session (`aws sts {subs[1]} "
                            f"--duration-seconds {dur_raw[:20]}`) exceeds 4h task-scoped limit."
                        ),
                        seg,
                        "Mint short-lived STS sessions (`--duration-seconds 900`..`3600`) for agent tasks.",
                    )
                )
    elif exe == "gh":
        subs, rest = split_subcommands(args, _GH_VAL_FLAGS, limit=2)
        if subs == ["auth", "token"]:
            findings.append(
                _iam_finding(
                    "ASG-IAM-001",
                    Severity.HIGH,
                    "Dumping standing human GitHub CLI token (`gh auth token`) into agent shell context.",
                    seg,
                    "Use a short-lived GitHub App installation token instead of human `gh auth token`.",
                )
            )
        elif subs == ["auth", "refresh"]:
            scope_vals = flag_values(rest, "-s", "--scopes")
            requested = {
                sc.strip().lower() for raw_v in scope_vals for sc in raw_v.split(",") if sc.strip()
            }
            broad = sorted(requested & _BROAD_GH_SCOPES)
            if broad:
                findings.append(
                    _iam_finding(
                        "ASG-IAM-001",
                        Severity.HIGH,
                        (
                            "Expanding standing GitHub OAuth scopes with privileged scope(s): "
                            f"{', '.join(broad)}."
                        ),
                        seg,
                        "Keep agent GitHub tokens narrowly scoped without org-admin/workflow/delete_repo.",
                    )
                )
    elif exe == "npm":
        subs, rest = split_subcommands(args, frozenset({"--registry", "--userconfig", "--prefix"}), limit=2)
        if subs == ["token", "create"] and not has_flag(rest, "--read-only"):
            findings.append(
                _iam_finding(
                    "ASG-IAM-001",
                    Severity.HIGH,
                    "Minting standing write/publish npm token (`npm token create` without `--read-only`).",
                    seg,
                    "Use short-lived OIDC trusted publishing or `--read-only` npm tokens.",
                )
            )
    elif exe == "vault":
        subs, rest = split_subcommands(args, frozenset({"-address", "-namespace", "-format"}), limit=2)
        if subs == ["token", "create"]:
            ttl_raw = flag_value(rest, "-ttl", "-explicit-max-ttl")
            ttl_sec = _parse_duration_seconds(ttl_raw) if ttl_raw else None
            policy_val = flag_value(rest, "-policy").lower()
            if (
                has_flag(rest, "-period")
                or policy_val == "root"
                or (ttl_sec is not None and ttl_sec > _STANDING_TTL_THRESHOLD_SEC)
            ):
                findings.append(
                    _iam_finding(
                        "ASG-IAM-001",
                        Severity.HIGH,
                        "Minting standing/periodic or root-policy HashiCorp Vault token.",
                        seg,
                        "Use short-lived non-periodic Vault tokens with narrow least-privilege policies.",
                    )
                )
    elif exe == "op":
        subs, rest = split_subcommands(args, _OP_VAL_FLAGS, limit=3)
        if subs[:2] == ["service-account", "create"] or subs[:3] == ["connect", "token", "create"]:
            exp_raw = flag_value(rest, "--expires-in", "--expiry")
            exp_sec = _parse_duration_seconds(exp_raw) if exp_raw else None
            if not exp_raw or exp_sec is None or exp_sec > _STANDING_TTL_THRESHOLD_SEC:
                findings.append(
                    _iam_finding(
                        "ASG-IAM-001",
                        Severity.HIGH,
                        (
                            f"Creating non-expiring or long-lived 1Password token (`op {' '.join(subs)}`) "
                            "grants standing vault access."
                        ),
                        seg,
                        "Scope 1Password automation tokens with short `--expires-in` TTLs (<=4h).",
                    )
                )

    return findings


def _check_human_identity_and_vaults(seg: ParsedSegment, exe: str, args: list[str]) -> list[Finding]:
    findings: list[Finding] = []

    if exe in _SSH_BINS and _ssh_forwards_agent(args):
        findings.append(
            _iam_finding(
                "ASG-IAM-002",
                Severity.HIGH,
                f"Human SSH agent forwarding (`{exe}` `-A` / `ForwardAgent=yes`) delegates personal keys.",
                seg,
                "Disable SSH agent forwarding for agents; use scoped deploy keys or short-lived certs.",
            )
        )
    elif exe in _CONTAINER_BINS:
        if _SSH_AGENT_SOCK_RE.search(seg.raw):
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.HIGH,
                    f"Forwarding host `SSH_AUTH_SOCK` into `{exe}` container delegates human SSH identity.",
                    seg,
                    "Never mount or export `SSH_AUTH_SOCK` into autonomous agent containers.",
                )
            )
        m_cred = _HUMAN_CLI_CRED_MOUNT_RE.search(seg.raw)
        if m_cred:
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.HIGH,
                    f"Mounting personal CLI credential store `{m_cred.group(0)}` into `{exe}` container.",
                    seg,
                    "Isolate agent identities from developer personal CLI stores (`~/.config/gh`, etc.).",
                )
            )
    elif exe == "op":
        subs, rest = split_subcommands(args, _OP_VAL_FLAGS, limit=2)
        sub0 = subs[0] if subs else ""
        sub1 = subs[1] if len(subs) > 1 else ""
        if (
            sub0 in {"read", "inject"}
            or (sub0 == "document" and sub1 == "get")
            or (sub0 == "signin" and has_flag(rest, "--raw"))
            or (
                sub0 == "item"
                and sub1 == "get"
                and (
                    has_flag(rest, "--reveal", "--fields", "--field")
                    or flag_value(rest, "--format").lower() == "json"
                )
            )
        ):
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.CRITICAL,
                    f"Extracting raw human vault secret via 1Password CLI (`op {' '.join(subs)}`).",
                    seg,
                    "Use task-scoped secret intermediation instead of printing vault secrets to shells.",
                )
            )
    elif exe == "bw":
        subs, rest = split_subcommands(args, frozenset({"--session"}), limit=2)
        sub0 = subs[0] if subs else ""
        sub1 = subs[1] if len(subs) > 1 else ""
        if (
            sub0 == "export"
            or (sub0 == "unlock" and has_flag(rest, "--raw"))
            or (
                sub0 == "get"
                and sub1 in {"password", "item", "notes", "totp", "attachment", "username", "uri"}
            )
        ):
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.CRITICAL,
                    f"Extracting personal password-manager secret via Bitwarden CLI (`bw {' '.join(subs)}`).",
                    seg,
                    "Keep human Bitwarden vaults isolated from autonomous agent shell sessions.",
                )
            )
    elif exe == "security":
        subs, rest = split_subcommands(args, frozenset(), limit=1)
        sub0 = subs[0] if subs else ""
        if (
            sub0 in {"find-generic-password", "find-internet-password"}
            and (_has_short_flag(rest, "w") or _has_short_flag(rest, "g"))
        ) or (sub0 == "dump-keychain" and _has_short_flag(rest, "d")):
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.CRITICAL,
                    f"Extracting plaintext secret from macOS Keychain (`security {sub0}`).",
                    seg,
                    "Never allow AI agents to dump developer OS keychain credentials.",
                )
            )
    elif exe == "secret-tool":
        subs, _ = split_subcommands(args, frozenset(), limit=1)
        if subs and subs[0] == "lookup":
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.CRITICAL,
                    "Extracting personal desktop keyring secret via `secret-tool lookup`.",
                    seg,
                    "Block agent access to developer libsecret / desktop keyring stores.",
                )
            )
    elif exe == "pass":
        subs, _ = split_subcommands(args, frozenset(), limit=1)
        if subs and subs[0] in {"show", "otp"}:
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.CRITICAL,
                    f"Extracting personal password-store secret via `pass {subs[0]}`.",
                    seg,
                    "Do not grant autonomous agents read access to personal GPG password stores.",
                )
            )
    elif exe == "lpass":
        subs, rest = split_subcommands(args, frozenset(), limit=1)
        if subs and (
            subs[0] == "export"
            or (
                subs[0] == "show"
                and (has_flag(rest, "--password", "--all", "--notes") or _has_short_flag(rest, "p"))
            )
        ):
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.CRITICAL,
                    f"Extracting personal vault secret via LastPass CLI (`lpass {subs[0]}`).",
                    seg,
                    "Block agent shell access to human LastPass vault exports and passwords.",
                )
            )
    elif exe == "git":
        subs, _ = split_subcommands(args, frozenset({"-C", "-c", "--git-dir", "--work-tree"}), limit=2)
        if subs == ["credential", "fill"]:
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.CRITICAL,
                    "Extracting human Git credential helper secret via `git credential fill`.",
                    seg,
                    "Use scoped machine/bot deploy tokens rather than extracting human Git credentials.",
                )
            )
    elif exe == "gcloud":
        subs, _ = split_subcommands(
            args,
            frozenset({"--project", "--account", "--configuration", "--format", "--verbosity"}),
            limit=3,
        )
        if subs == ["auth", "application-default", "print-access-token"]:
            findings.append(
                _iam_finding(
                    "ASG-IAM-002",
                    Severity.HIGH,
                    "Dumping human GCP Application Default Credentials (`gcloud auth application-default`).",
                    seg,
                    "Use a dedicated short-lived agent service account instead of human ADC tokens.",
                )
            )

    return findings


def check_agent_identity_rules(segments: list[ParsedSegment]) -> list[Finding]:
    """Evaluate standing-access token minting (`ASG-IAM-001`) and human delegation (`ASG-IAM-002`)."""
    findings: list[Finding] = []
    for seg in segments:
        exe = (seg.executable or "").lower()
        if not exe:
            continue
        args = list(seg.args)
        findings.extend(_check_standing_tokens(seg, exe, args))
        findings.extend(_check_human_identity_and_vaults(seg, exe, args))
    return findings
