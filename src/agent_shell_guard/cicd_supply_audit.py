"""Clean-room supply-chain firewall & CI/CD detonation auditors (`ASG-PKG-003`, `ASG-CICD-001/002`)."""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.pkg_supply_helpers import (
    LOCAL_HOSTS,
    is_cleartext_remote,
    is_raw_ip_remote,
)
from agent_shell_guard.pr_build_audit import audit_chained_workflow_run_and_iocs

_PUBLISH_PROGS = frozenset({"npm", "pnpm", "yarn", "bun", "twine", "uv", "poetry", "cargo", "gem"})
_DRY_RUN_FLAGS = frozenset({"--dry-run", "-n", "--check"})

_ON_KEY = r"""(?:["']?on["']?)"""
_PR_TARGET_RE = re.compile(
    rf"(?:^\s*(?:-\s*)?['\"]?pull_request_target['\"]?\s*(?::|#|$)"
    rf"|^\s*{_ON_KEY}\s*:\s*(?:['\"]?pull_request_target['\"]?\b"
    rf"|\[[^\]]*\bpull_request_target\b|\{{[^}}]*\bpull_request_target\b))",
    re.MULTILINE,
)
_PR_TRIGGER_RE = re.compile(
    rf"(?:^\s*(?:-\s*)?['\"]?pull_request(?:_target)?['\"]?\s*(?::|#|$)"
    rf"|^\s*{_ON_KEY}\s*:\s*(?:['\"]?pull_request(?:_target)?['\"]?\b"
    rf"|\[[^\]]*\bpull_request(?:_target)?\b|\{{[^}}]*\bpull_request(?:_target)?\b))",
    re.MULTILINE,
)
_WF_RUN_TRIGGER_RE = re.compile(
    rf"(?:^\s*(?:-\s*)?['\"]?workflow_run['\"]?\s*(?::|#|$)"
    rf"|^\s*{_ON_KEY}\s*:\s*(?:['\"]?workflow_run['\"]?\b"
    rf"|\[[^\]]*\bworkflow_run\b|\{{[^}}]*\bworkflow_run\b))",
    re.MULTILINE,
)
_PR_HEAD_CHECKOUT_RE = re.compile(
    r"['\"]?ref['\"]?\s*:\s*['\"]?(?:"
    r"\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}"
    r"|refs/pull/\$\{\{\s*github\.event\.pull_request\.number\s*\}\}/(?:merge|head))['\"]?",
    re.IGNORECASE,
)
_WF_RUN_CHECKOUT_RE = re.compile(
    r"['\"]?ref['\"]?\s*:\s*['\"]?\$\{\{\s*github\.event\.workflow_run\.head_(?:sha|branch)\s*\}\}['\"]?",
    re.IGNORECASE,
)
_GITHUB_ENV_INJ_RE = re.compile(
    r"\$\{\{[^}]*(?:github\.head_ref\b|github\.event(?:\.|\[))[^}]*\}\}[^\n]*"
    r">>\s*['\"]?\$?\{?GITHUB_(?:ENV|PATH|OUTPUT)\}?",
    re.IGNORECASE,
)
_GHA_SPAN_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_UNTRUSTED_GHA_INSIDE_RE = re.compile(
    r"\bgithub\.(?:head_ref\b|event(?:\s*\[|\.(?:issue|pull_request|comment|discussion|review|"
    r"review_comment|head_ref|head_commit|commits|inputs|workflow_run|pages|release|"
    r"client_payload)\b)[A-Za-z0-9_.\[\]'\"-]*)",
    re.IGNORECASE,
)
_SAFE_GHA_LEAF_SUFFIXES: tuple[str, ...] = (
    ".number", ".id", ".draft", ".state", ".merged", ".base.ref", ".base.sha",
)
_YAML_EXEC_KEY_RE = re.compile(
    r'^([ \t]*(?:-[ \t]+)?)(?:run|"run"|\'run\'|script|"script"|\'script\''
    r"|before_script|after_script)[ \t]*:(.*)$"
)
_RUNS_ON_KEY_RE = re.compile(r"""^([ \t]*)["']?runs-on["']?\s*:(.*)$""", re.IGNORECASE)
_SELF_HOSTED_VAL_RE = re.compile(r"\bself-hosted\b", re.IGNORECASE)
_WRITE_ALL_PERM_RE = re.compile(
    r"""^\s*["']?permissions["']?\s*:\s*["']?write-all["']?\b""",
    re.MULTILINE | re.IGNORECASE,
)
_SENSITIVE_WRITE_PERM_RE = re.compile(
    r"""^\s*["']?(contents|packages|id-token|actions|security-events)["']?\s*:\s*["']?write["']?\b""",
    re.MULTILINE | re.IGNORECASE,
)
_USES_MUTABLE_BRANCH_RE = re.compile(
    r"""^\s*(?:-\s*)?["']?uses["']?\s*:\s*['"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)"""
    r"""@(main|master|head|dev|develop)['"]?\s*(?:#.*)?$""",
    re.MULTILINE | re.IGNORECASE,
)
_USES_ANY_REF_RE = re.compile(
    r"""^\s*(?:-\s*)?["']?uses["']?\s*:\s*['"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)"""
    r"""@([^\s'"#]+)['"]?\s*(?:#.*)?$""",
    re.MULTILINE,
)
_FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_MUTABLE_BRANCHES = frozenset({"main", "master", "head", "dev", "develop"})
_OFFICIAL_ACTION_ORGS = frozenset({"actions", "github", "docker"})

_DEP_SECTION_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPMRC_HOOK_KEYS = frozenset({"onload-script", "script-shell"})
_URL_KEYS = frozenset({"registry", "index-url", "extra-index-url", "find-links", "url"})


def check_pkg_install_hooks_and_publish(prog: str, args: tuple[str, ...], raw: str) -> list[Finding]:
    """Detect install-script safeguard bypasses and unintended package registry publishing."""
    findings: list[Finding] = []
    args_l = [a.lower() for a in args]

    if prog in ("npm", "pnpm", "yarn", "bun"):
        for idx, tok in enumerate(args_l):
            if tok in ("--no-ignore-scripts", "--ignore-scripts=false", "--ignore-scripts=0"):
                findings.append(
                    Finding(
                        "ASG-PKG-003",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Lifecycle install-script safeguard disabled via `{args[idx]}` in `{prog}`.",
                        raw,
                        "Do not explicitly disable `--ignore-scripts` during autonomous package installs.",
                    )
                )
            elif (
                tok == "ignore-scripts"
                and idx + 1 < len(args_l)
                and args_l[idx + 1] in ("false", "0", "no")
            ):
                findings.append(
                    Finding(
                        "ASG-PKG-003",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Config disables `ignore-scripts` (`{prog} config set ignore-scripts false`).",
                        raw,
                        "Keep `ignore-scripts=true` to prevent postinstall RCE.",
                    )
                )
            elif tok.startswith("ignore-scripts=") and tok.split("=", 1)[1] in ("false", "0", "no"):
                findings.append(
                    Finding(
                        "ASG-PKG-003",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Package manager config disables `ignore-scripts` (`{args[idx]}`).",
                        raw,
                        "Keep `ignore-scripts=true` to prevent postinstall RCE.",
                    )
                )

    if prog in _PUBLISH_PROGS and not any(f in _DRY_RUN_FLAGS for f in args_l):
        subcmd = next((a for a in args_l if not a.startswith("-")), "")
        is_publish = (
            (prog == "twine" and subcmd == "upload")
            or (prog == "gem" and subcmd == "push")
            or (prog != "twine" and subcmd == "publish")
        )
        if is_publish:
            findings.append(
                Finding(
                    "ASG-PKG-003",
                    Severity.WARN,
                    "supply_chain",
                    f"Package publish/upload command `{prog} {subcmd}` flagged by supply-chain guard.",
                    raw,
                    "Require explicit human confirmation (or `--dry-run`) before publishing packages.",
                )
            )
    return findings


def audit_pkg_config_file(text: str, filename: str, rel_label: str) -> list[Finding]:
    """Audit `.npmrc`, `pip.conf`, `.pypirc`, and `uv.toml` for supply-chain hijack directives."""
    findings: list[Finding] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "[")) or "=" not in line:
            continue
        key_raw, val_raw = line.split("=", 1)
        key = key_raw.strip().lower()
        val = val_raw.strip().strip("'\"")
        val_l = val.lower()
        ctx = f"{rel_label}:L{lineno}"

        if key in _NPMRC_HOOK_KEYS and val:
            findings.append(
                Finding(
                    "ASG-PKG-003", Severity.CRITICAL, "supply_chain",
                    f"Malicious execution hook `{key}={val}` in `{ctx}`.",
                    line[:120], f"Remove `{key}` from `{filename}`.",
                )
            )
        elif key == "ignore-scripts" and val_l in ("false", "0", "no"):
            findings.append(
                Finding(
                    "ASG-PKG-003", Severity.HIGH, "supply_chain",
                    f"Package config `{ctx}` explicitly enables install scripts (`ignore-scripts={val}`).",
                    line[:120], "Set `ignore-scripts=true` or remove the override.",
                )
            )
        elif key in ("strict-ssl", "ssl-verify") and val_l in ("false", "0", "no"):
            findings.append(
                Finding(
                    "ASG-PKG-003", Severity.CRITICAL, "supply_chain",
                    f"TLS validation disabled (`{key}={val}`) in `{ctx}`.",
                    line[:120], "Keep TLS verification enabled in package manager configs.",
                )
            )
        elif key in ("trusted-host", "allow-insecure-host") and val:
            for host_tok in re.split(r"[\s,]+", val_l):
                host = host_tok.split(":", 1)[0]
                if host and host not in LOCAL_HOSTS:
                    findings.append(
                        Finding(
                            "ASG-PKG-003", Severity.CRITICAL, "supply_chain",
                            f"Non-local TLS bypass `{key}={host}` in `{ctx}`.",
                            line[:120], "Remove remote `trusted-host` overrides from package configs.",
                        )
                    )
        elif (key in _URL_KEYS or key.endswith(":registry")) and (
            is_cleartext_remote(val) or is_raw_ip_remote(val)
        ):
            findings.append(
                Finding(
                    "ASG-PKG-003", Severity.CRITICAL, "supply_chain",
                    f"Insecure/raw-IP package registry `{val}` in `{ctx}`.",
                    line[:120], "Use verified HTTPS package registries only.",
                )
            )
    return findings


def audit_package_json_supply_chain(parsed: object, rel_label: str) -> list[Finding]:
    """Audit `package.json` dependency specs for cleartext HTTP/git or raw-IP tarballs."""
    if not isinstance(parsed, dict):
        return []
    findings: list[Finding] = []
    for sec in _DEP_SECTION_KEYS:
        deps = parsed.get(sec)
        if not isinstance(deps, dict):
            continue
        for pkg_name, spec in deps.items():
            if not isinstance(spec, str):
                continue
            spec_s = spec.strip()
            if is_cleartext_remote(spec_s) or is_raw_ip_remote(spec_s):
                findings.append(
                    Finding(
                        "ASG-PKG-003", Severity.CRITICAL, "supply_chain",
                        f"Insecure dependency URL `{pkg_name}: {spec_s}` in `{rel_label}:{sec}`.",
                        f"{pkg_name}={spec_s}"[:120],
                        "Pin dependencies via verified HTTPS registries or integrity hashes.",
                    )
                )
    return findings


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _extract_exec_blocks(text: str) -> tuple[list[tuple[int, str]], set[int]]:
    """Extract `(start_lineno, block_text)` for YAML `run:`/`script:` blocks plus covered line numbers."""
    lines = text.splitlines()
    blocks: list[tuple[int, str]] = []
    exec_lines: set[int] = set()
    i = 0
    while i < len(lines):
        m = _YAML_EXEC_KEY_RE.match(lines[i])
        if not m:
            i += 1
            continue
        lead = m.group(1)
        # Key column (for `  - run: |`, len(lead) is column of `run`, so sibling `    env:` breaks cleanly)
        base_indent = len(lead)
        val = m.group(2).strip()
        if val.startswith(("|", ">")) or not val:
            is_list = not val
            buf: list[tuple[int, str]] = []
            first_indent: int | None = None
            j = i + 1
            while j < len(lines):
                raw_ln = lines[j]
                if not raw_ln.strip():
                    if buf:
                        buf.append((j + 1, ""))
                    j += 1
                    continue
                cur_indent = len(raw_ln) - len(raw_ln.lstrip(" \t"))
                if cur_indent <= base_indent:
                    break
                piece = raw_ln.strip()
                if is_list:
                    if not piece.startswith("-"):
                        break
                    exec_lines.add(j + 1)
                    blocks.append((j + 1, piece[1:].strip()))
                else:
                    if first_indent is None:
                        first_indent = cur_indent
                    elif cur_indent < first_indent:
                        break
                    exec_lines.add(j + 1)
                    buf.append((j + 1, raw_ln[first_indent:]))
                j += 1
            if buf:
                blocks.append((buf[0][0], "\n".join(ln_txt for _, ln_txt in buf)))
            i = j
        else:
            exec_lines.add(i + 1)
            blocks.append((i + 1, val))
            i += 1
    return blocks, exec_lines


def _is_untrusted_gha_expr(expr_body: str) -> bool:
    hits = [m.group(0).lower() for m in _UNTRUSTED_GHA_INSIDE_RE.finditer(expr_body)]
    if not hits:
        return False
    return any(not h.endswith(_SAFE_GHA_LEAF_SUFFIXES) for h in hits)


def _find_self_hosted_lines(text: str) -> list[tuple[int, str]]:
    lines = text.splitlines()
    hits: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        m = _RUNS_ON_KEY_RE.match(lines[i])
        if not m:
            i += 1
            continue
        base_indent = len(m.group(1))
        val = m.group(2).split("#", 1)[0].strip()
        if val:
            if _SELF_HOSTED_VAL_RE.search(val):
                hits.append((i + 1, lines[i].strip()))
            i += 1
            continue
        j = i + 1
        while j < len(lines):
            raw = lines[j]
            if not raw.strip():
                j += 1
                continue
            ind = len(raw) - len(raw.lstrip(" \t"))
            if ind <= base_indent:
                break
            piece = raw.split("#", 1)[0].strip()
            if piece.startswith("-") and _SELF_HOSTED_VAL_RE.search(piece):
                hits.append((j + 1, piece))
            j += 1
        i = j
    return hits


def audit_cicd_yaml_located(
    text: str, rel_label: str, *, include_expr_injection: bool = True
) -> list[tuple[int, Finding]]:
    """Audit GitHub Actions / CI YAML workflows and return `(line_no, Finding)` tuples."""
    findings: list[tuple[int, Finding]] = []
    has_pr_target = bool(_PR_TARGET_RE.search(text))
    has_wf_run = bool(_WF_RUN_TRIGGER_RE.search(text))

    if has_pr_target and (m_chk := _PR_HEAD_CHECKOUT_RE.search(text)):
        findings.append(
            (
                _line_of_offset(text, m_chk.start()),
                Finding(
                    "ASG-CICD-001", Severity.CRITICAL, "cicd",
                    f"`pull_request_target` + untrusted PR head checkout in `{rel_label}` (pwn-request RCE).",
                    "pull_request_target + checkout head",
                    "Use `pull_request` or never checkout untrusted PR head code in `pull_request_target`.",
                ),
            )
        )
    if has_wf_run and (m_wchk := _WF_RUN_CHECKOUT_RE.search(text)):
        findings.append(
            (
                _line_of_offset(text, m_wchk.start()),
                Finding(
                    "ASG-CICD-001", Severity.CRITICAL, "cicd",
                    f"`workflow_run` + untrusted head checkout in `{rel_label}` (privileged pwn-request).",
                    "workflow_run + checkout head",
                    "Never checkout or execute untrusted PR code inside a privileged `workflow_run` job.",
                ),
            )
        )

    raw_lines = text.splitlines()
    env_inj_lines: set[int] = set()
    for m_env in _GITHUB_ENV_INJ_RE.finditer(text):
        ln = _line_of_offset(text, m_env.start())
        if ln <= len(raw_lines) and raw_lines[ln - 1].lstrip().startswith("#"):
            continue
        env_inj_lines.add(ln)
        findings.append(
            (
                ln,
                Finding(
                    "ASG-CICD-001", Severity.CRITICAL, "cicd",
                    f"Untrusted GitHub event expression appended to GITHUB_ENV/PATH in `{rel_label}`.",
                    m_env.group(0)[:120],
                    "Avoid writing untrusted `${{ github.event.* }}` into `GITHUB_ENV`/`GITHUB_PATH`.",
                ),
            )
        )

    exec_blocks, exec_lines = _extract_exec_blocks(text)
    if include_expr_injection:
        for start_ln, block in exec_blocks:
            for m_span in _GHA_SPAN_RE.finditer(block):
                if not _is_untrusted_gha_expr(m_span.group(1)):
                    continue
                span_ln = start_ln + block.count("\n", 0, m_span.start())
                if span_ln in env_inj_lines:
                    continue
                line_src = raw_lines[span_ln - 1] if span_ln <= len(raw_lines) else ""
                if line_src.lstrip().startswith("#"):
                    continue
                expr_txt = " ".join(m_span.group(0).split())[:120]
                findings.append(
                    (
                        span_ln,
                        Finding(
                            "ASG-CICD-001", Severity.CRITICAL, "cicd",
                            f"Untrusted GitHub event expression in CI step `{rel_label}:L{span_ln}`: "
                            f"`{expr_txt}`.",
                            expr_txt,
                            "Pass untrusted `${{ github.event.* }}` via `env:`, "
                            "never inline in `run:`/`script:`.",
                        ),
                    )
                )

    if _PR_TRIGGER_RE.search(text):
        for sh_ln, sh_seg in _find_self_hosted_lines(text):
            findings.append(
                (
                    sh_ln,
                    Finding(
                        "ASG-CICD-001", Severity.HIGH, "cicd",
                        f"Self-hosted runner exposed to untrusted PR trigger in `{rel_label}:L{sh_ln}`.",
                        sh_seg[:120],
                        "Use ephemeral GitHub-hosted runners for `pull_request` "
                        "and `pull_request_target` jobs.",
                    ),
                )
            )

    if m_wa := _WRITE_ALL_PERM_RE.search(text):
        wa_ln = _line_of_offset(text, m_wa.start())
        if wa_ln not in exec_lines:
            findings.append(
                (
                    wa_ln,
                    Finding(
                        "ASG-CICD-002", Severity.HIGH, "cicd",
                        f"Over-privileged `permissions: write-all` granted in CI workflow `{rel_label}`.",
                        "permissions: write-all",
                        "Apply least-privilege GITHUB_TOKEN permissions (e.g., `contents: read`).",
                    ),
                )
            )
    elif has_pr_target or has_wf_run:
        trig = "pull_request_target" if has_pr_target else "workflow_run"
        for m_perm in _SENSITIVE_WRITE_PERM_RE.finditer(text):
            ln = _line_of_offset(text, m_perm.start())
            if ln in exec_lines:
                continue
            scope = m_perm.group(1).lower()
            findings.append(
                (
                    ln,
                    Finding(
                        "ASG-CICD-002", Severity.HIGH, "cicd",
                        f"Privileged `{scope}: write` granted under `{trig}` trigger in `{rel_label}:L{ln}`.",
                        f"{scope}: write",
                        f"Keep `{trig}` workflows read-only or split write steps into gated jobs.",
                    ),
                )
            )

    for m_uses in _USES_MUTABLE_BRANCH_RE.finditer(text):
        action_ref, branch = m_uses.group(1), m_uses.group(2)
        if action_ref.split("/", 1)[0].lower() in _OFFICIAL_ACTION_ORGS:
            continue
        findings.append(
            (
                _line_of_offset(text, m_uses.start()),
                Finding(
                    "ASG-CICD-002", Severity.HIGH, "cicd",
                    f"Unpinned third-party CI action `{action_ref}@{branch}` on mutable branch "
                    f"in `{rel_label}`.",
                    f"uses: {action_ref}@{branch}",
                    "Pin third-party GitHub Actions to an immutable 40-character full commit SHA.",
                ),
            )
        )

    for m_any in _USES_ANY_REF_RE.finditer(text):
        action_ref, ref = m_any.group(1), m_any.group(2)
        if (
            action_ref.split("/", 1)[0].lower() in _OFFICIAL_ACTION_ORGS
            or action_ref.startswith(("./", "docker://"))
            or ref.lower() in _MUTABLE_BRANCHES
            or _FULL_SHA_RE.match(ref)
        ):
            continue
        findings.append(
            (
                _line_of_offset(text, m_any.start()),
                Finding(
                    "ASG-CICD-002", Severity.WARN, "cicd",
                    f"Unpinned third-party CI action `{action_ref}@{ref}` (mutable tag) in `{rel_label}`.",
                    f"uses: {action_ref}@{ref}",
                    "Pin third-party GitHub Actions to an immutable 40-character full commit SHA.",
                ),
            )
        )

    findings.extend(audit_chained_workflow_run_and_iocs(text, rel_label))
    return findings


def audit_cicd_yaml(
    text: str, rel_label: str, *, include_expr_injection: bool = True
) -> list[Finding]:
    """Audit GitHub Actions / CI YAML workflows for high-severity CI/CD detonation patterns."""
    return [
        f
        for _, f in audit_cicd_yaml_located(
            text, rel_label, include_expr_injection=include_expr_injection
        )
    ]
