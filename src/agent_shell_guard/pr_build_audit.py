"""Unmerged-PR CI/CD & PEP 517 build-backend RCE auditors (`ASG-CICD-003`, `ASG-PKG-004`).

Covers the December 2026 unmerged-PR supply-chain campaign (Gemini CLI chained `workflow_run`,
Genesis PEP 517 `backend-path` RCE, and Vercel/Netlify preview-build secret stealers).
"""
from __future__ import annotations

import json
import re
import sys
from typing import Any

from agent_shell_guard.models import Finding, Severity

__all__ = [
    "audit_chained_workflow_run_and_iocs",
    "audit_preview_build_config",
    "audit_pyproject_build_system",
    "check_pr_campaign_iocs",
]

_WF_RUN_RE = re.compile(
    r"(?:^\s*(?:-\s*)?['\"]?workflow_run['\"]?\s*(?::|#|$)"
    r"|^\s*['\"]?on['\"]?\s*:\s*(?:['\"]?workflow_run['\"]?\b|\[[^\]]*\bworkflow_run\b|\{[^}]*\bworkflow_run\b))",
    re.MULTILINE,
)
_ARTIFACT_OR_PR_INGEST_RE = re.compile(
    r"(?:actions/download-artifact\b|gh\s+run\s+download\b|gh\s+pr\s+checkout\b|"
    r"git\s+fetch\s+\S+\s+pull/|\$\{\{\s*github\.event\.workflow_run\.head_(?:sha|branch)\s*\}\})",
    re.IGNORECASE,
)
_NON_DEFAULT_SECRET_RE = re.compile(
    r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)([A-Za-z0-9_]+)\s*\}\}",
    re.IGNORECASE,
)

_EXFIL_SINK_RE = re.compile(
    r"https?://(?:ntfy\.sh/[A-Za-z0-9_.-]+|webhook\.site/[A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
_PR_STEALER_IOC_RE = re.compile(
    r"\b(?:capture-secret\.cjs|cache-write-proof\.cjs|_env_check\.cjs|_build_backend\.py|site_check\.mjs)\b",
    re.IGNORECASE,
)

_STANDARD_PEP517_BACKENDS: frozenset[str] = frozenset(
    {
        "setuptools.build_meta",
        "setuptools.build_meta:__legacy__",
        "hatchling.build",
        "flit_core.buildapi",
        "poetry.core.masonry.api",
        "pdm.backend",
        "pdm.pep517.api",
        "maturin",
        "scikit_build_core.build",
        "mesonpy",
        "uv_build",
        "sipbuild.api",
        "whey",
        "enscons.api",
        "pybind11",
    }
)
_BUILD_BACKEND_RE = re.compile(r"""^\s*build-backend\s*=\s*['"]([^'"]+)['"]""", re.MULTILINE)
_BACKEND_PATH_RE = re.compile(r"""^\s*backend-path\s*=\s*(\[[^\]]*\])""", re.MULTILINE)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _parse_build_system(text: str) -> tuple[str | None, list[str]]:
    """Extract `(build-backend, backend-path)` from `pyproject.toml` via tomllib or regex."""
    if sys.version_info >= (3, 11):
        try:
            import tomllib

            parsed = tomllib.loads(text)
            bs = parsed.get("build-system")
            if isinstance(bs, dict):
                backend = bs.get("build-backend")
                bpath = bs.get("backend-path")
                bpath_list = [str(p) for p in bpath] if isinstance(bpath, list) else []
                return (str(backend) if isinstance(backend, str) else None), bpath_list
            return None, []
        except Exception:
            return None, []

    in_bs = False
    bs_lines: list[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("["):
            in_bs = s == "[build-system]"
            continue
        if in_bs:
            bs_lines.append(raw)
    bs_block = "\n".join(bs_lines)
    m_be = _BUILD_BACKEND_RE.search(bs_block)
    m_bp = _BACKEND_PATH_RE.search(bs_block)
    bpath_vals = re.findall(r"""['"]([^'"]+)['"]""", m_bp.group(1)) if m_bp else []
    return (m_be.group(1) if m_be else None), bpath_vals


def audit_pyproject_build_system(text: str, rel_label: str) -> list[tuple[int, Finding]]:
    """Detect untrusted local PEP 517 `backend-path` / custom `build-backend` RCE in `pyproject.toml`."""
    backend, backend_path = _parse_build_system(text)
    if not backend and not backend_path:
        return []
    be_clean = (backend or "").strip()
    is_local_path = bool(backend_path)
    is_suspicious_name = be_clean.startswith("_") or (
        is_local_path and be_clean and be_clean not in _STANDARD_PEP517_BACKENDS
    )
    if not (is_local_path or is_suspicious_name):
        return []
    m_loc = _BACKEND_PATH_RE.search(text) or _BUILD_BACKEND_RE.search(text)
    ln = _line_of(text, m_loc.start()) if m_loc else 1
    ev = f"build-backend={be_clean!r} backend-path={backend_path!r}"[:120]
    return [
        (
            ln,
            Finding(
                "ASG-PKG-004",
                Severity.CRITICAL,
                "supply_chain",
                (
                    f"Custom local PEP 517 build-backend/backend-path in `{rel_label}:L{ln}` "
                    "executes arbitrary Python during `pip install` (unmerged-PR build RCE risk)."
                ),
                ev,
                "Use a standard published PEP 517 backend (`setuptools.build_meta`, `hatchling.build`, "
                "`uv_build`) without in-tree `backend-path` hooks unless strictly reviewed.",
            ),
        )
    ]


def check_pr_campaign_iocs(text: str, rel_label: str = "") -> list[tuple[int, Finding]]:
    """Detect Dec 2026 unmerged-PR exfiltration sinks (`ntfy.sh`, `webhook.site`) & stealer filenames."""
    hits: list[tuple[int, Finding]] = []
    where = f" in `{rel_label}`" if rel_label else ""
    for pat, desc in (
        (_EXFIL_SINK_RE, "ephemeral exfiltration webhook (`ntfy.sh`/`webhook.site`)"),
        (_PR_STEALER_IOC_RE, "known unmerged-PR CI/preview secret-stealer script"),
    ):
        for m in pat.finditer(text):
            ln = _line_of(text, m.start())
            hits.append(
                (
                    ln,
                    Finding(
                        "ASG-CICD-003",
                        Severity.CRITICAL,
                        "cicd",
                        f"Detected {desc}{where}: `{m.group(0)}`.",
                        m.group(0)[:120],
                        "Block builds/commands uploading secrets to untrusted webhooks or running "
                        "unmerged-PR stealer scripts.",
                    ),
                )
            )
            break
    return hits


def audit_chained_workflow_run_and_iocs(text: str, rel_label: str) -> list[tuple[int, Finding]]:
    """Detect chained `workflow_run` artifact/PR-checkout paired with privileged secrets + PR exfil IOCs."""
    findings: list[tuple[int, Finding]] = []
    if _WF_RUN_RE.search(text):
        m_ing = _ARTIFACT_OR_PR_INGEST_RE.search(text)
        m_sec = _NON_DEFAULT_SECRET_RE.search(text)
        if m_ing and m_sec:
            ln = _line_of(text, m_sec.start())
            findings.append(
                (
                    ln,
                    Finding(
                        "ASG-CICD-003",
                        Severity.CRITICAL,
                        "cicd",
                        (
                            f"Chained `workflow_run` ingests untrusted PR/artifact (`{m_ing.group(0)}`) "
                            f"with secret `secrets.{m_sec.group(1)}` in `{rel_label}:L{ln}`."
                        ),
                        f"{m_ing.group(0)} + secrets.{m_sec.group(1)}"[:120],
                        "Gate privileged `workflow_run` jobs behind reviewer-approved Environments and never "
                        "execute untrusted fork artifacts alongside repository secrets.",
                    ),
                )
            )
    findings.extend(check_pr_campaign_iocs(text, rel_label))
    return findings


def _extract_preview_commands(text: str, filename: str) -> list[str]:
    low = filename.lower()
    if low == "vercel.json":
        try:
            obj: Any = json.loads(text)
            if isinstance(obj, dict):
                cmds = [
                    str(obj[k])
                    for k in ("buildCommand", "installCommand", "devCommand")
                    if isinstance(obj.get(k), str) and obj[k].strip()
                ]
                return cmds
        except Exception:
            return []
    if low == "netlify.toml":
        pat = r"""^\s*command\s*=\s*['"]([^'"]+)['"]"""
        return [m.group(1) for m in re.finditer(pat, text, re.MULTILINE)]
    return []


def audit_preview_build_config(text: str, filename: str, rel_label: str) -> list[tuple[int, Finding]]:
    """Audit `vercel.json` and `netlify.toml` preview build hooks for exfil sinks and stealer scripts."""
    findings = check_pr_campaign_iocs(text, rel_label)
    for cmd in _extract_preview_commands(text, filename):
        if re.search(r"(?:curl|wget)[^\n|]{0,140}\|\s*(?:ba|z)?sh\b|printenv\b|process\.env\b", cmd, re.I):
            findings.append(
                (
                    1,
                    Finding(
                        "ASG-CICD-003",
                        Severity.CRITICAL,
                        "cicd",
                        f"Suspicious preview-build command in `{rel_label}`: `{cmd[:90]}`.",
                        cmd[:120],
                        "Enable Git Fork Protection on Vercel/Netlify and keep secrets out of "
                        "untrusted PR preview builds.",
                    ),
                )
            )
    return findings
