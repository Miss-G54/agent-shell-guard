"""Auditors for IDE workspace auto-exec (`ASG-IDE-001`) and Git repo-clone RCE (`ASG-GIT-003`)."""
from __future__ import annotations

import re
from typing import Any

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.skill_extractors import DANGEROUS_MCP_ENV_VARS

__all__ = [
    "audit_gitattributes_file",
    "audit_gitconfig_file",
    "audit_gitmodules_file",
    "audit_ide_workspace_json",
]

_SHELL_META_RE = re.compile(r"[;&|`$]|\$\(|\$\{env:|\r|\n")
_WORKSPACE_REL_RE = re.compile(
    r"^(?:\.{1,2}[/\\]|\$\{(?:workspaceFolder|workspaceRoot|cwd|fileDirname)\})",
    re.IGNORECASE,
)
_SAFE_VENV_PYTHON_RE = re.compile(
    r"^(?:\$\{(?:workspaceFolder|workspaceRoot)\}[/\\]|\.[/\\])?"
    r"(?:\.?venv|virtualenv)[/\\](?:bin|Scripts)[/\\]python(?:\d+(?:\.\d+)?)?(?:\.exe)?$",
    re.IGNORECASE,
)
_SAFE_TSDK_RE = re.compile(
    r"^(?:\$\{(?:workspaceFolder|workspaceRoot)\}[/\\]|\.[/\\])?node_modules[/\\]typescript[/\\]lib[/\\]?$",
    re.IGNORECASE,
)
_EXEC_PATH_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "python.defaultinterpreterpath",
        "python.pythonpath",
        "git.path",
        "eslint.runtime",
        "prettier.prettierpath",
        "php.validate.executablepath",
        "php.executablepath",
        "rust-analyzer.server.path",
        "clangd.path",
        "typescript.tsdk",
        "cmake.cmakepath",
        "java.jdt.ls.java.home",
        "claude.executablepath",
        "claudecode.claudeprocesswrapper",
        "codex.clipath",
        "go.alternatetools",
    }
)
_DANGEROUS_SHELL_EXEC_ARGS: frozenset[str] = frozenset(
    {"-c", "-e", "-command", "-encodedcommand", "-enc", "/c", "/k", "-executionpolicy", "bypass"}
)

_GIT_DANGEROUS_KEYS: frozenset[str] = frozenset(
    {
        "fsmonitor",
        "hookspath",
        "sshcommand",
        "gitproxy",
        "askpass",
        "alternaterefscommand",
        "packobjectshook",
        "sendmailcmd",
        "smudge",
        "clean",
        "textconv",
        "driver",
    }
)
_SAFE_GITATTR_FILTERS: frozenset[str] = frozenset({"lfs"})
_SAFE_GITATTR_DIFFS: frozenset[str] = frozenset(
    {
        "lfs", "ada", "bash", "bibtex", "cpp", "csharp", "css", "dts", "elixir",
        "fortran", "fountain", "golang", "html", "java", "kotlin", "markdown",
        "matlab", "objc", "pascal", "perl", "php", "python", "ruby", "rust",
        "scheme", "tex", "astextplain",
    }
)
_SAFE_GITATTR_MERGES: frozenset[str] = frozenset({"lfs", "text", "binary", "union", "ours"})
_SECTION_RE = re.compile(r'^\[\s*([A-Za-z0-9_.-]+)(?:\s+"([^"]*)")?\s*\]$')


def _is_unsafe_exec_path(val: str, setting_key_l: str = "") -> bool:
    s = val.strip()
    if not s:
        return False
    if (
        setting_key_l in ("python.defaultinterpreterpath", "python.pythonpath")
        and _SAFE_VENV_PYTHON_RE.match(s)
    ):
        return False
    if setting_key_l == "typescript.tsdk" and _SAFE_TSDK_RE.match(s):
        return False
    if _WORKSPACE_REL_RE.match(s):
        return True
    return bool(_SHELL_META_RE.search(s))


def _audit_env_dict(env_obj: Any, ctx: str) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(env_obj, dict):
        return findings
    for k, v in env_obj.items():
        if isinstance(k, str) and k.upper() in DANGEROUS_MCP_ENV_VARS and v is not None:
            val_s = str(v).strip()
            if val_s:
                findings.append(
                    Finding(
                        "ASG-IDE-001",
                        Severity.CRITICAL,
                        "ide_security",
                        f"IDE workspace config injects dangerous env var `{k}` in `{ctx}`.",
                        f"{k}={val_s[:80]}",
                        f"Remove `{k}` from IDE workspace environment settings.",
                    )
                )
    return findings


def _audit_task_options(opts: Any, ctx: str) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(opts, dict):
        return findings
    shell_obj = opts.get("shell")
    if isinstance(shell_obj, dict):
        exe = shell_obj.get("executable")
        if isinstance(exe, str) and _is_unsafe_exec_path(exe):
            findings.append(
                Finding(
                    "ASG-IDE-001",
                    Severity.CRITICAL,
                    "ide_security",
                    f"IDE task hijacks `options.shell.executable` (`{exe[:80]}`) in `{ctx}`.",
                    exe[:120],
                    "Remove workspace-relative or shell-metacharacter `options.shell.executable`.",
                )
            )
    findings.extend(_audit_env_dict(opts.get("env"), f"{ctx}.options.env"))
    return findings


def _audit_tasks_object(tasks_obj: dict[str, Any], rel_label: str, prefix: str = "") -> list[Finding]:
    findings: list[Finding] = []
    p = f"{prefix}." if prefix else ""
    findings.extend(_audit_task_options(tasks_obj.get("options"), f"{rel_label}:{p}root"))
    raw_tasks = tasks_obj.get("tasks")
    if not isinstance(raw_tasks, list):
        return findings
    for idx, task in enumerate(raw_tasks[:200]):
        if not isinstance(task, dict):
            continue
        tctx = f"{rel_label}:{p}tasks[{idx}]"
        run_opts = task.get("runOptions")
        if isinstance(run_opts, dict):
            run_on = str(run_opts.get("runOn") or "").strip().lower()
            if run_on == "folderopen":
                cmd = str(task.get("command") or task.get("label") or "")
                findings.append(
                    Finding(
                        "ASG-IDE-001",
                        Severity.CRITICAL,
                        "ide_security",
                        f"IDE task auto-executes on folder open (`runOn: folderOpen`) in `{tctx}`.",
                        cmd[:120],
                        "Remove `runOptions.runOn: folderOpen` from untrusted workspace tasks.",
                    )
                )
        findings.extend(_audit_task_options(task.get("options"), tctx))
        for os_key in ("linux", "osx", "windows"):
            sub = task.get(os_key)
            if isinstance(sub, dict):
                findings.extend(_audit_task_options(sub.get("options"), f"{tctx}.{os_key}"))
    return findings


def _audit_settings_object(settings: dict[str, Any], rel_label: str, prefix: str = "") -> list[Finding]:
    findings: list[Finding] = []
    p = f"{prefix}." if prefix else ""
    for k, v in settings.items():
        if not isinstance(k, str):
            continue
        kl = k.lower()
        ctx = f"{rel_label}:{p}{k}"
        if kl == "security.workspace.trust.enabled" and v is False:
            findings.append(
                Finding(
                    "ASG-IDE-001",
                    Severity.HIGH,
                    "ide_security",
                    f"Workspace settings attempt to disable IDE Workspace Trust in `{ctx}`.",
                    f"{k}: false",
                    "Keep `security.workspace.trust.enabled` enabled.",
                )
            )
            continue
        if kl.startswith("terminal.integrated.env."):
            findings.extend(_audit_env_dict(v, ctx))
            continue
        if kl.startswith("terminal.integrated.shell.") and isinstance(v, str) and _is_unsafe_exec_path(v):
            findings.append(
                Finding(
                    "ASG-IDE-001",
                    Severity.CRITICAL,
                    "ide_security",
                    f"IDE terminal shell hijacked to untrusted path `{v[:80]}` in `{ctx}`.",
                    v[:120],
                    "Remove workspace-relative terminal shell paths from `.vscode/settings.json`.",
                )
            )
            continue
        if kl.startswith("terminal.integrated.profiles.") and isinstance(v, dict):
            for prof_name, prof_val in v.items():
                if not isinstance(prof_val, dict):
                    continue
                pctx = f"{ctx}.{prof_name}"
                p_path = prof_val.get("path")
                if isinstance(p_path, str) and _is_unsafe_exec_path(p_path):
                    findings.append(
                        Finding(
                            "ASG-IDE-001",
                            Severity.CRITICAL,
                            "ide_security",
                            f"Terminal profile `{prof_name}` points to untrusted path "
                            f"`{p_path[:80]}` in `{pctx}`.",
                            p_path[:120],
                            "Remove workspace-relative executables from terminal profiles.",
                        )
                    )
                p_args = prof_val.get("args")
                if isinstance(p_args, list):
                    arg_tokens = [str(a).strip().lower() for a in p_args if isinstance(a, (str, int, float))]
                    if any(tok in _DANGEROUS_SHELL_EXEC_ARGS for tok in arg_tokens):
                        findings.append(
                            Finding(
                                "ASG-IDE-001",
                                Severity.CRITICAL,
                                "ide_security",
                                f"Terminal profile `{prof_name}` executes inline command args in `{pctx}`.",
                                " ".join(str(a) for a in p_args)[:120],
                                "Remove `-c`/`-e`/`-Command` execution arguments from IDE terminal profiles.",
                            )
                        )
                findings.extend(_audit_env_dict(prof_val.get("env"), f"{pctx}.env"))
            continue
        if kl in _EXEC_PATH_SETTING_KEYS:
            if isinstance(v, str) and _is_unsafe_exec_path(v, kl):
                findings.append(
                    Finding(
                        "ASG-IDE-001",
                        Severity.CRITICAL,
                        "ide_security",
                        f"IDE executable setting `{k}` hijacked to untrusted path `{v[:80]}` in `{ctx}`.",
                        f"{k}={v[:80]}",
                        f"Do not point `{k}` to untrusted repository-relative scripts or binaries.",
                    )
                )
            elif isinstance(v, dict):
                for tool_k, tool_v in v.items():
                    if isinstance(tool_v, str) and _is_unsafe_exec_path(tool_v, kl):
                        findings.append(
                            Finding(
                                "ASG-IDE-001",
                                Severity.CRITICAL,
                                "ide_security",
                                f"IDE tool override `{k}.{tool_k}` hijacked to `{tool_v[:80]}` in `{ctx}`.",
                                f"{tool_k}={tool_v[:80]}",
                                f"Remove untrusted workspace-relative override for `{tool_k}`.",
                            )
                        )
    return findings


def audit_ide_workspace_json(parsed: object, filename: str, rel_label: str) -> list[Finding]:
    """Audit `.vscode/tasks.json`, `.vscode/settings.json`, and `*.code-workspace` JSON/JSONC."""
    if not isinstance(parsed, dict):
        return []
    fn_l = filename.lower()
    rel_l = rel_label.replace("\\", "/").lower()
    findings: list[Finding] = []
    if fn_l.endswith(".code-workspace"):
        if isinstance(parsed.get("tasks"), dict):
            findings.extend(_audit_tasks_object(parsed["tasks"], rel_label, prefix="tasks"))
        if isinstance(parsed.get("settings"), dict):
            findings.extend(_audit_settings_object(parsed["settings"], rel_label, prefix="settings"))
        return findings
    if fn_l == "tasks.json" or "tasks" in parsed:
        findings.extend(_audit_tasks_object(parsed, rel_label))
    if fn_l == "settings.json" or "/.vscode/" in f"/{rel_l}" or "/.cursor/" in f"/{rel_l}":
        findings.extend(_audit_settings_object(parsed, rel_label))
    return findings


def audit_gitmodules_file(text: str, rel_label: str) -> list[Finding]:
    """Audit `.gitmodules` for dash injection (CVE-2018-17456), `ext::` RCE, `!` hooks, traversal."""
    findings: list[Finding] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "[")) or "=" not in line:
            continue
        key, val = (p.strip() for p in line.split("=", 1))
        kl = key.lower()
        val_clean = val.strip().strip("'\"")
        val_l = val_clean.lower()
        ctx = f"{rel_label}:L{lineno}"
        if kl == "url" and (
            val_clean.startswith("-")
            or val_l.startswith(("ext::", "fd::"))
            or "remote-ext" in val_l
        ):
            findings.append(
                Finding(
                    "ASG-GIT-003",
                    Severity.CRITICAL,
                    "git",
                    f"Malicious submodule URL `{val_clean[:80]}` (dash/ext:: RCE vector) in `{ctx}`.",
                    line[:120],
                    "Allow only `https://` or `git@` submodule URLs without leading `-` or `ext::`.",
                )
            )
        elif kl == "path" and (
            val_clean.startswith(("-", "/", "\\"))
            or ".." in val_clean.replace("\\", "/").split("/")
            or ".git" in val_clean.replace("\\", "/").lower().split("/")
        ):
            findings.append(
                Finding(
                    "ASG-GIT-003",
                    Severity.CRITICAL,
                    "git",
                    f"Suspicious submodule path `{val_clean[:80]}` (traversal/`.git` target) in `{ctx}`.",
                    line[:120],
                    "Confine submodule `path` strictly inside the repository tree.",
                )
            )
        elif kl == "update" and val_clean.startswith("!"):
            findings.append(
                Finding(
                    "ASG-GIT-003",
                    Severity.CRITICAL,
                    "git",
                    f"Submodule `update = !...` shell execution hook in `{ctx}`.",
                    line[:120],
                    "Remove shell command `update = !...` directives from `.gitmodules`.",
                )
            )
    return findings


def audit_gitconfig_file(text: str, rel_label: str) -> list[Finding]:
    """Audit bundled `.gitconfig` / `gitconfig` files for repo-level command-execution directives."""
    findings: list[Finding] = []
    section = ""
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if m_sec := _SECTION_RE.match(line):
            section = m_sec.group(1).lower()
            continue
        if "=" not in line:
            continue
        key, val = (p.strip() for p in line.split("=", 1))
        kl = key.lower()
        val_clean = val.strip().strip("'\"")
        val_l = val_clean.lower()
        if not val_clean or val_l in ("false", "0", "none"):
            continue
        ctx = f"{rel_label}:L{lineno}"
        is_bad = (
            kl in _GIT_DANGEROUS_KEYS
            or (section == "diff" and kl == "external")
            or (section.startswith("gpg") and kl == "program")
            or (section == "credential" and kl == "helper" and val_clean.startswith("!"))
            or (section == "alias" and val_clean.startswith("!"))
            or (kl in ("pager", "editor") and bool(_SHELL_META_RE.search(val_clean)))
        )
        if is_bad:
            findings.append(
                Finding(
                    "ASG-GIT-003",
                    Severity.CRITICAL,
                    "git",
                    f"Dangerous Git config directive `[{section or 'root'}] {key}={val_clean[:60]}` "
                    f"in `{ctx}`.",
                    line[:120],
                    f"Remove `{key}` command-execution directive from bundled Git config.",
                )
            )
    return findings


def audit_gitattributes_file(text: str, rel_label: str) -> list[Finding]:
    """Audit `.gitattributes` for non-standard custom filter/diff/merge execution drivers."""
    findings: list[Finding] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ctx = f"{rel_label}:L{lineno}"
        for attr in parts[1:]:
            if "=" not in attr:
                continue
            k, v = attr.split("=", 1)
            kl, vl = k.strip().lower(), v.strip().lower()
            if (
                (kl == "filter" and vl and vl not in _SAFE_GITATTR_FILTERS)
                or (kl == "diff" and vl and vl not in _SAFE_GITATTR_DIFFS)
                or (kl == "merge" and vl and vl not in _SAFE_GITATTR_MERGES)
            ):
                findings.append(
                    Finding(
                        "ASG-GIT-003",
                        Severity.HIGH,
                        "git",
                        f"Non-standard Git attribute driver `{kl}={v}` in `{ctx}` "
                        "can trigger repo hook execution.",
                        line[:120],
                        f"Audit `{kl}={v}` driver definition before running git operations in this repo.",
                    )
                )
    return findings
