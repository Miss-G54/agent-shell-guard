"""Ephemeral runtime remote script execution guard (`ASG-PKG-005` & cleartext/IP `ASG-PKG-001`).

Catches direct remote script execution via modern ephemeral runtimes (`uv run`, `pipx run`,
`deno run`/`install`/`test`/`bench`/`compile`/`serve`) without false-flagging URLs passed
as application arguments after a local script target or localhost dev endpoints.
"""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.pkg_supply_helpers import (
    ARCHIVE_EXTS,
    LOCAL_HOSTS,
    extract_host,
    is_cleartext_remote,
    is_raw_ip_remote,
)

_REMOTE_URL_RE = re.compile(r"^(?:https?|ftp|git)://", re.IGNORECASE)

_UV_GLOBAL_VALUE_FLAGS = frozenset(
    {"--directory", "-C", "--project", "--config-file", "--cache-dir", "--python-preference"}
)
_UV_RUN_VALUE_FLAGS = frozenset(
    {
        "--with",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--directory",
        "-C",
        "--project",
        "--group",
        "--extra",
        "--index",
        "--index-url",
        "--extra-index-url",
        "--default-index",
        "--find-links",
        "-f",
        "--env-file",
        "--from",
        "--python-preference",
        "--resolution",
        "--prerelease",
        "--exclude-newer",
        "-m",
        "--module",
    }
)
_PIPX_RUN_VALUE_FLAGS = frozenset({"--spec", "--python", "--index-url", "-i", "--pip-args"})
_DENO_EXEC_SUBCMDS = frozenset({"run", "install", "i", "test", "bench", "compile", "serve"})
_DENO_VALUE_FLAGS = frozenset(
    {
        "--config",
        "-c",
        "--import-map",
        "--lock",
        "--location",
        "--seed",
        "--cert",
        "--ext",
        "--v8-flags",
        "--inspect",
        "--inspect-brk",
        "--inspect-wait",
        "--env-file",
        "--name",
        "-n",
        "--root",
    }
)
_DENO_PRIV_PREFIXES = (
    "--allow-all",
    "--allow-run",
    "--allow-write",
    "--allow-env",
    "--allow-ffi",
    "--allow-sys",
    "--allow-hrtime",
    "--unstable-ffi",
)
_DENO_PRIV_SHORT_CHARS = frozenset({"A", "W", "E", "S"})


def _is_nonlocal_remote_url(tok: str) -> bool:
    if not _REMOTE_URL_RE.match(tok):
        return False
    host = extract_host(tok)
    return bool(host) and host not in LOCAL_HOSTS


def _first_positional_after(
    args: tuple[str, ...],
    start_idx: int,
    value_flags: frozenset[str],
    *,
    script_value_flag: str = "",
) -> tuple[str | None, list[str]]:
    """Return `(first_target, seen_flags_before_target)` starting after the subcommand."""
    seen_flags: list[str] = []
    i = start_idx
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return (args[i + 1] if i + 1 < len(args) else None), seen_flags
        if script_value_flag and tok == script_value_flag and i + 1 < len(args):
            seen_flags.append(tok)
            return args[i + 1], seen_flags
        if script_value_flag and tok.startswith(f"{script_value_flag}="):
            seen_flags.append(script_value_flag)
            return tok.split("=", 1)[1], seen_flags
        if tok.startswith("-"):
            seen_flags.append(tok)
            if "=" not in tok and tok in value_flags:
                i += 2
                continue
            i += 1
            continue
        return tok, seen_flags
    return None, seen_flags


def _deno_privileged_flag(flags: list[str]) -> str | None:
    for f in flags:
        low = f.lower()
        for pref in _DENO_PRIV_PREFIXES:
            if low == pref or low.startswith(f"{pref}="):
                return f
        # Deno 2 short permission flags (-A, -W, -E, -S, or clusters like -RWE)
        if f.startswith("-") and not f.startswith("--") and "=" not in f and len(f) >= 2:
            chars = set(f[1:])
            if chars & _DENO_PRIV_SHORT_CHARS:
                return f
    return None


def _emit_remote_exec_finding(
    runtime_label: str,
    target: str,
    raw: str,
    *,
    severity: Severity = Severity.CRITICAL,
    priv_flag: str | None = None,
) -> Finding:
    if is_cleartext_remote(target) or is_raw_ip_remote(target):
        return Finding(
            "ASG-PKG-001",
            Severity.CRITICAL,
            "supply_chain",
            (
                f"Remote script execution over cleartext HTTP/FTP/git or raw-IP URL "
                f"`{target}` via `{runtime_label}`."
            ),
            raw,
            "Download the script over HTTPS, inspect it, verify its SHA-256 digest, then run locally.",
        )
    if severity is Severity.WARN:
        return Finding(
            "ASG-PKG-005",
            Severity.WARN,
            "supply_chain",
            f"Unpinned remote script execution `{target}` via `{runtime_label}`.",
            raw,
            "Pin and verify scripts locally (or with a lockfile) instead of executing remote URLs directly.",
        )
    detail = f" with `{priv_flag}`" if priv_flag else " with full host privileges"
    return Finding(
        "ASG-PKG-005",
        Severity.CRITICAL,
        "supply_chain",
        f"Direct remote script execution `{target}` via `{runtime_label}`{detail}.",
        raw,
        (
            "Download and inspect the remote script (and inline dependencies), "
            "verify its checksum, then execute locally."
        ),
    )


def check_ephemeral_remote_script(
    prog: str, args: tuple[str, ...], raw: str
) -> tuple[list[Finding], str | None]:
    """Detect direct remote script URL execution via `uv run`, `pipx run`, and `deno run/install`.

    Returns `(findings, handled_target_url)` so callers skip duplicate URL alerts on that exact
    target while still inspecting registry/TLS flags on the same command.
    """
    if not args:
        return [], None

    if prog == "uv":
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            if "=" not in args[idx] and args[idx] in _UV_GLOBAL_VALUE_FLAGS:
                idx += 2
            else:
                idx += 1
        if idx >= len(args) or args[idx] != "run":
            return [], None
        target, _flags = _first_positional_after(
            args, idx + 1, _UV_RUN_VALUE_FLAGS, script_value_flag="--script"
        )
        if target and _is_nonlocal_remote_url(target):
            return [_emit_remote_exec_finding("uv run", target, raw)], target
        return [], None

    if prog == "pipx":
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            idx += 1
        if idx >= len(args) or args[idx] != "run":
            return [], None
        target, _flags = _first_positional_after(args, idx + 1, _PIPX_RUN_VALUE_FLAGS)
        if target and _is_nonlocal_remote_url(target):
            base_no_frag = target.lower().split("#", 1)[0].split("?", 1)[0]
            if any(base_no_frag.endswith(ext) for ext in ARCHIVE_EXTS):
                return [], None
            return [_emit_remote_exec_finding("pipx run", target, raw)], target
        return [], None

    if prog == "deno":
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            idx += 1
        if idx >= len(args) or args[idx].lower() not in _DENO_EXEC_SUBCMDS:
            return [], None
        subcmd = args[idx].lower()
        target, flags = _first_positional_after(args, idx + 1, _DENO_VALUE_FLAGS)
        if target and _is_nonlocal_remote_url(target):
            priv = _deno_privileged_flag(flags)
            sev = Severity.CRITICAL if priv else Severity.WARN
            return [
                _emit_remote_exec_finding(f"deno {subcmd}", target, raw, severity=sev, priv_flag=priv)
            ], target
        return [], None

    return [], None
