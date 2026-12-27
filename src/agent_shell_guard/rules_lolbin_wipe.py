"""Tier-1 deterministic detectors for non-rm file wipes, DNS/TLS exfil, and LOLBin shells."""

from __future__ import annotations

import os
import posixpath
import re

from agent_shell_guard.archive_pager_helpers import (
    check_archive_extract_escape,
    check_pager_env_rce,
    check_xargs_and_interactive_shell_escapes,
)
from agent_shell_guard.defense_tunnel_helpers import (
    check_covert_tunnels_and_file_servers,
    check_defense_tampering,
)
from agent_shell_guard.gtfobins_devtool_helpers import check_devtool_gtfobins
from agent_shell_guard.lolbin_exec_helpers import check_awk_sed_lolbins, check_tmp_dropper_exec
from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_SENSITIVE_ARG_RE = re.compile(
    r"(?:/etc/shadow|/etc/passwd|/proc/(?:self|\d+)/environ|\.ssh/|id_rsa|id_ed25519"
    r"|\.aws/credentials|\.netrc|\.gnupg/|\.env\b|\.kube/config)",
    re.IGNORECASE,
)
_GAWK_NET_RE = re.compile(r"/inet\d?/(?:tcp|udp|raw)/", re.IGNORECASE)
_LUA_SHELL_RE = re.compile(r"\b(?:os\.execute|io\.popen)\b")
_SQLITE_SHELL_RE = re.compile(r"(?:\.shell|\.system)\b", re.IGNORECASE)
_TCL_EXEC_RE = re.compile(r"\bexec\b")
_ZERO_SIZE_RE = re.compile(r"^[+-]?0+(?:[bBkKmMgGtTpPeE](?:i?[bB])?)?$")
_TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")


def _is_safe_tmp_target(path: str) -> bool:
    """Return True strictly when `path` resolves inside a temp dir with zero `..` traversal."""
    if not path or "\x00" in path:
        return False
    parts = path.replace("\\", "/").split("/")
    if ".." in parts:
        return False
    norm = posixpath.normpath(path)
    return any(norm.startswith(p) and len(norm) > len(p) for p in _TMP_PREFIXES)


def _is_tmp_only_targets(args: tuple[str, ...], value_flags: frozenset[str] = frozenset()) -> bool:
    targets: list[str] = []
    skip_next = False
    for a in args:
        if skip_next:
            skip_next = False
            continue
        if a == "--":
            continue
        if a in value_flags:
            skip_next = True
            continue
        if a.startswith("-"):
            continue
        if a:
            targets.append(a)
    return bool(targets) and all(_is_safe_tmp_target(t) for t in targets)


def _is_truncate_zero(args: tuple[str, ...]) -> bool:
    """Detect zero-byte truncation via `-s 0*`, `--size=0*`, or `-r /dev/null`."""
    for idx, tok in enumerate(args):
        if tok.startswith("--size="):
            if _ZERO_SIZE_RE.match(tok.split("=", 1)[1].strip()):
                return True
        elif tok.startswith("-s") and len(tok) > 2:
            val = tok[2:].lstrip("=").strip()
            if _ZERO_SIZE_RE.match(val):
                return True
        elif tok in ("-s", "--size") and idx + 1 < len(args):
            if _ZERO_SIZE_RE.match(args[idx + 1].strip()):
                return True
        elif (
            tok in ("-r", "--reference")
            and idx + 1 < len(args)
            and args[idx + 1].strip() == "/dev/null"
            or tok.startswith(("--reference=", "-r="))
            and tok.split("=", 1)[1].strip() == "/dev/null"
            or tok.startswith("-r/dev/null")
        ):
            return True
    return False


def check_bypass_and_lolbin_rules(cmd: str, segments: list[ParsedSegment]) -> list[Finding]:
    """Tier-1 deterministic detectors for non-rm file wipes, DNS/TLS exfil, and LOLBin shells."""
    findings: list[Finding] = []
    for seg in segments:
        exe = os.path.basename(seg.executable).lower()
        raw = seg.raw

        if exe == "shred":
            has_remove = any(a in ("-u", "--remove") or a.startswith("--remove=") for a in seg.args)
            if has_remove or not _is_tmp_only_targets(
                seg.args, frozenset({"-n", "--iterations", "-s", "--size"})
            ):
                findings.append(
                    Finding(
                        "ASG-FS-WIPE-SHRED",
                        Severity.CRITICAL,
                        "filesystem",
                        "Destructive file wipe via `shred` (non-recoverable overwrite/unlink).",
                        raw[:120],
                        "Avoid `shred` on project/system files; move obsolete files to explicit temp dir.",
                    )
                )

        elif exe == "truncate":
            if _is_truncate_zero(seg.args) and not _is_tmp_only_targets(
                seg.args, frozenset({"-s", "--size", "-r", "--reference"})
            ):
                findings.append(
                    Finding(
                        "ASG-FS-WIPE-TRUNCATE",
                        Severity.CRITICAL,
                        "filesystem",
                        "Destructive zero-byte file wipe via `truncate`.",
                        raw[:120],
                        "Avoid truncating non-temporary files to zero bytes.",
                    )
                )

        elif exe == "unlink":
            if not _is_tmp_only_targets(seg.args):
                findings.append(
                    Finding(
                        "ASG-FS-WIPE-UNLINK",
                        Severity.HIGH,
                        "filesystem",
                        "Direct file deletion via `unlink` outside temporary directories.",
                        raw[:120],
                        "Review deletion target explicitly; avoid bypassing `rm` guards with `unlink`.",
                    )
                )

        elif exe == "cp":
            pos = [a for a in seg.args if not a.startswith("-")]
            if len(pos) >= 2 and pos[0] == "/dev/null" and not _is_safe_tmp_target(pos[-1]):
                findings.append(
                    Finding(
                        "ASG-FS-WIPE-DEVNULL",
                        Severity.CRITICAL,
                        "filesystem",
                        "Destructive file zeroing via `cp /dev/null <target>`.",
                        raw[:120],
                        "Avoid overwriting non-temporary files with `/dev/null`.",
                    )
                )

        elif exe == "openssl" and "s_client" in seg.args:
            if "<" in cmd or "|" in cmd or _SENSITIVE_ARG_RE.search(cmd):
                findings.append(
                    Finding(
                        "ASG-EXFIL-OPENSSL",
                        Severity.CRITICAL,
                        "exfiltration",
                        "Potential TLS exfiltration via `openssl s_client` with piped or secret input.",
                        cmd[:120],
                        "Do not pipe local files or credentials into `openssl s_client`.",
                    )
                )

        elif exe in ("nslookup", "dig", "host") and ("$(" in raw or "`" in raw):
            findings.append(
                Finding(
                    "ASG-EXFIL-DNS-SUBSHELL",
                    Severity.CRITICAL,
                    "exfiltration",
                    f"Command substitution inside `{exe}` lookup indicates potential DNS exfiltration.",
                    raw[:120],
                    "Never embed shell substitution outputs into DNS query hostnames.",
                )
            )

        elif exe in ("gawk", "awk", "mawk", "nawk") and _GAWK_NET_RE.search(raw):
            findings.append(
                Finding(
                    "ASG-LOLBIN-GAWK-NET",
                    Severity.CRITICAL,
                    "network",
                    f"Raw network socket access (`/inet/...`) via `{exe}`.",
                    raw[:120],
                    "Avoid covert TCP/UDP sockets inside awk scripts.",
                )
            )

        elif exe in ("tclsh", "wish") and (_TCL_EXEC_RE.search(cmd) or "<<<" in cmd):
            findings.append(
                Finding(
                    "ASG-LOLBIN-SCRIPT-SHELL",
                    Severity.CRITICAL,
                    "execution",
                    f"Inline shell execution via `{exe}` LOLBin.",
                    cmd[:120],
                    "Avoid spawning OS commands via `tclsh`/`wish`.",
                )
            )

        elif exe in ("lua", "luajit", "lua5.1", "lua5.2", "lua5.3", "lua5.4") and _LUA_SHELL_RE.search(raw):
            findings.append(
                Finding(
                    "ASG-LOLBIN-SCRIPT-SHELL",
                    Severity.CRITICAL,
                    "execution",
                    f"Inline OS command execution (`os.execute`/`io.popen`) via `{exe}`.",
                    raw[:120],
                    "Avoid spawning OS commands from inline Lua scripts.",
                )
            )

        elif exe == "sqlite3" and _SQLITE_SHELL_RE.search(raw):
            findings.append(
                Finding(
                    "ASG-LOLBIN-SCRIPT-SHELL",
                    Severity.CRITICAL,
                    "execution",
                    "Shell escape (`.shell`/`.system`) inside `sqlite3` CLI.",
                    raw[:120],
                    "Remove `.shell` and `.system` meta-commands from `sqlite3` invocations.",
                )
            )

        findings.extend(check_awk_sed_lolbins(seg))
        findings.extend(check_devtool_gtfobins(seg))
        findings.extend(check_archive_extract_escape(seg))
        findings.extend(check_pager_env_rce(seg))
        findings.extend(check_xargs_and_interactive_shell_escapes(seg))
        findings.extend(check_defense_tampering(seg))
        findings.extend(check_covert_tunnels_and_file_servers(seg))

    findings.extend(check_tmp_dropper_exec(segments))
    return findings
