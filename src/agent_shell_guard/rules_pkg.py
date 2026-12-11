"""Package-manager supply-chain execution guards (`ASG-PKG-001`, `ASG-PKG-002`)."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_PKG_MANAGERS = frozenset({
    "pip",
    "pip3",
    "pipx",
    "uv",
    "uvx",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "bun",
    "bunx",
    "cargo",
    "go",
})
_INSTALL_SUBCMDS = frozenset({"install", "add", "i", "exec", "dlx", "run", "tool", "pip"})
_INDEX_FLAGS = frozenset({
    "--index-url",
    "-i",
    "--index",
    "--extra-index-url",
    "--registry",
    "--default-index",
    "--find-links",
    "-f",
})
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)?)?$")
_VCS_URL_RE = re.compile(r"^(?:git\+)?(https?|ssh|ftp)://", re.IGNORECASE)
_COMMIT_SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}(?:[#?].*)?$")
_ARCHIVE_EXTS = (".whl", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".zip")


def _extract_host(url: str) -> str:
    clean = re.sub(r"^(?:git|hg|svn|bzr)\+", "", url.strip(), flags=re.IGNORECASE)
    try:
        parsed = urlparse(clean)
        return (parsed.hostname or "").strip().lower()
    except ValueError:
        return ""


def _is_raw_ip(host: str) -> bool:
    if not host or host in _LOCAL_HOSTS:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_cleartext_remote(url: str) -> bool:
    clean = re.sub(r"^(?:git|hg|svn|bzr)\+", "", url.strip(), flags=re.IGNORECASE)
    if not clean.lower().startswith("http://"):
        return False
    host = _extract_host(clean)
    return bool(host) and host not in _LOCAL_HOSTS


def _is_raw_ip_remote(url: str) -> bool:
    host = _extract_host(url)
    return _is_raw_ip(host)


def _normalize_pkg_invocation(seg: ParsedSegment) -> tuple[str, tuple[str, ...]]:
    prog = seg.executable.lower()
    args = seg.args
    if (
        _PYTHON_BIN_RE.match(prog)
        and len(args) >= 2
        and args[0] == "-m"
        and args[1] in ("pip", "pip3", "uv", "pipx")
    ):
        return args[1], args[2:]
    return prog, args


def _config_set_finding(prog: str, args: tuple[str, ...], raw: str) -> Finding | None:
    if len(args) >= 4 and args[0] == "config" and args[1] == "set":
        key, val = args[2].lower(), args[3]
    elif prog in ("npm", "pnpm", "yarn") and len(args) >= 3 and args[0] == "set":
        key, val = args[1].lower(), args[2]
    else:
        return None
    if ("registry" in key or "index-url" in key or "extra-index-url" in key) and (
        _is_cleartext_remote(val) or _is_raw_ip_remote(val)
    ):
        return Finding(
            "ASG-PKG-001",
            Severity.CRITICAL,
            "supply_chain",
            f"Insecure persistent registry override (`{prog} ... {key} {val}`).",
            raw,
            "Use HTTPS on a verified registry hostname instead of HTTP or raw IPs.",
        )
    if "trusted-host" in key:
        host = val.strip().lower().split(":", 1)[0]
        if host and host not in _LOCAL_HOSTS:
            return Finding(
                "ASG-PKG-001",
                Severity.CRITICAL,
                "supply_chain",
                f"Persistent TLS verification bypass (`{prog} config set {key} {val}`).",
                raw,
                "Remove non-local `trusted-host` config overrides.",
            )
    if "strict-ssl" in key and val.strip().lower() in ("false", "0", "no"):
        return Finding(
            "ASG-PKG-001",
            Severity.CRITICAL,
            "supply_chain",
            f"TLS certificate validation disabled (`{prog} set {key} {val}`).",
            raw,
            "Keep `strict-ssl` enabled (`true`).",
        )
    return None


def _extract_pkg_url(candidate: str) -> str:
    if _VCS_URL_RE.match(candidate):
        return candidate
    if "@" in candidate and not candidate.startswith("-"):
        tail = candidate.rsplit("@", 1)[1]
        if _VCS_URL_RE.match(tail):
            return tail
    return ""


def _has_install_subcmd(args: tuple[str, ...]) -> bool:
    return any(not a.startswith("-") and a in _INSTALL_SUBCMDS for a in args)


def check_package_supply_chain(segments: list[ParsedSegment]) -> list[Finding]:
    """Detect insecure package-manager installs, registry hijacking, and unpinned remote URLs."""
    findings: list[Finding] = []
    for seg in segments:
        prog, args = _normalize_pkg_invocation(seg)
        if prog not in _PKG_MANAGERS or not args:
            continue

        if cfg_hit := _config_set_finding(prog, args, seg.raw):
            findings.append(cfg_hit)
            continue

        is_direct_runner = prog in ("npx", "bunx", "uvx")
        if not is_direct_runner and not _has_install_subcmd(args):
            continue

        i = 0
        while i < len(args):
            tok = args[i]
            val: str | None = None
            flag = ""

            if "=" in tok and tok.startswith("-"):
                flag, val = tok.split("=", 1)
            elif tok in _INDEX_FLAGS or tok in ("--trusted-host", "--from", "--git"):
                flag = tok
                if i + 1 < len(args):
                    val = args[i + 1]
                    i += 1

            # 2. --trusted-host bypassing TLS verification on non-localhost
            if flag == "--trusted-host" and val:
                host = val.strip().lower().split(":", 1)[0]
                if host and host not in _LOCAL_HOSTS:
                    findings.append(
                        Finding(
                            "ASG-PKG-001",
                            Severity.CRITICAL,
                            "supply_chain",
                            f"TLS verification bypass via `--trusted-host {val}` in `{prog}`.",
                            seg.raw,
                            "Remove `--trusted-host` for remote hosts; use HTTPS with valid certificates.",
                        )
                    )
                i += 1
                continue

            # 3. Custom index / registry flag pointing to cleartext HTTP or raw IP
            if flag in _INDEX_FLAGS and val:
                if _is_cleartext_remote(val) or _is_raw_ip_remote(val):
                    findings.append(
                        Finding(
                            "ASG-PKG-001",
                            Severity.CRITICAL,
                            "supply_chain",
                            f"Insecure custom package index/registry `{val}` in `{prog}`.",
                            seg.raw,
                            "Use an HTTPS registry URL on a trusted domain (or localhost mirror).",
                        )
                    )
                i += 1
                continue

            candidate_raw = val if (flag in ("--from", "--git") and val) else tok
            candidate = _extract_pkg_url(candidate_raw)
            if candidate:
                if _is_cleartext_remote(candidate) or _is_raw_ip_remote(candidate):
                    findings.append(
                        Finding(
                            "ASG-PKG-001",
                            Severity.CRITICAL,
                            "supply_chain",
                            f"Package install from cleartext HTTP or raw-IP URL `{candidate}`.",
                            seg.raw,
                            "Install packages over HTTPS from a verified registry or pinned repository.",
                        )
                    )
                else:
                    low_c = candidate.lower()
                    is_unpinned_vcs = (
                        low_c.startswith("git+https://") and not _COMMIT_SHA_PIN_RE.search(candidate)
                    )
                    is_direct_archive = low_c.startswith("https://") and any(
                        low_c.split("?", 1)[0].endswith(ext) for ext in _ARCHIVE_EXTS
                    )
                    if is_unpinned_vcs or is_direct_archive:
                        findings.append(
                            Finding(
                                "ASG-PKG-002",
                                Severity.WARN,
                                "supply_chain",
                                f"Unpinned remote package URL `{candidate}` in `{prog}`.",
                                seg.raw,
                                "Pin Git URLs to a 40-char commit SHA (`@<sha>`) or verify SHA-256.",
                            )
                        )
            i += 1

    return findings
