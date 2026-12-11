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
_INSTALL_SUBCMDS = frozenset({
    "install",
    "add",
    "i",
    "exec",
    "dlx",
    "run",
    "tool",
    "pip",
    "download",
    "wheel",
    "sync",
    "get",
    "ci",
    "update",
    "upgrade",
})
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
_INSECURE_HOST_FLAGS = frozenset({"--trusted-host", "--allow-insecure-host"})
_URL_VALUE_FLAGS = frozenset({
    "--from",
    "--git",
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
})
_PY_SKIP_FLAGS = frozenset({"-u", "-I", "-s", "-S", "-E", "-O", "-OO", "-B", "-v", "-q", "-P"})
_PY_VALUE_FLAGS = frozenset({"-X", "-W"})
_CONFIG_SCOPE_VALUE_FLAGS = frozenset({"--location", "-L"})
_ENV_INDEX_VARS = frozenset({
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "PIP_FIND_LINKS",
    "UV_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "UV_INDEX",
    "NPM_CONFIG_REGISTRY",
    "YARN_NPM_REGISTRY_SERVER",
    "GOPROXY",
})
_ENV_INSECURE_HOST_VARS = frozenset({"PIP_TRUSTED_HOST", "UV_INSECURE_HOST"})
_ENV_STRICT_SSL_VARS = frozenset({"NPM_CONFIG_STRICT_SSL", "YARN_ENABLE_STRICT_SSL"})
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)?)?$")
_VCS_URL_RE = re.compile(r"^(?:(?:git|hg|svn|bzr)\+)?(https?|ssh|ftp)://", re.IGNORECASE)
_VCS_PREFIX_RE = re.compile(r"^(?:git|hg|svn|bzr)\+(?:https?|ssh)://", re.IGNORECASE)
_COMMIT_SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}(?:[#?].*)?$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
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
    if _PYTHON_BIN_RE.match(prog):
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok == "-m" and idx + 1 < len(args) and args[idx + 1] in ("pip", "pip3", "uv", "pipx"):
                return args[idx + 1], args[idx + 2 :]
            if tok in _PY_SKIP_FLAGS:
                idx += 1
                continue
            if tok in _PY_VALUE_FLAGS:
                idx += 2
                continue
            if tok.startswith(("-X", "-W")) and len(tok) > 2:
                idx += 1
                continue
            break
    return prog, args


def _check_env_overrides(seg: ParsedSegment, prog: str) -> list[Finding]:
    hits: list[Finding] = []
    for tok in seg.tokens:
        if tok == seg.executable or tok.endswith(f"/{seg.executable}"):
            break
        if "=" not in tok or tok.startswith("-"):
            continue
        var, val = tok.split("=", 1)
        var_up = var.strip().upper()
        val_clean = val.strip()
        if not val_clean:
            continue
        if var_up in _ENV_INDEX_VARS:
            for item in re.split(r"[\s,]+", val_clean):
                if item and (_is_cleartext_remote(item) or _is_raw_ip_remote(item)):
                    hits.append(
                        Finding(
                            "ASG-PKG-001",
                            Severity.CRITICAL,
                            "supply_chain",
                            f"Insecure package registry env override `{var}={item}` for `{prog}`.",
                            seg.raw,
                            "Use HTTPS on a verified registry hostname in package manager env vars.",
                        )
                    )
                    break
        elif var_up in _ENV_INSECURE_HOST_VARS:
            for host_tok in re.split(r"[\s,]+", val_clean):
                host = host_tok.strip().lower().split(":", 1)[0]
                if host and host not in _LOCAL_HOSTS:
                    hits.append(
                        Finding(
                            "ASG-PKG-001",
                            Severity.CRITICAL,
                            "supply_chain",
                            f"TLS verification bypass via `{var}={host_tok}` for `{prog}`.",
                            seg.raw,
                            "Remove non-local insecure-host env overrides.",
                        )
                    )
                    break
        elif (var_up in _ENV_STRICT_SSL_VARS and val_clean.lower() in ("false", "0", "no")) or (
            var_up == "NODE_TLS_REJECT_UNAUTHORIZED" and val_clean == "0"
        ):
            hits.append(
                Finding(
                    "ASG-PKG-001",
                    Severity.CRITICAL,
                    "supply_chain",
                    f"TLS certificate validation disabled via `{var}={val_clean}` for `{prog}`.",
                    seg.raw,
                    "Keep TLS verification enabled for package-manager operations.",
                )
            )
    return hits


def _parse_config_set(prog: str, args: tuple[str, ...]) -> tuple[str, str] | None:
    if not args:
        return None
    rest: tuple[str, ...] = ()
    if args[0] == "config":
        idx = 1
        while idx < len(args) and args[idx].startswith("-"):
            if args[idx] in _CONFIG_SCOPE_VALUE_FLAGS:
                idx += 2
            else:
                idx += 1
        if idx < len(args) and args[idx] == "set":
            rest = args[idx + 1 :]
    elif prog in ("npm", "pnpm", "yarn") and args[0] == "set":
        rest = args[1:]
    if not rest:
        return None
    if len(rest) >= 2 and "=" not in rest[0]:
        return rest[0].lower(), rest[1]
    if "=" in rest[0]:
        k, v = rest[0].split("=", 1)
        return k.lower(), v
    return None


def _config_set_finding(prog: str, args: tuple[str, ...], raw: str) -> Finding | None:
    parsed = _parse_config_set(prog, args)
    if parsed is None:
        return None
    key, val = parsed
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
    if "trusted-host" in key or "insecure-host" in key:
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
    if ("strict-ssl" in key or "enablestrictssl" in key) and val.strip().lower() in ("false", "0", "no"):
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


def _has_pinned_cargo_rev(args: tuple[str, ...]) -> bool:
    for idx, tok in enumerate(args):
        if tok == "--rev" and idx + 1 < len(args) and _COMMIT_SHA_RE.match(args[idx + 1]):
            return True
        if tok.startswith("--rev=") and _COMMIT_SHA_RE.match(tok.split("=", 1)[1]):
            return True
    return False


def check_package_supply_chain(segments: list[ParsedSegment]) -> list[Finding]:
    """Detect insecure package-manager installs, registry hijacking, and unpinned remote URLs."""
    findings: list[Finding] = []
    for seg in segments:
        prog, args = _normalize_pkg_invocation(seg)
        if prog not in _PKG_MANAGERS or not args:
            continue

        findings.extend(_check_env_overrides(seg, prog))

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

            if tok == "--no-strict-ssl":
                findings.append(
                    Finding(
                        "ASG-PKG-001",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"TLS certificate validation disabled via `--no-strict-ssl` in `{prog}`.",
                        seg.raw,
                        "Remove `--no-strict-ssl` to enforce TLS certificate checks.",
                    )
                )
                i += 1
                continue

            if "=" in tok and tok.startswith("-"):
                flag, val = tok.split("=", 1)
            elif (
                tok in _INDEX_FLAGS
                or tok in _INSECURE_HOST_FLAGS
                or tok in _URL_VALUE_FLAGS
                or tok == "--strict-ssl"
            ):
                flag = tok
                if i + 1 < len(args):
                    val = args[i + 1]
                    i += 1
            elif (
                prog in ("pip", "pip3", "uv")
                and tok.startswith(("-i", "-f"))
                and not tok.startswith("--")
                and len(tok) > 2
            ):
                flag, val = tok[:2], tok[2:]

            if flag == "--strict-ssl" and val is not None and val.strip().lower() in ("false", "0", "no"):
                findings.append(
                    Finding(
                        "ASG-PKG-001",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"TLS certificate validation disabled via `--strict-ssl={val}` in `{prog}`.",
                        seg.raw,
                        "Keep `--strict-ssl` enabled (`true`).",
                    )
                )
                i += 1
                continue

            if flag in _INSECURE_HOST_FLAGS and val:
                host = val.strip().lower().split(":", 1)[0]
                if host and host not in _LOCAL_HOSTS:
                    findings.append(
                        Finding(
                            "ASG-PKG-001",
                            Severity.CRITICAL,
                            "supply_chain",
                            f"TLS verification bypass via `{flag} {val}` in `{prog}`.",
                            seg.raw,
                            f"Remove `{flag}` for remote hosts; use HTTPS with valid certificates.",
                        )
                    )
                i += 1
                continue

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

            candidate_raw = val if (flag in _URL_VALUE_FLAGS and val) else tok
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
                    is_unpinned_vcs = bool(_VCS_PREFIX_RE.match(candidate)) and not _COMMIT_SHA_PIN_RE.search(
                        candidate
                    )
                    is_unpinned_cargo_git = (
                        flag == "--git"
                        and low_c.startswith(("https://", "ssh://"))
                        and not _COMMIT_SHA_PIN_RE.search(candidate)
                        and not _has_pinned_cargo_rev(args)
                    )
                    is_direct_archive = low_c.startswith("https://") and any(
                        low_c.split("?", 1)[0].endswith(ext) for ext in _ARCHIVE_EXTS
                    )
                    if is_unpinned_vcs or is_unpinned_cargo_git or is_direct_archive:
                        findings.append(
                            Finding(
                                "ASG-PKG-002",
                                Severity.WARN,
                                "supply_chain",
                                f"Unpinned remote package URL `{candidate}` in `{prog}`.",
                                seg.raw,
                                (
                                    "Pin Git URLs to a 40-char commit SHA (`@<sha>` or `--rev <sha>`) "
                                    "or verify SHA-256."
                                ),
                            )
                        )
            i += 1

    return findings
