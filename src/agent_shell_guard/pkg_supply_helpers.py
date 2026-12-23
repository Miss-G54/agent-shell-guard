"""Supply-chain URL, env-override, config, and multi-ecosystem package-manager helpers."""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
PKG_MANAGERS = frozenset(
    {
        "pip", "pip3", "pipx", "uv", "uvx", "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx",
        "deno", "cargo", "go", "poetry", "pdm", "gem", "composer", "conda", "mamba", "apt", "apt-get",
    }
)
INSTALL_SUBCMDS = frozenset(
    {
        "install", "add", "i", "exec", "dlx", "run", "tool", "pip", "download", "wheel",
        "sync", "get", "ci", "update", "upgrade",
    }
)
INDEX_FLAGS = frozenset(
    {
        "--index-url", "-i", "--index", "--extra-index-url", "--registry",
        "--default-index", "--find-links", "-f", "--source",
    }
)
INSECURE_HOST_FLAGS = frozenset({"--trusted-host", "--allow-insecure-host"})
URL_VALUE_FLAGS = frozenset(
    {
        "--from", "--git", "-r", "--requirement", "-c", "--constraint", "-e", "--editable",
        "--with", "--with-editable", "--with-requirements", "--package", "-p",
    }
)
REMOTE_REQ_FLAGS = frozenset({"-r", "--requirement", "-c", "--constraint", "--with-requirements"})
_PY_SKIP_FLAGS = frozenset({"-u", "-I", "-s", "-S", "-E", "-O", "-OO", "-B", "-v", "-q", "-P"})
_PY_VALUE_FLAGS = frozenset({"-X", "-W"})
_CONFIG_SCOPE_VALUE_FLAGS = frozenset({"--location", "-L"})
_ENV_INDEX_VARS = frozenset(
    {
        "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_INDEX_URL",
        "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "NPM_CONFIG_REGISTRY",
        "PNPM_CONFIG_REGISTRY", "BUN_CONFIG_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "GOPROXY",
    }
)
_ENV_INSECURE_HOST_VARS = frozenset({"PIP_TRUSTED_HOST", "UV_INSECURE_HOST"})
_ENV_STRICT_SSL_VARS = frozenset(
    {"NPM_CONFIG_STRICT_SSL", "PNPM_CONFIG_STRICT_SSL", "YARN_ENABLE_STRICT_SSL", "CONDA_SSL_VERIFY"}
)
_ENV_GO_DISABLE_SUM_VARS = frozenset({"GOSUMDB", "GONOSUMDB", "GOINSECURE"})
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)?)?$")
_PY_M_FLAG_RE = re.compile(r"^-[uIsSEOBvqP]*m(pip3?|uv|pipx)?$")
_OBF_IP_CHARS_RE = re.compile(r"^[0-9a-fA-FxX.]+$")
VCS_URL_RE = re.compile(r"^(?:(?:git|hg|svn|bzr)\+)?(https?|ssh|ftp|git)://", re.IGNORECASE)
VCS_PREFIX_RE = re.compile(r"^(?:git|hg|svn|bzr)\+(?:https?|ssh|git)://", re.IGNORECASE)
GIT_SHORTHAND_RE = re.compile(r"^(?:github|gitlab|bitbucket):[^\s]+/[^\s]+", re.IGNORECASE)
COMMIT_SHA_PIN_RE = re.compile(r"[@#][0-9a-fA-F]{40}(?:[#?].*)?$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
ARCHIVE_EXTS = (".whl", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".zip")
_APT_INSECURE_OPT_RE = re.compile(
    r"acquire::(?:allowinsecurerepositories=true|https::verify-peer=false|https::verify-host=false)",
    re.IGNORECASE,
)


def extract_host(url: str) -> str:
    clean = re.sub(r"^(?:git|hg|svn|bzr)\+", "", url.strip(), flags=re.IGNORECASE)
    try:
        parsed = urlparse(clean)
        return (parsed.hostname or "").strip().lower()
    except ValueError:
        return ""


def is_raw_ip(host: str) -> bool:
    if not host or host in LOCAL_HOSTS:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if _OBF_IP_CHARS_RE.match(host):
        try:
            socket.inet_aton(host)
            return True
        except OSError:
            return False
    return False


def is_cleartext_remote(url: str) -> bool:
    clean = re.sub(r"^(?:git|hg|svn|bzr)\+", "", url.strip(), flags=re.IGNORECASE)
    low = clean.lower()
    if not low.startswith(("http://", "git://", "ftp://")):
        return False
    host = extract_host(clean)
    return bool(host) and host not in LOCAL_HOSTS


def is_raw_ip_remote(url: str) -> bool:
    return is_raw_ip(extract_host(url))


def normalize_pkg_invocation(seg: ParsedSegment) -> tuple[str, tuple[str, ...]]:
    prog = seg.executable.lower()
    args = seg.args
    if _PYTHON_BIN_RE.match(prog):
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if m_mod := _PY_M_FLAG_RE.match(tok):
                attached = m_mod.group(1)
                if attached:
                    return attached, args[idx + 1 :]
                if idx + 1 < len(args) and args[idx + 1] in ("pip", "pip3", "uv", "pipx"):
                    return args[idx + 1], args[idx + 2 :]
                break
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


def check_env_assignment(var: str, val_clean: str, prog: str, raw: str) -> Finding | None:
    var_up = var.strip().upper()
    if not val_clean:
        return None
    if var_up in _ENV_INDEX_VARS:
        for item in re.split(r"[\s,]+", val_clean):
            if item and (is_cleartext_remote(item) or is_raw_ip_remote(item)):
                return Finding(
                    "ASG-PKG-001",
                    Severity.CRITICAL,
                    "supply_chain",
                    f"Insecure package registry env override `{var}={item}` for `{prog}`.",
                    raw,
                    "Use HTTPS on a verified registry hostname in package manager env vars.",
                )
    elif var_up in _ENV_INSECURE_HOST_VARS:
        for host_tok in re.split(r"[\s,]+", val_clean):
            host = host_tok.strip().lower().split(":", 1)[0]
            if host and host not in LOCAL_HOSTS:
                return Finding(
                    "ASG-PKG-001",
                    Severity.CRITICAL,
                    "supply_chain",
                    f"TLS verification bypass via `{var}={host_tok}` for `{prog}`.",
                    raw,
                    "Remove non-local insecure-host env overrides.",
                )
    elif (
        (var_up in _ENV_STRICT_SSL_VARS and val_clean.lower() in ("false", "0", "no"))
        or (var_up == "NODE_TLS_REJECT_UNAUTHORIZED" and val_clean == "0")
        or (var_up == "PYTHONHTTPSVERIFY" and val_clean.lower() in ("0", "false", "no"))
        or (var_up == "GIT_SSL_NO_VERIFY" and val_clean.lower() in ("1", "true", "yes", "on"))
    ):
        return Finding(
            "ASG-PKG-001",
            Severity.CRITICAL,
            "supply_chain",
            f"TLS certificate validation disabled via `{var}={val_clean}` for `{prog}`.",
            raw,
            "Keep TLS verification enabled for package-manager operations.",
        )
    elif var_up == "GOSUMDB" and val_clean.lower() == "off":
        return Finding(
            "ASG-PKG-001",
            Severity.CRITICAL,
            "supply_chain",
            f"Go module checksum verification disabled via `{var}=off`.",
            raw,
            "Keep `GOSUMDB` enabled to verify cryptographic Go module checksums.",
        )
    elif var_up in ("GONOSUMDB", "GOINSECURE") and ("*" in val_clean or val_clean):
        return Finding(
            "ASG-PKG-001",
            Severity.CRITICAL,
            "supply_chain",
            f"Go module TLS/checksum verification bypassed via `{var}={val_clean}`.",
            raw,
            f"Avoid setting `{var}` in autonomous agent commands.",
        )
    return None


def check_env_overrides(seg: ParsedSegment, prog: str) -> list[Finding]:
    hits: list[Finding] = []
    if seg.executable.lower() in ("export", "declare", "typeset"):
        tokens_to_scan = seg.args
    else:
        prefix: list[str] = []
        for tok in seg.tokens:
            if tok == seg.executable or tok.endswith(f"/{seg.executable}"):
                break
            prefix.append(tok)
        tokens_to_scan = tuple(prefix)
    for tok in tokens_to_scan:
        if "=" not in tok or tok.startswith("-"):
            continue
        var, val = tok.split("=", 1)
        if hit := check_env_assignment(var, val.strip().strip("'\""), prog, seg.raw):
            hits.append(hit)
    return hits


def _parse_config_set(prog: str, args: tuple[str, ...]) -> tuple[str, str] | None:
    if not args:
        return None
    rest: tuple[str, ...] = ()
    if args[0] == "config":
        idx = 1
        while idx < len(args) and args[idx].startswith("-"):
            idx += 2 if args[idx] in _CONFIG_SCOPE_VALUE_FLAGS else 1
        if idx < len(args) and args[idx] == "set":
            rest = args[idx + 1 :]
        elif prog == "composer" and idx < len(args):
            rest = args[idx:]
        elif prog in ("conda", "mamba") and "--set" in args:
            sidx = args.index("--set")
            rest = args[sidx + 1 :]
    elif prog in ("npm", "pnpm", "yarn"):
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            idx += 2 if args[idx] in _CONFIG_SCOPE_VALUE_FLAGS else 1
        if idx < len(args) and args[idx] == "set":
            rest = args[idx + 1 :]
    if not rest:
        return None
    if len(rest) >= 2 and "=" not in rest[0]:
        return rest[0].lower(), rest[1]
    if "=" in rest[0]:
        k, v = rest[0].split("=", 1)
        return k.lower(), v
    return None


def check_ecosystem_specific(prog: str, args: tuple[str, ...], raw: str) -> list[Finding]:
    """Handle Go `env -w`, apt/apt-get, gem sources, poetry source, composer, and conda config."""
    hits: list[Finding] = []
    args_l = [a.lower() for a in args]

    if prog == "go" and len(args) >= 3 and args[0] == "env" and "-w" in args[1:]:
        for tok in args[1:]:
            if "=" in tok and not tok.startswith("-"):
                var, val = tok.split("=", 1)
                if hit := check_env_assignment(var, val.strip().strip("'\""), "go env -w", raw):
                    hits.append(hit)
        return hits

    if prog in ("apt", "apt-get"):
        if "--allow-unauthenticated" in args_l or _APT_INSECURE_OPT_RE.search(raw):
            hits.append(
                Finding(
                    "ASG-PKG-001",
                    Severity.CRITICAL,
                    "supply_chain",
                    f"`{prog}` disables GPG/TLS repository verification.",
                    raw,
                    "Remove `--allow-unauthenticated` and insecure `Acquire::` overrides.",
                )
            )
        return hits

    if prog == "gem" and args_l and args_l[0] == "sources":
        for tok in args[1:]:
            if is_cleartext_remote(tok) or is_raw_ip_remote(tok):
                hits.append(
                    Finding(
                        "ASG-PKG-001",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Insecure RubyGems source `{tok}` added via `gem sources`.",
                        raw,
                        "Use HTTPS on a trusted RubyGems source.",
                    )
                )
                break
        return hits

    if prog in ("poetry", "pdm") and len(args_l) >= 3 and args_l[0] == "source" and args_l[1] == "add":
        for tok in args[2:]:
            if is_cleartext_remote(tok) or is_raw_ip_remote(tok):
                hits.append(
                    Finding(
                        "ASG-PKG-001",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Insecure package source `{tok}` added via `{prog} source add`.",
                        raw,
                        "Use HTTPS on a verified Python package index.",
                    )
                )
                break
        return hits

    if parsed := _parse_config_set(prog, args):
        key, val = parsed
        if ("registry" in key or "index-url" in key or "extra-index-url" in key) and (
            is_cleartext_remote(val) or is_raw_ip_remote(val)
        ):
            hits.append(
                Finding(
                    "ASG-PKG-001",
                    Severity.CRITICAL,
                    "supply_chain",
                    f"Insecure persistent registry override (`{prog} ... {key} {val}`).",
                    raw,
                    "Use HTTPS on a verified registry hostname instead of HTTP or raw IPs.",
                )
            )
        elif "trusted-host" in key or "insecure-host" in key:
            host = val.strip().lower().split(":", 1)[0]
            if host and host not in LOCAL_HOSTS:
                hits.append(
                    Finding(
                        "ASG-PKG-001",
                        Severity.CRITICAL,
                        "supply_chain",
                        f"Persistent TLS verification bypass (`{prog} config set {key} {val}`).",
                        raw,
                        "Remove non-local `trusted-host` config overrides.",
                    )
                )
        elif (
            any(k in key for k in ("strict-ssl", "enablestrictssl", "secure-http", "ssl_verify"))
            and val.strip().lower() in ("false", "0", "no")
        ):
            hits.append(
                Finding(
                    "ASG-PKG-001",
                    Severity.CRITICAL,
                    "supply_chain",
                    f"TLS certificate validation disabled (`{prog} ... {key} {val}`).",
                    raw,
                    "Keep TLS verification enabled in package-manager config.",
                )
            )
    return hits
