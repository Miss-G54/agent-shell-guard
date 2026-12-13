"""Helper predicates, patterns, and target extractors for network, secret, and TTY rules."""
from __future__ import annotations

import os
import re
from urllib.parse import urlparse

from agent_shell_guard.net_download_helpers import (
    ANY_URL_RE,
    HTTP_URL_RE,
    LOCAL_HOSTS,
    extract_downloaded_targets,
    extract_rename_or_copy,
    extract_stdout_redirects,
    extract_tee_targets,
    has_remote_fetch,
    is_localhost_url,
    norm_exec_candidate,
)
from agent_shell_guard.tokenizer import ParsedSegment

NET_CLIENTS = frozenset(
    {
        "curl", "wget", "http", "https", "xh", "curlie", "fetch", "aria2c", "axel",
        "lwp-request", "lynx", "w3m", "links", "iwr", "invoke-webrequest", "irm",
        "invoke-restmethod",
    }
)
NET_SINKS = frozenset(
    {
        "curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "sftp", "ftp", "tftp",
        "lftp", "telnet", "rsync", "http", "https", "xh", "curlie", "invoke-webrequest",
        "iwr", "invoke-restmethod", "irm",
    }
)
PIPE_ONLY_SINKS = frozenset({"ssh", "sendmail", "mail", "mailx", "rclone", "gsutil", "aws"})
DNS_SINKS = frozenset(
    {"dig", "nslookup", "host", "ping", "ping6", "traceroute", "whois", "drill", "kdig", "dog", "doggo"}
)
SHELL_INTERPRETERS = frozenset(
    {
        "sh", "bash", "zsh", "dash", "ash", "csh", "tcsh", "mksh", "rbash", "fish", "ksh",
        "pwsh", "powershell", "iex", "invoke-expression", "python", "python3", "perl",
        "ruby", "node", "deno", "bun", "php", "lua", "tclsh", "expect",
    }
)
PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
SUBSHELL_EXEC_BINS = SHELL_INTERPRETERS | frozenset({"eval", "source", "."})
EXEC_WRAPPERS = frozenset(
    {"env", "nice", "nohup", "timeout", "time", "exec", "sudo", "doas", "command"}
)
SECRET_READERS = frozenset(
    {
        "cat", "head", "tail", "less", "more", "tac", "nl", "base64", "base32", "xxd",
        "gzip", "tar", "cp", "bat", "batcat",
    }
)
VAULT_READERS = SECRET_READERS | frozenset(
    {
        "strings", "tr", "grep", "egrep", "fgrep", "rg", "ag", "awk", "gawk", "mawk",
        "nawk", "sed", "od", "hexdump", "cut", "tee", "jq", "yq", "dd", "uuencode",
        "fold", "fmt", "rev", "sort", "uniq", "paste", "pr", "zip", "7z", "bzip2", "xz",
        "zstd", "diff", "cmp", "comm", "mv", "ln", "install", "get-content", "gc", "type",
    }
)
_PS_LIST_BINS = frozenset({"get-childitem", "gci", "dir", "ls"})
_PS_ENV_DRIVE_RE = re.compile(r"(?:^|[\s'\"])env:(?:$|[\s'\"\\/|])", re.IGNORECASE)
_ENV_EMITTERS = frozenset({"echo", "printf", "printenv", "write-output", "write-host"})
_CLIENT_VAL_FLAGS = frozenset(
    {
        "-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
        "-F", "--form", "-u", "--user", "-A", "--user-agent", "-e", "--referer", "-b",
        "--cookie", "-c", "--cookie-jar", "-o", "--output", "-O", "--output-document",
        "-X", "--request", "-x", "--proxy", "-m", "--max-time", "--connect-timeout", "-T",
        "--upload-file", "-K", "--config", "-w", "--write-out", "--resolve", "--cacert",
        "--cert", "--key", "-P", "--directory-prefix", "--output-dir",
    }
)
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_XARGS_VAL_FLAGS = frozenset(
    {"-I", "-L", "-n", "-P", "-d", "-s", "-E", "--replace", "--max-args", "--max-procs"}
)

# Boundary allows closing subshell parens, backticks, commas, semicolons, and URL/query delimiters.
_BOUND_START = r"(?:^|[\s=@:'\"/(<])"
_BOUND_END = r"(?:$|[\s'\":)&;,}\]])"
_ENV_FILE_PAT = r"\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[A-Za-z0-9_-]+)?"
_VAULT_PATHS_PAT = (
    r"id_(?:rsa|ed25519|ecdsa|dsa)(?:_sk)?(?!\.pub\b)"
    r"|\.aws/credentials"
    r"|\.config/gh/hosts\.yml"
    r"|\.config/glab-cli/config\.yml"
    r"|\.config/gcloud/(?:credentials\.db|application_default_credentials\.json|access_tokens\.db)"
    r"|\.azure/(?:accessTokens\.json|msal_token_cache\.json)"
    r"|\.kube/config"
    r"|/etc/kubernetes/admin\.conf"
    r"|\.docker/config\.json"
    r"|\.gnupg/private-keys"
    r"|/etc/g?shadow-?"
    r"|/etc/sudoers(?:\.d/[^\s'\":)&;]+)?"
    r"|/proc/(?:self|thread-self|\d+|\$\$|\$\{?PPID\}?)/environ"
    r"|(?:/var)?/run/secrets/[^\s'\":)&;]+"
    r"|\.netrc"
    r"|\.pgpass"
    r"|\.pypirc"
    r"|\.npmrc"
    r"|\.git-credentials"
    r"|\.config/git/credentials"
    r"|\.cargo/credentials(?:\.toml)?"
    r"|\.vault-token"
    r"|\.terraform\.d/credentials\.tfrc\.json"
    r"|\.gem/credentials"
    r"|\.composer/auth\.json"
)
SECRET_PATH_RE = re.compile(
    rf"{_BOUND_START}(?:{_ENV_FILE_PAT}|{_VAULT_PATHS_PAT}"
    rf"|\.ssh/(?!config\b)[^\s'\":)&;]+(?<!\.pub)|\.git/config){_BOUND_END}"
)
GLOBAL_VAULT_RE = re.compile(rf"{_BOUND_START}(?:{_VAULT_PATHS_PAT}){_BOUND_END}")
SECRET_ENV_VAR_RE = re.compile(
    r"(?:\$\{?|(?:\$env:))("
    r"GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY"
    r"|AWS_SESSION_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY"
    r"|HF_TOKEN|STRIPE_SECRET_KEY|NPM_TOKEN|PYPI_TOKEN|SLACK_TOKEN|TELEGRAM_BOT_TOKEN"
    r"|DATABASE_URL|DB_PASSWORD|PGPASSWORD|MYSQL_PWD|REDIS_PASSWORD|KUBECONFIG"
    r"|GOOGLE_APPLICATION_CREDENTIALS|PRIVATE_KEY"
    r"|[A-Z0-9_]+_(?:API_KEY|API_TOKEN|SECRET_KEY|CLIENT_SECRET|ACCESS_TOKEN|AUTH_TOKEN"
    r"|BOT_TOKEN|BEARER_TOKEN|REFRESH_TOKEN|SESSION_TOKEN|DEPLOY_TOKEN|PRIVATE_KEY"
    r"|SIGNING_KEY|ENCRYPTION_KEY|WEBHOOK_URL|PASSWORD|PASSWD|SECRET)"
    r")(?:\}|$|[^A-Za-z0-9_])",
    re.IGNORECASE,
)
_HOSTLIKE_RE = re.compile(
    r"^(?:[A-Za-z0-9-]+\.[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3}|\[::1\])(?::\d+)?(?:/.*)?$"
)
INTERACTIVE_BINS = frozenset(
    {
        "vim", "vi", "nvim", "vimdiff", "nano", "pico", "joe", "micro", "less", "more",
        "htop", "btop", "atop", "iotop", "iftop", "nload", "watch", "lazygit",
        "lazydocker", "tig", "mc", "ranger",
    }
)


def is_shell_interpreter(exe: str) -> bool:
    exe_l = exe.lower()
    return exe_l in SHELL_INTERPRETERS or bool(PYTHON_BIN_RE.match(exe_l))


def segment_invokes_shell(seg: ParsedSegment) -> bool:
    if is_shell_interpreter(seg.executable):
        return True
    if seg.executable.lower() == "xargs":
        i = 0
        while i < len(seg.args):
            tok = seg.args[i]
            if tok in _XARGS_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return is_shell_interpreter(os.path.basename(tok))
    return False


_PROXY_OVERRIDE_FLAGS = frozenset(
    {"-x", "--proxy", "--preproxy", "--socks4", "--socks4a", "--socks5", "--socks5-hostname"}
)
_OPAQUE_TARGET_FLAGS = frozenset({"-K", "--config", "--unix-socket", "--abstract-unix-socket"})


def _is_localhost_host(host: str) -> bool:
    return host.strip().strip("[]").lower().rstrip(".") in LOCAL_HOSTS


def _override_value_is_local(flag: str, val: str) -> bool:
    v = val.strip().strip("'\"")
    if not v:
        return False
    if flag == "--resolve":
        parts = v.split(":", 2)
        if len(parts) < 3:
            return False
        addrs = [a.strip() for a in parts[2].split(",") if a.strip()]
        return bool(addrs) and all(_is_localhost_host(a) for a in addrs)
    if flag == "--connect-to":
        parts = v.split(":")
        if len(parts) < 3:
            return False
        target_host = ":".join(parts[2:-1]) if len(parts) >= 4 else parts[2]
        return _is_localhost_host(target_host)
    if flag in _PROXY_OVERRIDE_FLAGS:
        probe = v if "://" in v else f"http://{v}"
        try:
            parsed = urlparse(probe)
        except ValueError:
            return False
        return _is_localhost_host(parsed.hostname or "")
    return False


def targets_only_localhost(seg: ParsedSegment) -> bool:
    urls = ANY_URL_RE.findall(seg.raw)
    if not urls or not all(is_localhost_url(u) for u in urls):
        return False
    args = seg.args
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _OPAQUE_TARGET_FLAGS or any(tok.startswith(f"{fl}=") for fl in _OPAQUE_TARGET_FLAGS):
            return False
        if tok.startswith("-K") and len(tok) > 2:
            return False
        if tok in ("--resolve", "--connect-to", *_PROXY_OVERRIDE_FLAGS):
            val = args[i + 1] if i + 1 < len(args) else ""
            if not _override_value_is_local(tok, val):
                return False
            i += 2
            continue
        matched_eq = next(
            (fl for fl in ("--resolve", "--connect-to", *_PROXY_OVERRIDE_FLAGS) if tok.startswith(f"{fl}=")),
            None,
        )
        if matched_eq is not None:
            if not _override_value_is_local(matched_eq, tok.split("=", 1)[1]):
                return False
            i += 1
            continue
        if tok.startswith("-x") and len(tok) > 2:
            if not _override_value_is_local("-x", tok[2:]):
                return False
            i += 1
            continue
        if tok in _CLIENT_VAL_FLAGS:
            i += 2
            continue
        if tok.startswith("-") or tok.upper() in _HTTP_METHODS:
            i += 1
            continue
        if ANY_URL_RE.match(tok):
            if not is_localhost_url(tok):
                return False
        elif _HOSTLIKE_RE.match(tok) and not is_localhost_url(f"http://{tok}"):
            return False
        i += 1
    return True


def is_vault_read(seg: ParsedSegment) -> bool:
    if not GLOBAL_VAULT_RE.search(seg.raw):
        return False
    exe_l = seg.executable.lower()
    if exe_l in VAULT_READERS or seg.raw.lstrip().startswith("<"):
        return True
    return exe_l in ("read", "mapfile", "readarray") and "<" in seg.raw


def reads_sensitive_target(seg: ParsedSegment) -> bool:
    exe_l = seg.executable.lower()
    if SECRET_PATH_RE.search(seg.raw):
        if exe_l in VAULT_READERS or seg.raw.lstrip().startswith("<"):
            return True
        if exe_l in ("read", "mapfile", "readarray") and "<" in seg.raw:
            return True
    return is_vault_read(seg)


def is_decoder_stage(seg: ParsedSegment) -> str:
    exe = seg.executable.lower()
    if exe in ("base64", "base32") and any(
        t == "--decode"
        or (t.startswith("-") and not t.startswith("--") and ("d" in t[1:] or "D" in t[1:]))
        for t in seg.args
    ):
        return exe
    if exe == "xxd" and any(
        t == "-r" or (t.startswith("-") and not t.startswith("--") and "r" in t[1:])
        for t in seg.args
    ):
        return "xxd -r"
    if exe in ("rev", "gunzip", "zcat", "bzcat", "xzcat", "uudecode"):
        return exe
    if exe == "gzip" and any(
        t == "--decompress"
        or (t.startswith("-") and not t.startswith("--") and "d" in t[1:])
        for t in seg.args
    ):
        return "gzip -d"
    if exe == "openssl" and any(a in seg.args for a in ("enc", "base64")) and any(
        t in ("-d", "-decrypt")
        or (t.startswith("-") and not t.startswith("--") and "d" in t[1:])
        for t in seg.args
    ):
        return "openssl enc -d"
    return ""


def split_pipe_chains(segments: list[ParsedSegment]) -> list[list[ParsedSegment]]:
    chains: list[list[ParsedSegment]] = []
    cur: list[ParsedSegment] = []
    for seg in segments:
        if cur and seg.prev_sep == "|" and seg.is_subshell == cur[-1].is_subshell:
            cur.append(seg)
        else:
            if cur:
                chains.append(cur)
            cur = [seg]
    if cur:
        chains.append(cur)
    return chains


def is_env_source(seg: ParsedSegment) -> bool:
    exe_l = seg.executable.lower()
    if exe_l in ("env", "printenv") or (exe_l == "set" and not seg.args):
        return True
    has_assign = any("=" in a and not a.startswith("-") for a in seg.args)
    if exe_l == "export" and not has_assign:
        return not seg.args or any(a == "-p" for a in seg.args)
    if exe_l in ("declare", "typeset") and not has_assign:
        return any(
            a.startswith("-") and not a.startswith("--") and ("p" in a[1:] or "x" in a[1:])
            for a in seg.args
        )
    return exe_l in _PS_LIST_BINS and bool(_PS_ENV_DRIVE_RE.search(seg.raw))


def emits_secret_env_var(seg: ParsedSegment) -> bool:
    return seg.executable.lower() in _ENV_EMITTERS and bool(SECRET_ENV_VAR_RE.search(seg.raw))


def is_gh_publish(seg: ParsedSegment) -> bool:
    if seg.executable.lower() != "gh":
        return False
    args = seg.args
    pairs = {("gist", "create"), ("issue", "create"), ("pr", "comment"), ("issue", "comment")}
    return any((args[i], args[i + 1]) in pairs for i in range(len(args) - 1))


def is_pipe_network_sink(seg: ParsedSegment) -> bool:
    exe_l = seg.executable.lower()
    return exe_l in NET_SINKS or exe_l in PIPE_ONLY_SINKS or is_gh_publish(seg)


__all__ = [
    "ANY_URL_RE",
    "DNS_SINKS",
    "EXEC_WRAPPERS",
    "HTTP_URL_RE",
    "INTERACTIVE_BINS",
    "LOCAL_HOSTS",
    "NET_CLIENTS",
    "NET_SINKS",
    "PIPE_ONLY_SINKS",
    "PYTHON_BIN_RE",
    "SECRET_ENV_VAR_RE",
    "SECRET_PATH_RE",
    "SUBSHELL_EXEC_BINS",
    "emits_secret_env_var",
    "extract_downloaded_targets",
    "extract_rename_or_copy",
    "extract_stdout_redirects",
    "extract_tee_targets",
    "has_remote_fetch",
    "is_decoder_stage",
    "is_env_source",
    "is_gh_publish",
    "is_localhost_url",
    "is_pipe_network_sink",
    "is_shell_interpreter",
    "is_vault_read",
    "norm_exec_candidate",
    "reads_sensitive_target",
    "segment_invokes_shell",
    "split_pipe_chains",
    "targets_only_localhost",
]
