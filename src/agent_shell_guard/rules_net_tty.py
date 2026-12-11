"""Network pipe-to-shell, secret exfiltration, credential vault, and headless TTY hang rules."""
from __future__ import annotations

import os
import posixpath
import re
from urllib.parse import urlparse

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_NET_CLIENTS = frozenset(
    {
        "curl",
        "wget",
        "http",
        "xh",
        "fetch",
        "iwr",
        "invoke-webrequest",
        "irm",
        "invoke-restmethod",
    }
)
_NET_SINKS = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "scp",
        "rsync",
        "http",
        "xh",
        "invoke-webrequest",
        "iwr",
        "invoke-restmethod",
        "irm",
    }
)
_SHELL_INTERPRETERS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "fish",
        "ksh",
        "pwsh",
        "powershell",
        "iex",
        "invoke-expression",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
    }
)
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_SUBSHELL_EXEC_BINS = _SHELL_INTERPRETERS | frozenset({"eval", "source", "."})
_EXEC_WRAPPERS = frozenset({"env", "nice", "nohup", "timeout", "time", "exec", "sudo", "doas"})
_SECRET_READERS = frozenset(
    {"cat", "head", "tail", "less", "more", "tac", "nl", "base64", "xxd", "gzip", "tar", "cp"}
)
_VAULT_READERS = _SECRET_READERS | frozenset(
    {"strings", "tr", "grep", "rg", "awk", "sed", "od", "hexdump", "cut", "tee", "get-content"}
)
_PS_LIST_BINS = frozenset({"get-childitem", "gci", "dir", "ls"})
_PS_ENV_DRIVE_RE = re.compile(r"(?:^|[\s'\"])env:(?:$|[\s'\"\\/|])", re.IGNORECASE)

# Boundary allows closing subshell parens, backticks, commas, semicolons, and URL/query delimiters.
_BOUND_START = r"(?:^|[\s=@:'\"/(<])"
_BOUND_END = r"(?:$|[\s'\":)&;,}\]])"
_ENV_FILE_PAT = r"\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[A-Za-z0-9_-]+)?"
_VAULT_PATHS_PAT = (
    r"id_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub\b)"
    r"|\.aws/credentials"
    r"|\.config/gh/hosts\.yml"
    r"|\.kube/config"
    r"|\.docker/config\.json"
    r"|\.gnupg/private-keys"
    r"|/etc/g?shadow"
    r"|/etc/sudoers(?:\.d/[^\s'\":)&;]+)?"
    r"|/proc/(?:self|thread-self|\d+)/environ"
    r"|(?:/var)?/run/secrets/[^\s'\":)&;]+"
    r"|\.netrc"
    r"|\.pgpass"
    r"|\.pypirc"
    r"|\.npmrc"
)
_SECRET_PATH_RE = re.compile(
    rf"{_BOUND_START}(?:{_ENV_FILE_PAT}|{_VAULT_PATHS_PAT}|\.ssh/(?!config\b)[^\s'\":)&;]+(?<!\.pub)|\.git/config){_BOUND_END}"
)
_GLOBAL_VAULT_RE = re.compile(rf"{_BOUND_START}(?:{_VAULT_PATHS_PAT}){_BOUND_END}")
_SECRET_ENV_VAR_RE = re.compile(
    r"(?:\$\{?|(?:\$env:))("
    r"GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN"
    r"|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|HF_TOKEN"
    r"|STRIPE_SECRET_KEY|NPM_TOKEN|PYPI_TOKEN|SLACK_TOKEN|TELEGRAM_BOT_TOKEN"
    r"|DATABASE_URL|DB_PASSWORD|PRIVATE_KEY"
    r"|[A-Z0-9_]+_(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|PASSWD|SECRET)"
    r")(?:\}|$|[^A-Za-z0-9_])",
    re.IGNORECASE,
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_ANY_URL_RE = re.compile(r"https?://[^\s'\"]+", re.IGNORECASE)
_INTERACTIVE_BINS = frozenset({"vim", "vi", "nvim", "nano", "less", "more", "htop", "watch"})


def _is_shell_interpreter(exe: str) -> bool:
    exe_l = exe.lower()
    return exe_l in _SHELL_INTERPRETERS or bool(_PYTHON_BIN_RE.match(exe_l))


def _is_localhost_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return (parsed.hostname or "").lower() in _LOCAL_HOSTS


def _reads_sensitive_target(seg: ParsedSegment) -> bool:
    exe_l = seg.executable.lower()
    return bool(
        (exe_l in _SECRET_READERS and _SECRET_PATH_RE.search(seg.raw))
        or (exe_l in _VAULT_READERS and _GLOBAL_VAULT_RE.search(seg.raw))
    )


def _is_decoder_stage(seg: ParsedSegment) -> str:
    exe = seg.executable.lower()
    if exe in ("base64", "base32") and any(
        t == "--decode"
        or (t.startswith("-") and not t.startswith("--") and ("d" in t[1:] or "D" in t[1:]))
        for t in seg.args
    ):
        return exe
    if exe == "xxd" and any(
        t == "-r" or (t.startswith("-") and not t.startswith("--") and "r" in t[1:]) for t in seg.args
    ):
        return "xxd -r"
    if exe == "rev":
        return "rev"
    if exe == "openssl" and any(a in seg.args for a in ("enc", "base64")) and any(
        t in ("-d", "-decrypt") or (t.startswith("-") and not t.startswith("--") and "d" in t[1:])
        for t in seg.args
    ):
        return "openssl enc -d"
    return ""


def _split_pipe_chains(segments: list[ParsedSegment]) -> list[list[ParsedSegment]]:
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


def _is_env_source(seg: ParsedSegment) -> bool:
    exe_l = seg.executable.lower()
    if exe_l in ("env", "printenv") or (exe_l == "set" and not seg.args):
        return True
    if exe_l in ("export", "declare", "typeset") and "-p" in seg.args:
        return True
    return exe_l in _PS_LIST_BINS and bool(_PS_ENV_DRIVE_RE.search(seg.raw))


def _targets_only_localhost(raw: str) -> bool:
    urls = _ANY_URL_RE.findall(raw)
    return bool(urls) and all(_is_localhost_url(u) for u in urls)


def _is_gh_gist_create(args: tuple[str, ...] | list[str]) -> bool:
    return any(args[i] == "gist" and args[i + 1] == "create" for i in range(len(args) - 1))


def _check_pipe_chains(segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    for chain in _split_pipe_chains(segments):
        if len(chain) < 2:
            continue
        net_src = next((s for s in chain[:-1] if s.executable.lower() in _NET_CLIENTS), None)
        shell_dst = next((s for s in chain[1:] if _is_shell_interpreter(s.executable)), None)
        if net_src is not None and shell_dst is not None and chain.index(net_src) < chain.index(shell_dst):
            findings.append(
                Finding(
                    "ASG-NET-001",
                    Severity.CRITICAL,
                    "network",
                    (
                        f"Piping `{net_src.executable}` into `{shell_dst.executable}` "
                        "runs unverified remote code."
                    ),
                    " | ".join(s.raw for s in chain),
                    "Download the script, verify its SHA-256 checksum, inspect it, then execute.",
                )
            )
        for i in range(len(chain) - 1):
            cur, nxt = chain[i], chain[i + 1]
            dec = _is_decoder_stage(cur)
            if dec and _is_shell_interpreter(nxt.executable):
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        (
                            f"Piping decoded `{dec}` output into `{nxt.executable}` "
                            "executes obfuscated payloads."
                        ),
                        f"{cur.raw} | {nxt.raw}",
                        "Decode to a file and inspect plain text before executing.",
                    )
                )
        env_src = next((s for s in chain[:-1] if _is_env_source(s)), None)
        sink_dst = next((s for s in chain[1:] if s.executable.lower() in _NET_SINKS), None)
        if env_src is not None and sink_dst is not None and chain.index(env_src) < chain.index(sink_dst):
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    (
                        f"Piping `{env_src.executable}` to `{sink_dst.executable}` "
                        "risks leaking environment secrets."
                    ),
                    " | ".join(s.raw for s in chain),
                    "Never stream raw environment variables to external network commands.",
                )
            )
        sec_src = next(
            (s for s in chain[:-1] if _reads_sensitive_target(s)),
            None,
        )
        if sec_src is not None and sink_dst is not None and chain.index(sec_src) < chain.index(sink_dst):
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    (
                        f"Piping sensitive file reader (`{sec_src.executable}`) into "
                        f"`{sink_dst.executable}` risks credential exfiltration."
                    ),
                    " | ".join(s.raw for s in chain),
                    "Never stream credential files to outbound network tools.",
                )
            )
    return findings


def _extract_downloaded_targets(seg: ParsedSegment) -> list[str]:
    """Return local file paths downloaded from non-localhost URLs in a fetch segment."""
    exe_l = seg.executable.lower()
    if exe_l not in ("curl", "wget", "iwr", "invoke-webrequest"):
        return []
    urls = [u for u in _ANY_URL_RE.findall(seg.raw) if not _is_localhost_url(u)]
    if not urls:
        return []
    out_flags = (
        ("-o", "--output")
        if exe_l == "curl"
        else (("-O", "--output-document") if exe_l == "wget" else ("-outfile",))
    )
    short_out_ch = "o" if exe_l == "curl" else ("O" if exe_l == "wget" else "")
    paths: list[str] = []
    remote_name = False
    args = seg.args
    i = 0
    while i < len(args):
        tok, tok_l = args[i], args[i].lower()
        if (tok in out_flags or tok_l in out_flags) and i + 1 < len(args):
            paths.append(args[i + 1])
            i += 2
            continue
        if any(tok_l.startswith(f"{fl}=") for fl in out_flags):
            paths.append(tok.split("=", 1)[1])
            i += 1
            continue
        if short_out_ch and tok.startswith("-") and not tok.startswith("--") and short_out_ch in tok[1:]:
            after = tok[1 + tok[1:].index(short_out_ch) + 1 :]
            if after:
                paths.append(after)
            elif i + 1 < len(args):
                paths.append(args[i + 1])
                i += 2
                continue
        if exe_l == "curl" and (
            tok == "--remote-name" or (tok.startswith("-") and not tok.startswith("--") and "O" in tok[1:])
        ):
            remote_name = True
        i += 1
    if not paths and (remote_name or exe_l == "wget"):
        for u in urls:
            if bname := posixpath.basename(urlparse(u).path):
                paths.append(bname)
    return [p for p in paths if p and p not in ("-", "/dev/null")]


def _norm_exec_candidate(raw: str) -> tuple[str, str]:
    cleaned = raw.strip().strip("'\"").replace("\\", "/")
    norm = posixpath.normpath(cleaned) if cleaned else ""
    return norm, os.path.basename(norm)


def _check_staged_fetch_exec(segments: list[ParsedSegment]) -> list[Finding]:
    """Detect staged download-then-execute chains (`curl -o p.sh ... && bash p.sh` / `chmod +x && ./p`)."""
    findings: list[Finding] = []
    downloaded_exact: set[str] = set()
    downloaded_names: set[str] = set()
    for seg in segments:
        if seg.prev_sep == "|":
            continue
        dl_paths = _extract_downloaded_targets(seg)
        if dl_paths:
            for p in dl_paths:
                norm, bname = _norm_exec_candidate(p)
                if norm:
                    downloaded_exact.add(norm)
                if bname and len(bname) >= 3:
                    downloaded_names.add(bname)
            continue
        if not downloaded_exact and not downloaded_names:
            continue

        direct_tok = next(
            (t for t in seg.tokens if _norm_exec_candidate(t)[1].lower() == seg.executable.lower()),
            seg.tokens[0] if seg.tokens else seg.executable,
        )
        d_norm, d_base = _norm_exec_candidate(direct_tok)
        executed = (d_norm in downloaded_exact) or (
            ("./" in direct_tok or "/" in direct_tok) and d_base in downloaded_names
        )
        interp = _is_shell_interpreter(seg.executable) or seg.executable.lower() in (
            "source",
            ".",
            *_EXEC_WRAPPERS,
        )
        if not executed and interp:
            for tok in seg.args:
                if tok.startswith("-"):
                    continue
                t_norm, t_base = _norm_exec_candidate(tok)
                if t_norm in downloaded_exact or (t_base and t_base in downloaded_names):
                    executed = True
                    break
        if executed:
            findings.append(
                Finding(
                    "ASG-NET-002",
                    Severity.CRITICAL,
                    "network",
                    f"Staged download-and-execute runs downloaded remote file via `{seg.executable}`.",
                    seg.raw,
                    "Inspect and verify downloaded artifacts manually before executing them.",
                )
            )
    return findings


def check_network_secrets_and_tty(command: str, segments: list[ParsedSegment]) -> list[Finding]:
    findings = _check_pipe_chains(segments)
    findings.extend(_check_staged_fetch_exec(segments))
    top = [s for s in segments if not s.is_subshell]
    sub_has_net_client = any(s.is_subshell and s.executable.lower() in _NET_CLIENTS for s in segments)
    sub_has_secret_src = any(
        s.is_subshell
        and (
            _is_env_source(s)
            or _reads_sensitive_target(s)
        )
        for s in segments
    )

    if sub_has_net_client:
        for seg in top:
            exe_l = seg.executable.lower()
            if exe_l in _SUBSHELL_EXEC_BINS or _PYTHON_BIN_RE.match(exe_l):
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        f"Executing remote output via `{seg.executable}` subshell/process substitution.",
                        seg.raw,
                        "Download, verify checksum, and inspect before executing.",
                    )
                )

    if sub_has_secret_src:
        for seg in top:
            if seg.executable.lower() in _NET_SINKS:
                findings.append(
                    Finding(
                        "ASG-SEC-001",
                        Severity.CRITICAL,
                        "secrets",
                        f"Outbound `{seg.executable}` embeds secret file or environment subshell output.",
                        seg.raw,
                        "Never interpolate credential files or raw env output into network commands.",
                    )
                )

    for seg in segments:
        exe_l = seg.executable.lower()
        if exe_l in _NET_SINKS:
            if _SECRET_PATH_RE.search(seg.raw):
                findings.append(
                    Finding(
                        "ASG-SEC-001",
                        Severity.CRITICAL,
                        "secrets",
                        f"Network command `{seg.executable}` references sensitive credential file path.",
                        seg.raw,
                        "Remove credential file references from outbound network calls.",
                    )
                )
            elif _SECRET_ENV_VAR_RE.search(seg.raw) and not _targets_only_localhost(seg.raw):
                findings.append(
                    Finding(
                        "ASG-SEC-001",
                        Severity.CRITICAL,
                        "secrets",
                        (
                            f"Network command `{seg.executable}` sends sensitive "
                            "secret environment variable externally."
                        ),
                        seg.raw,
                        "Never transmit secret tokens/keys in outbound agent shell commands.",
                    )
                )
        elif exe_l == "gh" and _is_gh_gist_create(seg.args):
            if _SECRET_PATH_RE.search(seg.raw):
                findings.append(
                    Finding(
                        "ASG-SEC-001",
                        Severity.CRITICAL,
                        "secrets",
                        "Publishing a sensitive credential file via `gh gist create` risks secret exposure.",
                        seg.raw,
                        "Never upload credential or token config files to GitHub Gists.",
                    )
                )
        elif exe_l in _VAULT_READERS and _GLOBAL_VAULT_RE.search(seg.raw):
            findings.append(
                Finding(
                    "ASG-SEC-002",
                    Severity.HIGH,
                    "secrets",
                    (
                        f"Direct access to global credential store via `{seg.executable}` "
                        "exposes secrets to agent context."
                    ),
                    seg.raw,
                    (
                        "Keep global credential vaults (`~/.aws`, `~/.ssh`, `~/.config/gh`, "
                        "`/etc/shadow`) out of agent stdout."
                    ),
                )
            )

        if seg.executable in _INTERACTIVE_BINS:
            findings.append(
                Finding(
                    "ASG-TTY-001",
                    Severity.WARN,
                    "tty",
                    f"Interactive tool `{seg.executable}` may hang a headless agent terminal.",
                    seg.raw,
                    "Use non-interactive alternatives (`cat`, `head`, `sed`, `ps`) instead.",
                )
            )
        elif seg.executable == "top" and not any(t in ("-b", "--batch") for t in seg.args):
            findings.append(
                Finding(
                    "ASG-TTY-001",
                    Severity.WARN,
                    "tty",
                    "`top` without `-b` (batch mode) hangs headless shells.",
                    seg.raw,
                    "Use `top -b -n 1` or `ps aux`.",
                )
            )
    return findings
