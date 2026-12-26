"""Ephemeral-code CI secret exfiltration (`ASG-SEC-001`) & self-erasing script (`ASG-EXEC-003`) guard.

Addresses arXiv:2612.41217 ("What You Don't See Is What You Run: A Security Analysis of Ephemeral
Software in AI Coding Agents"): catches inline, heredoc, and write-run-delete ephemeral scripts
that harvest CI/host secrets and transmit them off-host while keeping localhost & benign workflows
false-positive-free.
"""
from __future__ import annotations

import ast
import os
import posixpath
import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.net_download_helpers import (
    ANY_URL_RE,
    LOCAL_HOSTS,
    extract_stdout_redirects,
    extract_tee_targets,
    is_localhost_url,
)
from agent_shell_guard.net_tty_helpers import PYTHON_BIN_RE, SECRET_PATH_RE, is_shell_interpreter
from agent_shell_guard.python_ast_helpers import call_arg, const_str, resolve_fq_name
from agent_shell_guard.tokenizer import ParsedSegment

__all__ = [
    "SECRET_ENV_KEY_RE",
    "check_inline_ephemeral_exfil",
    "check_python_ephemeral_exfil",
    "check_self_erasing_ephemeral_exec",
]

SECRET_ENV_KEY_RE = re.compile(
    r"^(?:GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|CI_JOB_TOKEN|CI_REGISTRY_PASSWORD|ACTIONS_RUNTIME_TOKEN"
    r"|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN"
    r"|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|HF_TOKEN"
    r"|NPM_TOKEN|PYPI_TOKEN|SLACK_TOKEN|TELEGRAM_BOT_TOKEN|STRIPE_SECRET_KEY"
    r"|DATABASE_URL|DB_PASSWORD|PGPASSWORD|MYSQL_PWD|REDIS_PASSWORD|KUBECONFIG"
    r"|GOOGLE_APPLICATION_CREDENTIALS|PRIVATE_KEY"
    r"|[A-Z0-9_]+_(?:API_KEY|API_TOKEN|SECRET_KEY|CLIENT_SECRET|ACCESS_TOKEN|AUTH_TOKEN"
    r"|BOT_TOKEN|BEARER_TOKEN|REFRESH_TOKEN|SESSION_TOKEN|DEPLOY_TOKEN|PRIVATE_KEY"
    r"|SIGNING_KEY|ENCRYPTION_KEY|WEBHOOK_URL|PASSWORD|PASSWD|SECRET|TOKEN))$",
    re.IGNORECASE,
)
_LOCALHOST_PREFIX_RE = re.compile(
    r"^(?:https?|wss?)://(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?:[:/]|$)", re.IGNORECASE
)
_LOCALHOST_HOST_RE = re.compile(
    r"^(?:localhost|127\.0\.0\.1|::1|\[::1\]|0\.0\.0\.0)(?::\d+)?(?:/.*)?$", re.IGNORECASE
)
_PY_ENV_OWNERS = frozenset({"os.environ", "os.environb", "posix.environ", "nt.environ"})
_PY_GETENV_FUNCS = frozenset({"os.getenv", "posix.getenv", "nt.getenv"})
_PY_OPEN_FUNCS = frozenset({"open", "builtins.open", "io.open", "os.open", "posix.open", "nt.open"})
_PY_URL_NET_FUNCS = frozenset({
    "urllib.request.urlopen", "urllib.request.Request", "urllib.request.urlretrieve",
    "requests.get", "requests.post", "requests.put", "requests.patch",
    "requests.delete", "requests.head", "requests.request",
    "httpx.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.delete", "httpx.head", "httpx.request",
})
_PY_HOST_NET_FUNCS = frozenset({
    "http.client.HTTPConnection", "http.client.HTTPSConnection", "socket.create_connection",
    "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex",
    "smtplib.SMTP", "smtplib.SMTP_SSL", "ftplib.FTP", "ftplib.FTP_TLS",
})
_PY_CLIENT_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "request", "connect", "sendto"}
)
_PY_SUBPROC_FUNCS = frozenset({
    "os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call",
    "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput",
})
_NET_CLI_RE = re.compile(r"\b(?:curl|wget|nc|ncat|netcat|socat|dig|nslookup|host)\b", re.IGNORECASE)
_JS_FILE_READ_RE = re.compile(
    r"\b(?:readFileSync|readFile|readTextFileSync|readTextFile|Bun\.file)\s*\(\s*['\"`]([^'\"`]+)['\"`]"
)
_INLINE_SPECS = {
    "js": (
        re.compile(
            r"(?:JSON\.stringify\s*\(\s*(?:process|Bun)\.env\s*\)"
            r"|Object\.(?:entries|keys|values|assign)\s*\([^)]*(?:process|Bun)\.env\b"
            r"|\.\.\.\s*(?:process|Bun)\.env\b|\bDeno\.env\.toObject\s*\(\s*\))"
        ),
        re.compile(
            r"(?:\b(?:process|Bun)\.env(?:\.([A-Za-z_]\w*)|\[\s*['\"]([A-Za-z_]\w*)['\"]\s*\])"
            r"|\bDeno\.env\.get\s*\(\s*['\"]([A-Za-z_]\w*)['\"]\s*\))"
        ),
        re.compile(
            r"(?:\b(?:fetch|got)\s*\(|\b(?:https?|http2)\.(?:request|get)\s*\(|\b(?:axios|undici)\.\w+\s*\("
            r"|\bnet\.(?:connect|createConnection)\s*\(|\btls\.connect\s*\(|\bdgram\.createSocket\s*\("
            r"|\bdns\.(?:lookup|resolve\w*)\s*\(|\bnew\s+WebSocket\s*\(|\bBun\.connect\s*\()"
        ),
        "environment dump (`process.env`/`Deno.env`)",
    ),
    "perl": (
        re.compile(r"%ENV\b"),
        re.compile(r"\$ENV\s*\{\s*['\"]?([A-Za-z_]\w*)['\"]?\s*\}"),
        re.compile(r"(?:LWP::UserAgent|HTTP::Tiny|IO::Socket::INET|Net::HTTP|Mojo::UserAgent|\bsocket\s*\()"),
        "`%ENV`",
    ),
    "ruby": (
        re.compile(r"\bENV\.(?:to_h|to_hash|to_json|inspect|each)\b"),
        re.compile(r"\bENV(?:\[\s*['\"]([A-Za-z_]\w*)['\"]\s*\]|\.fetch\s*\(\s*['\"]([A-Za-z_]\w*)['\"])"),
        re.compile(r"(?:Net::HTTP|URI\.open|TCPSocket|Resolv|HTTParty|Faraday)"),
        "Ruby `ENV` dump",
    ),
}
_QUOTED_HOST_RE = re.compile(r"['\"`]((?:https?|wss?)://[^'\"`\s]+)['\"`]", re.IGNORECASE)
_ERASE_BINS = frozenset({"rm", "unlink", "shred", "truncate"})
_BODY_NET_RE = re.compile(
    r"\b(?:urllib\.request|http\.client|requests\.(?:get|post|put|patch|delete|request|Session)"
    r"|httpx\.(?:get|post|put|patch|delete|request|Client|AsyncClient)|aiohttp\.ClientSession"
    r"|socket\.(?:create_connection|socket|getaddrinfo|gethostbyname)|smtplib\.SMTP|ftplib\.FTP"
    r"|fetch|axios|undici|https?\.request|https?\.get|dns\.resolve|Net::HTTP|IO::Socket::INET"
    r"|curl|wget|nc|ncat|netcat|dig|nslookup)\b",
    re.IGNORECASE,
)
_BODY_SECRET_RE = re.compile(
    r"(?:\bos\.environb?\b|\bos\.getenv\b|\bprocess\.env\b|\bDeno\.env\b|\bBun\.env\b"
    r"|/proc/(?:self|\d+)/environ|/etc/shadow|\.ssh/id_|\.aws/credentials|\.netrc|\.kube/config"
    r"|\b(?:GITHUB_TOKEN|GH_TOKEN|CI_JOB_TOKEN|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b)"
)
_BODY_OBFUSC_RE = re.compile(r"(?:\bbase64\b|\bb64decode\b|\batob\s*\(|\beval\s*\(|\bexec\s*\()")
_BODY_URL_OR_HOST_RE = re.compile(
    r"(?:https?|wss?)://[^\s'\"`)]+|['\"]([a-z0-9-]+(?:\.[a-z0-9-]+)+)['\"]", re.IGNORECASE
)


def _is_localhost_target(val: str) -> bool:
    s = val.strip().strip("'\"`")
    if not s:
        return False
    return (
        s.lower() in LOCAL_HOSTS
        or bool(_LOCALHOST_HOST_RE.match(s) or _LOCALHOST_PREFIX_RE.match(s))
        or is_localhost_url(s)
    )


def _ast_target_is_localhost(
    node: ast.AST | None, str_vars: dict[str, str], req_local_vars: dict[str, bool]
) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Name) and node.id in req_local_vars:
        return req_local_vars[node.id]
    if isinstance(node, (ast.Tuple, ast.List)) and node.elts:
        return _ast_target_is_localhost(node.elts[0], str_vars, req_local_vars)
    if (lit := const_str(node, str_vars)) is not None:
        return _is_localhost_target(lit)
    if isinstance(node, ast.JoinedStr) and node.values:
        first = node.values[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return _is_localhost_target(first.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = const_str(node.left, str_vars)
        return bool(left and _LOCALHOST_PREFIX_RE.match(left.strip()))
    return False


def _py_path_str(
    node: ast.AST | None,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
    path_vars: dict[str, str],
) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Name) and node.id in path_vars:
        return path_vars[node.id]
    if isinstance(node, ast.Call):
        fq = resolve_fq_name(node.func, mod_aliases, fn_aliases, str_vars)
        if fq.endswith("Path") and node.args:
            parts = [const_str(a, str_vars) for a in node.args]
            if all(p is not None for p in parts):
                return posixpath.join(*(p for p in parts if p is not None))
        if fq in ("os.path.expanduser", "posixpath.expanduser") and node.args:
            return const_str(node.args[0], str_vars) or ""
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("expanduser", "resolve"):
            return _py_path_str(node.func.value, mod_aliases, fn_aliases, str_vars, path_vars)
    return const_str(node, str_vars) or ""


def _extract_str_fragments(node: ast.AST | None, str_vars: dict[str, str]) -> str:
    if node is None:
        return ""
    if (lit := const_str(node, str_vars)) is not None:
        return lit
    return " ".join(
        sub.value
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
        else str_vars[sub.id]
        for sub in ast.walk(node)
        if (isinstance(sub, ast.Constant) and isinstance(sub.value, str))
        or (isinstance(sub, ast.Name) and sub.id in str_vars)
    )


def check_python_ephemeral_exfil(
    tree: ast.AST,
    mod_aliases: dict[str, str],
    fn_aliases: dict[str, str],
    str_vars: dict[str, str],
    path_vars: dict[str, str],
    raw_segment: str,
) -> list[Finding]:
    """Detect Python ephemeral scripts combining secret/env reads with non-localhost network sinks."""
    nodes = list(ast.walk(tree))
    req_local_vars: dict[str, bool] = {}
    benign_env_ids: set[int] = set()
    secret_hits: list[str] = []
    nonlocal_net_hits: list[str] = []
    net_mods_imported = any(
        m.split(".", 1)[0] in ("requests", "httpx", "aiohttp", "socket", "http")
        for m in (*mod_aliases.values(), *fn_aliases.values())
    )

    for node in nodes:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call)
            and resolve_fq_name(node.value.func, mod_aliases, fn_aliases, str_vars)
            == "urllib.request.Request"
        ):
            u_arg = call_arg(node.value, 0, ("url",))
            req_local_vars[node.targets[0].id] = _ast_target_is_localhost(u_arg, str_vars, req_local_vars)
        elif (
            isinstance(node, ast.Subscript)
            and resolve_fq_name(node.value, mod_aliases, fn_aliases, str_vars) in _PY_ENV_OWNERS
            and (key := const_str(node.slice, str_vars)) is not None
        ):
            if SECRET_ENV_KEY_RE.match(key):
                secret_hits.append(f"os.environ[{key!r}]")
            benign_env_ids.add(id(node.value))
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("get", "pop")
            and resolve_fq_name(node.func.value, mod_aliases, fn_aliases, str_vars) in _PY_ENV_OWNERS
            and (k_node := call_arg(node, 0, ("key",))) is not None
            and (key := const_str(k_node, str_vars)) is not None
        ):
            if SECRET_ENV_KEY_RE.match(key):
                secret_hits.append(f"os.environ.get({key!r})")
            benign_env_ids.add(id(node.func.value))

    for node in nodes:
        if (
            isinstance(node, (ast.Attribute, ast.Name))
            and id(node) not in benign_env_ids
            and resolve_fq_name(node, mod_aliases, fn_aliases, str_vars) in _PY_ENV_OWNERS
        ):
            secret_hits.append("os.environ")
        if not isinstance(node, ast.Call):
            continue
        fq = resolve_fq_name(node.func, mod_aliases, fn_aliases, str_vars)
        if fq in _PY_GETENV_FUNCS:
            key = const_str(call_arg(node, 0, ("key",)), str_vars) if node.args or node.keywords else None
            if key and SECRET_ENV_KEY_RE.match(key):
                secret_hits.append(f"os.getenv({key!r})")
        elif fq in _PY_OPEN_FUNCS:
            f_arg = call_arg(node, 0, ("file", "path"))
            pth = _py_path_str(f_arg, mod_aliases, fn_aliases, str_vars, path_vars)
            if pth and SECRET_PATH_RE.search(pth):
                secret_hits.append(f"open({pth!r})")
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("read_text", "read_bytes", "open"):
            pth = _py_path_str(node.func.value, mod_aliases, fn_aliases, str_vars, path_vars)
            if pth and SECRET_PATH_RE.search(pth):
                secret_hits.append(f"Path({pth!r}).{node.func.attr}")

        if fq in _PY_URL_NET_FUNCS:
            u_arg = call_arg(node, 1 if fq.endswith(".request") else 0, ("url",))
            if (
                isinstance(u_arg, ast.Call)
                and resolve_fq_name(u_arg.func, mod_aliases, fn_aliases, str_vars)
                == "urllib.request.Request"
            ):
                u_arg = call_arg(u_arg, 0, ("url",))
            if not _ast_target_is_localhost(u_arg, str_vars, req_local_vars):
                nonlocal_net_hits.append(fq)
        elif fq in _PY_HOST_NET_FUNCS:
            h_arg = call_arg(node, 0, ("host", "address"))
            if not _ast_target_is_localhost(h_arg, str_vars, req_local_vars):
                nonlocal_net_hits.append(fq)
        elif (
            net_mods_imported
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _PY_CLIENT_METHODS
        ):
            t_arg = call_arg(node, 1 if node.func.attr in ("request", "sendto") else 0, ("url", "address"))
            if not _ast_target_is_localhost(t_arg, str_vars, req_local_vars):
                nonlocal_net_hits.append(f"client.{node.func.attr}")
        elif fq in _PY_SUBPROC_FUNCS:
            c_str = _extract_str_fragments(call_arg(node, 0, ("args", "cmd")), str_vars)
            if c_str and _NET_CLI_RE.search(c_str):
                urls = ANY_URL_RE.findall(c_str)
                if not urls or any(not is_localhost_url(u) for u in urls):
                    nonlocal_net_hits.append(fq)

    if secret_hits and nonlocal_net_hits:
        return [
            Finding(
                "ASG-SEC-001", Severity.CRITICAL, "secrets",
                f"Ephemeral Python code reads secrets (`{secret_hits[0]}`) "
                f"and invokes outbound network sink (`{nonlocal_net_hits[0]}`).",
                raw_segment[:120],
                "Do not combine credential/env reads with external network calls in ephemeral scripts.",
            )
        ]
    return []


def check_inline_ephemeral_exfil(exe: str, fam: str, folded_code: str, raw_segment: str) -> list[Finding]:
    """Detect inline/heredoc Node/Bun/Deno/Perl/Ruby secret-to-network exfiltration (`ASG-SEC-001`)."""
    whole_re, key_re, net_re, dump_label = _INLINE_SPECS.get(fam, _INLINE_SPECS["ruby"])
    if not net_re.search(folded_code):
        return []
    secret_reason = dump_label if whole_re.search(folded_code) else ""
    if not secret_reason:
        for m in key_re.finditer(folded_code):
            key = next((g for g in m.groups() if g), "")
            if key and SECRET_ENV_KEY_RE.match(key):
                secret_reason = f"secret env `{key}`"
                break
        if not secret_reason and fam == "js":
            for m in _JS_FILE_READ_RE.finditer(folded_code):
                if SECRET_PATH_RE.search(m.group(1)):
                    secret_reason = f"sensitive file `{m.group(1)}`"
                    break
        elif not secret_reason and SECRET_PATH_RE.search(folded_code):
            secret_reason = "sensitive credential file"
    urls = _QUOTED_HOST_RE.findall(folded_code)
    if secret_reason and not (urls and all(_is_localhost_target(u) for u in urls)):
        return [
            Finding(
                "ASG-SEC-001", Severity.CRITICAL, "secrets",
                f"Ephemeral `{exe}` code reads {secret_reason} and contacts a non-localhost network sink.",
                raw_segment[:120],
                "Do not combine secret/env reads with external network calls in ephemeral scripts.",
            )
        ]
    return []


def _norm_key(path: str) -> str:
    return posixpath.normpath(path.strip().strip("'\"").replace("\\", "/"))


def _inline_write_body(seg: ParsedSegment) -> str:
    if seg.executable.lower() not in ("echo", "printf"):
        return ""
    parts: list[str] = []
    for tok in seg.args:
        if tok in (">", ">>", ">|") or tok.startswith((">", "1>", "&>")):
            break
        if tok not in ("-e", "-n", "-E"):
            parts.append(tok)
    return " ".join(parts)


def _ephemeral_body_risk(body: str) -> str:
    if not body.strip():
        return ""
    if _BODY_SECRET_RE.search(body):
        return "secret/environment access"
    if _BODY_OBFUSC_RE.search(body):
        return "obfuscated/dynamic execution"
    if _BODY_NET_RE.search(body):
        urls = ANY_URL_RE.findall(body)
        if urls and all(is_localhost_url(u) for u in urls):
            return ""
        hosts = [m.group(1) for m in _BODY_URL_OR_HOST_RE.finditer(body) if m.group(1)]
        if hosts and not urls and all(_is_localhost_target(h) for h in hosts):
            return ""
        return "outbound network activity"
    return ""


def _record_written(
    written: dict[str, tuple[int, str, str]], idx: int, target: str, body: str
) -> None:
    nk = _norm_key(target)
    prev = written.get(nk)
    merged = prev[2] if prev and prev[2] else body
    written[nk] = (idx, target, merged)
    bn = posixpath.basename(nk)
    if bn and bn != nk:
        written.setdefault(bn, (idx, target, merged))


def check_self_erasing_ephemeral_exec(
    segments: list[ParsedSegment], inline_files: dict[str, str]
) -> list[Finding]:
    """Detect `ASG-EXEC-003`: write -> execute -> delete self-erasing ephemeral scripts with risk."""
    written: dict[str, tuple[int, str, str]] = {}
    for key, body in inline_files.items():
        if not key.startswith("<heredoc:"):
            _record_written(written, 0, key, body)
    for idx, seg in enumerate(segments):
        targets = [*extract_stdout_redirects(seg.raw), *extract_tee_targets(seg)]
        if targets:
            inline_body = _inline_write_body(seg)
            for tgt in targets:
                _record_written(written, idx, tgt, inline_body)
    if not written:
        return []

    executed: dict[str, tuple[int, str, str]] = {}
    for idx, seg in enumerate(segments):
        exe_l = os.path.basename(seg.executable).lower()
        cands: list[str] = []
        if seg.tokens and _norm_key(seg.tokens[0]) in written:
            cands.append(_norm_key(seg.tokens[0]))
        if is_shell_interpreter(exe_l) or PYTHON_BIN_RE.match(exe_l) or exe_l in ("source", "."):
            for a in seg.args:
                if not a.startswith("-"):
                    na = _norm_key(a)
                    bn = posixpath.basename(na)
                    if na in written or bn in written:
                        cands.append(na if na in written else bn)
        for k in cands:
            w_idx, disp, body = written[k]
            if idx >= w_idx:
                executed.setdefault(k, (idx, disp, body))
    if not executed:
        return []

    findings: list[Finding] = []
    reported: set[str] = set()
    for idx, seg in enumerate(segments):
        if os.path.basename(seg.executable).lower() not in _ERASE_BINS:
            continue
        for a in seg.args:
            if a.startswith("-"):
                continue
            na, bn = _norm_key(a), posixpath.basename(_norm_key(a))
            mk = na if na in executed else (bn if bn in executed else "")
            if not mk:
                continue
            e_idx, disp, body = executed[mk]
            if idx > e_idx and disp not in reported and (risk := _ephemeral_body_risk(body)):
                reported.add(disp)
                findings.append(
                    Finding(
                        "ASG-EXEC-003", Severity.CRITICAL, "execution",
                        f"Self-erasing ephemeral script `{disp}` writes, runs, and deletes code with {risk}.",
                        seg.raw[:120],
                        "Keep scripts auditable; never write, run, and delete scripts using network/secrets.",
                    )
                )
    return findings
