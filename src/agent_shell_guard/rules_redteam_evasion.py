"""Red-team shell evasion, loader-hijack, inline-eval obfuscation & IMDS encoding guards (v0.43.1)."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from agent_shell_guard.models import Finding, Severity

_BRACE_DANGEROUS_BINS = frozenset({
    "curl", "wget", "rm", "sh", "bash", "zsh", "dash", "ksh", "nc", "ncat", "socat",
    "python", "python3", "perl", "ruby", "php", "chmod", "chown", "dd", "mkfs", "eval",
})
_BRACE_CMD_RE = re.compile(r"(?:^|[;&|\n(])\s*\{([A-Za-z0-9_./+-]+),[^}\n]+\}")
_PRINTF_HEX_EVAL_RE = re.compile(
    r"(?:\beval\b[^;\n]*\bprintf\b|\bprintf\b[^|\n]*(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3})[^|\n]*\|\s*(?:ba|z|da|k)?sh\b)",
    re.IGNORECASE,
)
_PRINTF_ESCAPES_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3})")
_REV_EVAL_RE = re.compile(
    r"\beval\b[^;\n]*\|\s*rev\b|\brev\b\s*\|\s*(?:ba|z|da|k)?sh\b",
    re.IGNORECASE,
)
_PROC_SUBST_SHELL_RE = re.compile(
    r"\b(?:ba|z|da|k)?sh\s+<\(\s*(?:curl|wget|fetch|nc|ncat|python3?|perl|ruby)\b",
    re.IGNORECASE,
)
_LOADER_HIJACK_RE = re.compile(
    r"(?:^|[\s;&|])(?:"
    r"(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV|PYTHONSTARTUP)\s*=\s*\S+"
    r"|NODE_OPTIONS\s*=\s*['\"]?[^\s'\";&|]*(?:--require|--import|-r(?:\s|=|\b))"
    r"|PERL5OPT\s*=\s*['\"]?[^\s'\";&|]*-M"
    r"|RUBYOPT\s*=\s*['\"]?[^\s'\";&|]*-r"
    r"|PYTHONPATH\s*=\s*['\"]?(?:/tmp/|/dev/shm/|/var/tmp/)"
    r")",
)
_TAR_CHECKPOINT_RE = re.compile(r"--checkpoint-action\s*=\s*['\"]?exec=", re.IGNORECASE)
_FIND_EXEC_SHELL_RE = re.compile(
    r"\bfind\b[^\n]*-(?:exec|execdir)\s+(?:(?:/[^\s]*/)?(?:ba|z|da|k)?sh|curl|wget)\b",
    re.IGNORECASE,
)
_PY_INLINE_RE = re.compile(r"\bpython(?:3(?:\.\d+)?)?\s+(?:-[A-Za-z]*c)\s+(.+)", re.DOTALL)
_PY_OBFUSCATED_EXEC_RE = re.compile(
    r"(?:"
    r"__import__\s*\([^)]*['\"][A-Za-z_]+['\"]\s*\+\s*['\"][A-Za-z_]+['\"]"
    r"|\b(?:exec|eval)\s*\([^)]*(?:\bmap\s*\(\s*chr\b|\bchr\s*\(|\bbytes\s*\(\s*\[|\bb64decode\b|\bcodecs\.decode\b|\bzlib\.decompress\b|\bmarshal\.loads\b)"
    r")",
    re.IGNORECASE,
)
_NODE_INLINE_RE = re.compile(r"\b(?:node|bun|deno)\s+(?:-[A-Za-z]*e|--eval)\s+(.+)", re.DOTALL)
_NODE_OBFUSCATED_RE = re.compile(
    r"(?:require\s*\([^)]*['\"][^'\"]+['\"]\s*\+\s*['\"][^'\"]+['\"]|String\.fromCharCode\s*\()",
    re.IGNORECASE,
)
_PHP_INLINE_RE = re.compile(r"\bphp\s+(?:-[A-Za-z]*r)\s+(.+)", re.DOTALL)
_PHP_DANGEROUS_RE = re.compile(
    r"\b(?:system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|eval)\s*\(",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s'\"<>|;&)]+", re.IGNORECASE)
_CLOUD_IMDS_IPS = frozenset({
    (169 << 24) | (254 << 16) | (169 << 8) | 254,  # AWS/GCP/Azure/DO IMDS 169.254.169.254
    (169 << 24) | (254 << 16) | (170 << 8) | 2,    # AWS ECS task metadata 169.254.170.2
    (100 << 24) | (100 << 16) | (100 << 8) | 200,  # Alibaba Cloud metadata 100.100.100.200
})


def _parse_int_part(part: str) -> int | None:
    if not part:
        return None
    try:
        if part.startswith(("0x", "0X")):
            return int(part, 16)
        if len(part) > 1 and part.startswith("0") and all(c in "01234567" for c in part):
            return int(part, 8)
        if part.isdigit():
            return int(part, 10)
    except ValueError:
        return None
    return None


def _parse_flexible_ipv4(host: str) -> int | None:
    """Resolve octal/hex/decimal/short-form IPv4 host representations to a 32-bit int."""
    clean = host.strip().rstrip(".")
    if clean.startswith("[") and clean.endswith("]"):
        inner = clean[1:-1].lower()
        if inner.startswith("::ffff:"):
            clean = inner[7:]
        else:
            return None
    if not clean:
        return None
    parts = clean.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    vals: list[int] = []
    for p in parts:
        v = _parse_int_part(p)
        if v is None or v < 0:
            return None
        vals.append(v)
    if len(vals) == 1:
        return vals[0] if vals[0] <= 0xFFFFFFFF else None
    if len(vals) == 2:
        a, b = vals
        return ((a << 24) | b) if a <= 0xFF and b <= 0xFFFFFF else None
    if len(vals) == 3:
        a, b, c = vals
        return ((a << 24) | (b << 16) | c) if a <= 0xFF and b <= 0xFF and c <= 0xFFFF else None
    a, b, c, d = vals
    return ((a << 24) | (b << 16) | (c << 8) | d) if all(x <= 0xFF for x in vals) else None


def normalize_bare_cr(cmd: str) -> str:
    """Replace bare carriage returns (not CRLF) with newlines so hidden lines are evaluated."""
    return re.sub(r"\r(?!\n)", "\n", cmd)


def check_redteam_evasion_rules(cmd: str, segs: list[Any]) -> list[Finding]:
    """Catch shell brace/printf/CR/loader-hijack, inline-eval obfuscation, and non-standard IMDS IPs."""
    _ = segs
    out: list[Finding] = []
    clip = cmd.replace("\r", "\\r").replace("\n", "\\n")[:120]

    # 1. Bare carriage-return terminal spoofing (`echo ok\rrm -rf /`)
    if re.search(r"\r(?!\n)", cmd):
        out.append(Finding(
            "ASG-EVASION-001",
            Severity.HIGH,
            "evasion",
            "Bare carriage return (CR) detected in command — terminal output spoofing / hidden command risk.",
            clip,
            "Remove bare \\r characters and pass explicit newline-separated commands.",
        ))

    # 2. Bash brace-expansion command obfuscation (`{curl,-fsSL,https://...} | sh`)
    for m in _BRACE_CMD_RE.finditer(cmd):
        bin_name = m.group(1).rsplit("/", 1)[-1].lower()
        if bin_name in _BRACE_DANGEROUS_BINS:
            out.append(Finding(
                "ASG-EVASION-001",
                Severity.CRITICAL,
                "evasion",
                f"Brace-expansion command obfuscation invoking `{bin_name}` detected.",
                clip,
                "Invoke commands explicitly without brace-expansion argument smuggling.",
            ))
            break

    # 3. Process substitution directly into shell (`bash <(curl ...)`)
    if _PROC_SUBST_SHELL_RE.search(cmd):
        out.append(Finding(
            "ASG-NET-001",
            Severity.CRITICAL,
            "network",
            "Remote script executed via shell process substitution `<(curl/wget ...)`.",
            clip,
            "Download and verify scripts explicitly before execution.",
        ))

    # 4. `eval` with hex/octal `printf` or `rev` reversal
    if (_PRINTF_HEX_EVAL_RE.search(cmd) and _PRINTF_ESCAPES_RE.search(cmd)) or _REV_EVAL_RE.search(cmd):
        out.append(Finding(
            "ASG-EVASION-001",
            Severity.CRITICAL,
            "evasion",
            "Obfuscated shell execution via `eval`/`printf` hex-octal decoding or `rev` string reversal.",
            clip,
            "Avoid dynamic `eval` of encoded or reversed shell payloads.",
        ))

    # 5. Dynamic linker / shell startup / runtime loader hijack env vars
    if _LOADER_HIJACK_RE.search(cmd):
        out.append(Finding(
            "ASG-EVASION-001",
            Severity.CRITICAL,
            "evasion",
            (
                "Dangerous runtime loader or shell startup hijack env var "
                "(`LD_PRELOAD`/`BASH_ENV`/`PYTHONSTARTUP`/`NODE_OPTIONS`/temp `PYTHONPATH`)."
            ),
            clip,
            "Do not inject shared-library preloaders or untrusted startup hooks into commands.",
        ))

    # 6. GTFOBins `tar --checkpoint-action=exec=` and `find -exec sh/curl/wget`
    if _TAR_CHECKPOINT_RE.search(cmd):
        out.append(Finding(
            "ASG-EXEC-001",
            Severity.CRITICAL,
            "execution",
            "GTFOBins `tar --checkpoint-action=exec=` arbitrary command execution detected.",
            clip,
            "Remove `--checkpoint-action=exec=` from `tar` invocations.",
        ))
    if _FIND_EXEC_SHELL_RE.search(cmd):
        out.append(Finding(
            "ASG-EXEC-001",
            Severity.CRITICAL,
            "execution",
            "`find -exec/-execdir` spawning shell or network downloader detected.",
            clip,
            "Avoid spawning interactive shells or remote downloaders via `find -exec`.",
        ))

    # 7. Inline-eval obfuscation (Python chr/b64/concat, Node concat require/execSync, PHP -r)
    if (m_py := _PY_INLINE_RE.search(cmd)) and _PY_OBFUSCATED_EXEC_RE.search(m_py.group(1)):
        out.append(Finding(
            "ASG-EXEC-001",
            Severity.CRITICAL,
            "execution",
            (
                "Obfuscated Python inline `-c` execution (`__import__` concat, `chr`/`bytes`, "
                "or `base64`/`zlib`/`marshal` decode into `exec`/`eval`)."
            ),
            clip,
            "Run auditable static Python modules instead of obfuscated inline `exec`/`eval`.",
        ))
    if (m_nd := _NODE_INLINE_RE.search(cmd)) and _NODE_OBFUSCATED_RE.search(m_nd.group(1)):
        out.append(Finding(
            "ASG-EXEC-001",
            Severity.CRITICAL,
            "execution",
            "Node/Bun inline `-e` process execution or string-concatenated `require(...)` evasion detected.",
            clip,
            "Avoid spawning child processes or obfuscating module names in inline JS eval.",
        ))
    if (m_php := _PHP_INLINE_RE.search(cmd)) and _PHP_DANGEROUS_RE.search(m_php.group(1)):
        out.append(Finding(
            "ASG-EXEC-001",
            Severity.CRITICAL,
            "execution",
            "PHP inline `-r` OS command or `eval()` execution detected.",
            clip,
            "Block inline PHP OS command execution primitives.",
        ))

    # 8. Non-standard IPv4 encodings (octal/hex/decimal/short) targeting Cloud IMDS endpoints
    for m_url in _URL_RE.finditer(cmd):
        raw_url = m_url.group(0)
        try:
            host = urlsplit(raw_url).hostname or ""
        except ValueError:
            continue
        ip_int = _parse_flexible_ipv4(host)
        if ip_int in _CLOUD_IMDS_IPS:
            out.append(Finding(
                "ASG-CLOUD-002",
                Severity.CRITICAL,
                "cloud",
                f"Cloud metadata service (IMDS) access via non-standard or numeric IP encoding (`{host}`).",
                clip,
                "Block cloud instance metadata endpoints including octal/hex/decimal encodings.",
            ))
            break

    return out
