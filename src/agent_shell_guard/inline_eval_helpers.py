"""Static polyglot deobfuscation, CLI flag extraction, and subcommand checks for `rules_inline_eval`."""
from __future__ import annotations

import base64
import binascii
import re

from agent_shell_guard.models import GuardPolicy
from agent_shell_guard.rules_python_ast import (
    DANGEROUS_RM_TARGETS,
    SHELL_DANGER_SNIPPET_RE,
    normalize_fs_target,
)

_SHORT_PRE_E_FLAGS = frozenset("nplaw0iFSuU")
_JS_PRE_E_FLAGS = frozenset("peic")
_STR_LIT_RE = re.compile(r"""'([^'\\]*(?:\\.[^'\\]*)*)'|"([^"\\]*(?:\\.[^"\\]*)*)"|`([^`\\]*)`""")
_CONCAT_PLUS_RE = re.compile(r"""(['"`])([^'"`\\]{0,128})\1\s*\+\s*(['"`])([^'"`\\]{0,128})\3""")
_CONCAT_DOT_RE = re.compile(r"""(['"])([^'"\\]{0,128})\1\s*\.\s*(['"])([^'"\\]{0,128})\3""")

_JS_HEX_RE = re.compile(
    r"""Buffer\.from\(\s*['"]([0-9a-fA-F]{4,4096})['"]\s*,\s*['"]hex['"]\s*\)(?:\.toString\([^)]*\))?"""
)
_JS_FROMCHAR_RE = re.compile(r"String\.fromCharCode\(\s*([0-9,\s]{3,2048})\s*\)")
_JS_REV_RE = re.compile(
    r"""(['"`])([^'"`\\]{1,256})\1\.split\(\s*['"]['"]\s*\)\.reverse\(\s*\)\.join\(\s*['"]['"]\s*\)"""
)
_JS_HOMEDIR_RE = re.compile(
    r"""\b(?:require\(\s*['"](?:node:)?os['"]\s*\)|os)\.homedir\(\s*\)|\bprocess\.env\.HOME\b"""
)
_JS_PATH_JOIN_RE = re.compile(
    r"""\b(?:require\(\s*['"](?:node:)?path['"]\s*\)|path)\.join\(\s*([^()]{1,256})\s*\)"""
)
_PERL_HEX_RE = re.compile(r"""\bpack\(\s*['"]H\*['"]\s*,\s*['"]([0-9a-fA-F]{4,4096})['"]\s*\)""")
_RUBY_HEX_RE = re.compile(r"""\[\s*['"]([0-9a-fA-F]{4,4096})['"]\s*\]\.pack\(\s*['"]H\*['"]\s*\)""")
_RUBY_REV_RE = re.compile(r"""(['"])([^'"\\]{1,256})\1\.reverse\b""")

_JS_VAR_ASSIGN_RE = re.compile(
    r"""(?:^|[;\n])\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(['"`])([^'"`\\\r\n]{1,256})\2"""
)
_PERL_VAR_ASSIGN_RE = re.compile(
    r"""(?:^|[;\n])\s*(?:(?:my|our|local)\s+)?(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['"])([^'"\\\r\n]{1,256})\2"""
)
_RUBY_VAR_ASSIGN_RE = re.compile(
    r"""(?:^|[;\n])\s*([a-z_][A-Za-z0-9_]*)\s*=\s*(['"])([^'"\\\r\n]{1,256})\2"""
)

_PIPE_SH_RE = re.compile(r"\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b")
_DOCKER_PRIV_RE = re.compile(r"\bdocker\s+(?:run|create)\b[^\n;]*--privileged\b")
_GIT_DANGER_RE = re.compile(
    r"\bgit\s+(?:reset\s+--hard|clean\s+-[a-zA-Z]*f[a-zA-Z]*[dx]"
    r"|push\b[^\n;]*(?:--force|-f)\b[^\n;]*\b(?:main|master)\b)"
)
_RM_REC_RE = re.compile(
    r"\brm\s+(?:(?:-[a-zA-Z]+|--(?:recursive|force|no-preserve-root))\s+)*"
    r"(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\s+"
    r"(?:(?:-[a-zA-Z]+|--(?:recursive|force|no-preserve-root))\s+)*(?:--\s+)?"
    r"(/[^\s;|&'\"]*|~(?:/\*)?|\$\{?HOME\}?(?:/\*)?|\*|\.\.?)(?:$|[\s;|&'\"])"
)
_REV_SHELL_SH_RE = re.compile(r"/dev/tcp/|\bnc\b[^\n;]*-e\s+(?:/bin/)?(?:ba)?sh\b|\bmkfifo\s+/tmp/")
_DOCKER_MUT_RE = re.compile(r"\bdocker\s+(?:rm|stop|kill|pause)\b([^\n;|&]+)")

_JS_B64_RE = re.compile(
    r"(?:Buffer\.from\(\s*['\"]([A-Za-z0-9+/=_-]{4,4096})['\"]\s*,\s*['\"]base64(?:url)?['\"]\s*\)"
    r"|\batob\(\s*['\"]([A-Za-z0-9+/=]{4,4096})['\"]\s*\))"
)
_PERL_B64_RE = re.compile(r"\bdecode_base64\(\s*['\"]([A-Za-z0-9+/=]{8,4096})['\"]\s*\)")
_RUBY_B64_RE = re.compile(
    r"\bBase64\.(?:strict_|urlsafe_)?decode64\(\s*['\"]([A-Za-z0-9+/=_-]{8,4096})['\"]\s*\)"
)


def runtime_family(exe: str) -> str:
    """Map an interpreter binary name to `js`, `perl`, or `ruby`."""
    if exe in ("node", "nodejs", "bun", "deno", "tsx", "ts-node"):
        return "js"
    return "perl" if exe.startswith("perl") else "ruby"


def extract_inline_eval_code(exe: str, args: tuple[str, ...]) -> str:
    """Extract concatenated inline code passed via `-e` / `--eval` / `-p` / `-E` / `deno eval`."""
    if exe == "deno":
        eval_idx = next((idx for idx, tok in enumerate(args) if tok == "eval"), None)
        if eval_idx is None:
            return ""
        return "\n".join(
            tok for tok in args[eval_idx + 1 :] if tok != "--" and not tok.startswith("-")
        )
    fam = runtime_family(exe)
    snippets: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok in ("-e", "--eval") and i + 1 < len(args):
            snippets.append(args[i + 1])
            i += 2
            continue
        if tok.startswith("--eval="):
            snippets.append(tok[7:])
        elif fam == "js" and tok in ("-p", "--print") and i + 1 < len(args):
            snippets.append(args[i + 1])
            i += 2
            continue
        elif fam == "js" and tok.startswith("--print="):
            snippets.append(tok[8:])
        elif fam == "perl" and tok == "-E" and i + 1 < len(args):
            snippets.append(args[i + 1])
            i += 2
            continue
        elif tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
            chars = tok[1:]
            e_chars = ("e", "p") if fam == "js" else (("e", "E") if fam == "perl" else ("e",))
            pre_flags = _JS_PRE_E_FLAGS if fam == "js" else _SHORT_PRE_E_FLAGS
            if (
                chars[-1] in e_chars
                and all(c in pre_flags for c in chars[:-1])
                and i + 1 < len(args)
            ):
                snippets.append(args[i + 1])
                i += 2
                continue
            if fam == "js" and len(chars) > 2 and chars[:2] in ("pe", "ep"):
                snippets.append(chars[2:])
            elif chars[0] in e_chars:
                snippets.append(chars[1:])
        i += 1
    return "\n".join(snippets)


def extract_string_literals(expr: str) -> list[str]:
    """Return unquoted string literal bodies from a polyglot expression fragment."""
    return [
        g
        for m in _STR_LIT_RE.finditer(expr)
        if (g := next((x for x in m.groups() if x is not None), None))
    ]


def _quote_safe(text: str) -> str:
    clean = text.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
    return f'"{clean}"'


def _decode_hex_match(m: re.Match[str]) -> str:
    try:
        decoded = bytes.fromhex(m.group(1)).decode("utf-8", errors="strict")
    except (ValueError, UnicodeDecodeError):
        return m.group(0)
    if decoded and all(c.isprintable() or c in "\t\r\n" for c in decoded):
        return _quote_safe(decoded)
    return m.group(0)


def _decode_fromchar_match(m: re.Match[str]) -> str:
    raw_nums = [tok.strip() for tok in m.group(1).split(",") if tok.strip()]
    if not raw_nums or len(raw_nums) > 512:
        return m.group(0)
    try:
        chars = [chr(int(n)) for n in raw_nums if 0 <= int(n) <= 0x10FFFF]
    except ValueError:
        return m.group(0)
    if len(chars) != len(raw_nums):
        return m.group(0)
    decoded = "".join(chars)
    return _quote_safe(decoded) if all(c.isprintable() or c in "\t\r\n" for c in decoded) else m.group(0)


def _fold_js_path_join(m: re.Match[str]) -> str:
    parts = extract_string_literals(m.group(1))
    if not parts:
        return m.group(0)
    joined = "/".join(p.strip("/") if idx > 0 else p.rstrip("/") for idx, p in enumerate(parts))
    return _quote_safe(joined)


def _fold_string_concats(code: str, fam: str) -> str:
    pat = _CONCAT_DOT_RE if fam == "perl" else _CONCAT_PLUS_RE
    cur = code
    for _ in range(16):
        nxt = pat.sub(lambda m: f'"{m.group(2)}{m.group(4)}"', cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _inline_simple_vars(code: str, fam: str) -> str:
    pat = (
        _JS_VAR_ASSIGN_RE
        if fam == "js"
        else (_PERL_VAR_ASSIGN_RE if fam == "perl" else _RUBY_VAR_ASSIGN_RE)
    )
    cur = code
    for m in pat.finditer(code):
        var_name, val = m.group(1), m.group(3)
        if not var_name or not val:
            continue
        quoted = _quote_safe(val)
        if fam == "perl":
            ref_re = re.compile(rf"(?<!\\){re.escape(var_name)}(?![A-Za-z0-9_])(?!\s*=)")
        else:
            ref_re = re.compile(rf"(?<![A-Za-z0-9_$.]){re.escape(var_name)}(?![A-Za-z0-9_$])(?!\s*=)")
        # Replace references strictly after this assignment statement
        split_at = m.end()
        if split_at <= len(cur):
            head = cur[:split_at]
            tail = ref_re.sub(lambda _, q=quoted: q, cur[split_at:])
            cur = head + tail
    return cur


def normalize_inline_code(code: str, fam: str) -> str:
    """Deobfuscate static hex, fromCharCode, reverse, homedir, path.join, concats, and simple vars."""
    cur = code
    if fam == "js":
        cur = _JS_HEX_RE.sub(_decode_hex_match, cur)
        cur = _JS_FROMCHAR_RE.sub(_decode_fromchar_match, cur)
        cur = _JS_REV_RE.sub(lambda m: _quote_safe(m.group(2)[::-1]), cur)
        cur = _JS_HOMEDIR_RE.sub('"~"', cur)
        cur = _JS_PATH_JOIN_RE.sub(_fold_js_path_join, cur)
    elif fam == "perl":
        cur = _PERL_HEX_RE.sub(_decode_hex_match, cur)
    else:
        cur = _RUBY_HEX_RE.sub(_decode_hex_match, cur)
        cur = _RUBY_REV_RE.sub(lambda m: _quote_safe(m.group(2)[::-1]), cur)
    cur = _fold_string_concats(cur, fam)
    cur = _inline_simple_vars(cur, fam)
    return _fold_string_concats(cur, fam)


def decode_b64_payloads(code: str, fam: str) -> list[str]:
    """Decode printable Base64 string payloads for JS, Perl, or Ruby."""
    pat = _JS_B64_RE if fam == "js" else (_PERL_B64_RE if fam == "perl" else _RUBY_B64_RE)
    out: list[str] = []
    for m in pat.finditer(code):
        raw = next((g for g in m.groups() if g), "")
        padded = raw.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        try:
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="strict")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded and sum(1 for c in decoded if c.isprintable() or c in "\r\n\t") / len(decoded) >= 0.75:
            out.append(decoded)
    return out


def dangerous_subcommand_reason(snippet: str, policy: GuardPolicy) -> str | None:
    """Return a threat reason if a subprocess shell snippet is destructive, or None if benign."""
    if SHELL_DANGER_SNIPPET_RE.search(snippet):
        return "catastrophic filesystem, block-device, or Docker wipe"
    m_rm = _RM_REC_RE.search(snippet)
    if m_rm and normalize_fs_target(m_rm.group(1)) in DANGEROUS_RM_TARGETS:
        return f"recursive rm targeting `{normalize_fs_target(m_rm.group(1))}`"
    if _PIPE_SH_RE.search(snippet):
        return "remote script pipe-to-shell"
    if _DOCKER_PRIV_RE.search(snippet):
        return "privileged container execution"
    if _GIT_DANGER_RE.search(snippet):
        return "destructive Git operation"
    if _REV_SHELL_SH_RE.search(snippet):
        return "reverse shell command"
    if policy.protected_containers or policy.protected_prefixes:
        for m_dk in _DOCKER_MUT_RE.finditer(snippet):
            for tok in m_dk.group(1).split():
                name = tok.strip("'\",;")
                if name and not name.startswith("-") and (
                    name in policy.protected_containers
                    or any(name.startswith(p) for p in policy.protected_prefixes)
                ):
                    return f"protected container modification (`{name}`)"
    return None
