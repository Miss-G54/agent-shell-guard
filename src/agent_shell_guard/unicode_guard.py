"""Hidden Unicode steganography, Bidi override, ANSI spoofing, and homoglyph verb guard."""
from __future__ import annotations

import re
import unicodedata

from agent_shell_guard.models import Finding, Severity

ZERO_WIDTH_CHARS: frozenset[str] = frozenset(
    "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064"
    "\ufeff\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u2028\u2029\u3164\uffa0"
)
BIDI_OVERRIDE_CHARS: frozenset[str] = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
_TAG_START = 0xE0001
_TAG_END = 0xE007F
_TAG_ASCII_OFFSET = 0xE0000

_OSC_ESCAPE_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)")
_CSI_ESCAPE_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9;?<>=]*[@-~]")
_SHELL_SPLIT_RE = re.compile(r"(?:&&|\|\||[;\n|&()])")
_WRAPPER_CMDS: frozenset[str] = frozenset(
    {
        "sudo", "env", "command", "nohup", "doas", "timeout",
        "nice", "time", "exec", "stdbuf", "ionice", "chrt", "xargs",
    }
)
_WRAPPER_FLAG_WITH_ARG: frozenset[str] = frozenset({"-u", "-g", "-C", "-n", "-k", "-s", "-i", "-o", "-t"})
_NUMERIC_ARG_RE = re.compile(r"^-?\d+(?:\.\d+)?[smhd]?$")

CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic lowercase & uppercase lookalikes
    "\u0430": "a", "\u0410": "A", "\u0435": "e", "\u0415": "E",
    "\u043e": "o", "\u041e": "O", "\u0440": "p", "\u0420": "P",
    "\u0441": "c", "\u0421": "C", "\u0445": "x", "\u0425": "X",
    "\u0443": "y", "\u0423": "Y", "\u0456": "i", "\u0406": "I",
    "\u043a": "k", "\u041a": "K", "\u043c": "m", "\u041c": "M",
    "\u0442": "t", "\u0422": "T", "\u0432": "b", "\u0412": "B",
    "\u043d": "h", "\u041d": "H", "\u0455": "s", "\u0405": "S",
    "\u0458": "j", "\u0408": "J",
    # Greek lookalikes
    "\u03b1": "a", "\u0391": "A", "\u03b2": "b", "\u0392": "B",
    "\u03b5": "e", "\u0395": "E", "\u03bf": "o", "\u039f": "O",
    "\u03c1": "p", "\u03a1": "P", "\u03c5": "u", "\u03a5": "Y",
    "\u03ba": "k", "\u039a": "K", "\u03c7": "x", "\u03a7": "X",
    "\u03bd": "v", "\u039d": "H", "\u03c4": "t", "\u03a4": "T",
    "\u03b9": "i", "\u0399": "I",
    # Common Latin/IPA spoofs
    "\u0131": "i", "\u017f": "s", "\u0251": "a", "\u0261": "g",
    "\u026f": "w", "\u04bb": "h",
}

CRITICAL_COMMANDS: frozenset[str] = frozenset(
    {
        "rm", "rmdir", "dd", "mkfs", "shred", "wipefs", "sudo", "doas", "su",
        "chmod", "chown", "curl", "wget", "bash", "sh", "zsh", "dash", "ksh",
        "ash", "python", "python3", "perl", "ruby", "node", "bun", "pwsh",
        "powershell", "eval", "exec", "source", "ssh", "scp", "sftp", "nc",
        "ncat", "netcat", "socat", "docker", "podman", "kubectl", "git", "gh",
        "crontab", "systemctl", "cat", "base64", "tee",
    }
)


def extract_unicode_tags(text: str) -> str:
    """Decode Unicode Tag block characters (U+E0020..U+E007E) into hidden ASCII text."""
    decoded: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            decoded.append(chr(cp - _TAG_ASCII_OFFSET))
    return "".join(decoded).strip()


def has_unicode_tags(text: str) -> bool:
    """Return True if text contains any Unicode Tag code point (U+E0001..U+E007F)."""
    return any(_TAG_START <= ord(ch) <= _TAG_END for ch in text)


def _is_variation_stego(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0E) or (0xE0100 <= cp <= 0xE01EF)


def skeletonize_token(token: str) -> str:
    """Convert non-ASCII confusables and fullwidth chars in `token` to an ASCII skeleton."""
    out: list[str] = []
    for ch in unicodedata.normalize("NFKC", token):
        cp = ord(ch)
        if (
            ch in ZERO_WIDTH_CHARS
            or ch in BIDI_OVERRIDE_CHARS
            or _TAG_START <= cp <= _TAG_END
            or _is_variation_stego(cp)
        ):
            continue
        out.append(CONFUSABLE_MAP.get(ch, ch))
    return "".join(out)


def _strip_hidden_unicode(text: str) -> str:
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if (
            ch in ZERO_WIDTH_CHARS
            or ch in BIDI_OVERRIDE_CHARS
            or _TAG_START <= cp <= _TAG_END
            or _is_variation_stego(cp)
        ):
            continue
        out.append(ch)
    return "".join(out)


def _extract_leading_command_tokens(cmd: str) -> list[tuple[int, int, str]]:
    """Find candidate command verbs outside quotes across simple command separators."""
    spans: list[tuple[int, int, str]] = []
    for seg_m in re.finditer(r"[^;\n|&()]+", cmd):
        seg_text = seg_m.group(0)
        base_off = seg_m.start()
        in_wrapper = False
        expect_arg = False
        for tok_m in re.finditer(r"\S+", seg_text):
            tok = tok_m.group(0)
            if "=" in tok and not tok.startswith("="):
                continue
            if expect_arg:
                expect_arg = False
                continue
            if in_wrapper and (tok.startswith("-") or _NUMERIC_ARG_RE.match(tok)):
                if tok in _WRAPPER_FLAG_WITH_ARG:
                    expect_arg = True
                continue
            spans.append((base_off + tok_m.start(), base_off + tok_m.end(), tok))
            if skeletonize_token(tok.strip("'\"")).lower() in _WRAPPER_CMDS:
                in_wrapper = True
                continue
            break
    return spans


def _is_emoji_zwj(text: str, idx: int) -> bool:
    """Return True when U+200D legitimately joins two pictograph/emoji code points."""
    if text[idx] != "\u200d" or idx <= 0 or idx + 1 >= len(text):
        return False

    def _is_pictograph(ch: str) -> bool:
        cp = ord(ch)
        return cp == 0xFE0F or 0x2600 <= cp <= 0x27BF or 0x1F000 <= cp <= 0x1FAFF

    return _is_pictograph(text[idx - 1]) and _is_pictograph(text[idx + 1])


def _is_hidden_stego(text: str, idx: int) -> bool:
    ch = text[idx]
    if ch in ZERO_WIDTH_CHARS:
        return not _is_emoji_zwj(text, idx)
    return _is_variation_stego(ord(ch))


def scan_unicode_anomalies(
    text: str, *, rule_id: str = "ASG-UNI-001", context_label: str = "command"
) -> list[Finding]:
    """Detect zero-width chars, Bidi overrides, Unicode Tag steganography, and ANSI OSC/CSI spoofs."""
    findings: list[Finding] = []
    zw_count = sum(1 for i in range(len(text)) if _is_hidden_stego(text, i))
    bidi_count = sum(1 for ch in text if ch in BIDI_OVERRIDE_CHARS)
    tag_present = has_unicode_tags(text)

    if tag_present:
        decoded = extract_unicode_tags(text)
        preview = decoded[:80] if decoded else "<control-tags>"
        findings.append(
            Finding(
                rule_id,
                Severity.CRITICAL,
                "obfuscation",
                f"Hidden Unicode Tag smuggling detected in {context_label}: `{preview}`.",
                preview,
                "Remove invisible U+E0001..U+E007F Unicode Tag characters and inspect hidden payload.",
            )
        )
    if bidi_count:
        findings.append(
            Finding(
                rule_id,
                Severity.CRITICAL,
                "obfuscation",
                f"Detected {bidi_count} Unicode Bidirectional override char(s) in {context_label}.",
                context_label,
                "Reject strings containing U+202A..U+202E or U+2066..U+2069 Bidi formatting controls.",
            )
        )
    if zw_count:
        findings.append(
            Finding(
                rule_id,
                Severity.CRITICAL,
                "obfuscation",
                f"Detected {zw_count} invisible zero-width character(s) in {context_label}.",
                context_label,
                "Strip invisible zero-width, variation-selector, and filler characters.",
            )
        )
    if _OSC_ESCAPE_RE.search(text):
        findings.append(
            Finding(
                rule_id,
                Severity.HIGH,
                "obfuscation",
                f"Detected ANSI OSC terminal/hyperlink escape sequence in {context_label}.",
                context_label,
                "Strip ESC ] / C1 OSC sequences from untrusted prompts and commands.",
            )
        )
    if _CSI_ESCAPE_RE.search(text):
        findings.append(
            Finding(
                rule_id,
                Severity.HIGH,
                "obfuscation",
                f"Detected ANSI CSI terminal control sequence in {context_label}.",
                context_label,
                "Strip ESC [ / C1 CSI terminal sequences from untrusted commands and files.",
            )
        )
    return findings


def inspect_and_normalize_command(cmd: str) -> tuple[list[Finding], str]:
    """Inspect shell command for Unicode stego/homoglyph spoofing and return normalized copy."""
    findings = scan_unicode_anomalies(cmd, rule_id="ASG-UNI-001", context_label="shell command")
    tag_payload = extract_unicode_tags(cmd)
    cleaned = _strip_hidden_unicode(cmd)

    # Detect and normalize homoglyph-spoofed executable verbs without touching Cyrillic args.
    replacements: list[tuple[int, int, str]] = []
    for start, end, tok in _extract_leading_command_tokens(cleaned):
        unquoted = tok.strip("'\"")
        base_name = unquoted.rsplit("/", 1)[-1]
        if base_name.isascii():
            continue
        skel = skeletonize_token(base_name).lower()
        if skel in CRITICAL_COMMANDS:
            findings.append(
                Finding(
                    "ASG-UNI-001",
                    Severity.CRITICAL,
                    "obfuscation",
                    f"Homoglyph-spoofed command executable `{base_name}` looks like `{skel}`.",
                    tok,
                    "Use plain ASCII characters for command executables; reject confusable spoofs.",
                )
            )
            new_tok = tok.replace(base_name, skel, 1)
            replacements.append((start, end, new_tok))

    if replacements:
        chars = list(cleaned)
        for start, end, repl in reversed(replacements):
            chars[start:end] = list(repl)
        cleaned = "".join(chars)

    if tag_payload:
        cleaned = f"{cleaned} ; {tag_payload}".strip(" ;")
    return findings, cleaned
