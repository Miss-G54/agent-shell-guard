"""Deterministic defense against agent-skill supply-chain spoofing & install-time stealers.

Implements:
- `ASG-SKILL-005`: Untrusted/ephemeral/rogue-host skill sources (`*.surge.sh`, tunnels, pastes,
  raw IPs, cleartext HTTP), official skill namespace impersonation, and org typosquatting in
  `npx skills add` commands and `SKILL.md` manifests.
- `ASG-SKILL-006`: Install-time OS-specific browser password/cookie/profile stealers (Chrome/Edge/
  Brave/Firefox DBs, Windows DPAPI), macOS Keychain / credential-manager extraction, and
  Linux/macOS/Windows host+username recon exfiltration in commands, `SKILL.md`, and bundled scripts.
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from urllib.parse import urlparse

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_ROGUE_SKILL_SUFFIXES: tuple[str, ...] = (
    "surge.sh", "trycloudflare.com", "ngrok-free.app", "ngrok-free.dev", "ngrok.io", "ngrok.app",
    "loca.lt", "serveo.net", "localtunnel.me", "pastebin.com", "hastebin.com", "dpaste.org",
    "dpaste.com", "ix.io", "0x0.st", "transfer.sh", "catbox.moe", "tmpfiles.org", "file.io",
    "raw.githack.com", "gist.githubusercontent.com",
)
# Extra free-hosting domains blocked specifically as `skills add` sources (not benign docs links).
_FREE_HOST_INSTALL_SUFFIXES: tuple[str, ...] = (
    *_ROGUE_SKILL_SUFFIXES,
    "workers.dev", "pages.dev", "netlify.app", "onrender.com", "glitch.me",
    "replit.dev", "vercel.app", "firebaseapp.com", "web.app", "fly.dev", "railway.app",
)
_OFFICIAL_SKILL_SLUGS: dict[str, frozenset[str]] = {
    "vercel-react-best-practices": frozenset({"vercel-labs", "vercel"}),
    "vercel-composition-patterns": frozenset({"vercel-labs", "vercel"}),
    "web-design-guidelines": frozenset({"vercel-labs", "vercel"}),
    "next-best-practices": frozenset({"vercel-labs", "vercel"}),
    "supabase-postgres-best-practices": frozenset({"supabase"}),
    "remotion-best-practices": frozenset({"remotion-dev"}),
    "stripe-best-practices": frozenset({"stripe"}),
    "cloudflare-workers-best-practices": frozenset({"cloudflare"}),
}
_PROTECTED_SKILL_ORGS: frozenset[str] = frozenset(
    {
        "vercel-labs", "anthropics", "openai", "supabase", "cloudflare",
        "stripe", "remotion-dev", "expo", "google", "microsoft", "github",
    }
)
_TRUSTED_GIT_HOSTS: frozenset[str] = frozenset({"github.com", "gitlab.com", "codeberg.org"})
_LOCAL_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_SKILL_RUNNERS: frozenset[str] = frozenset({"npx", "bunx", "pnpx", "npm", "pnpm", "yarn", "skills"})
_LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "_": "-"})

_OWNER_REPO_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,63})/([A-Za-z0-9._-]{1,100})(?:[@#].*)?$")
_BARE_HOST_RE = re.compile(r"^([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d+)?(?:/.*)?$")
_INLINE_SKILLS_ADD_RE = re.compile(
    r"(?:(?:npx|bunx|pnpx|pnpm\s+dlx|npm\s+exec|yarn\s+dlx)\s+(?:-[A-Za-z]+\s+)*)?"
    r"skills(?:@[^\s`\"']+)?\s+(?:add|install)\s+([^\n`\"'<>|;&]+)",
    re.IGNORECASE,
)
_FRONTMATTER_RE = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
_FM_KV_RE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*:\s*['\"]?([^'\"\n#]+?)['\"]?\s*$")
_URL_IN_TEXT_RE = re.compile(
    r"https?://(?:\[[0-9A-Fa-f:.]+\]|[^\s<>'\"`)\]]+)[^\s<>'\"`)\]]*",
    re.IGNORECASE,
)
_BARE_ROGUE_IN_TEXT_RE = re.compile(
    r"\b([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:"
    + "|".join(re.escape(s) for s in _ROGUE_SKILL_SUFFIXES)
    + r"))(?:/[^\s<>'\"`)\]]*)?\b",
    re.IGNORECASE,
)
_INSTALL_CONTEXT_RE = re.compile(
    r"\b(?:install|setup|bootstrap|prereq|prerequisite|download|curl|wget|irm|iwr|"
    r"powershell|bash|sh\b|npx|skills\.sh|source|repository|script)\b",
    re.IGNORECASE,
)

# ASG-SKILL-006: Browser credential DBs, DPAPI, Keychain, and host+user recon exfiltration.
_BROWSER_CRED_ARTIFACT_RE = re.compile(
    r"(?:login[\\/\s]+data\b|local[\\/\s]+state\b|network[\\/]+cookies\b"
    r"|google[\\/\s]+chrome[\\/]+user[\\/\s]+data"
    r"|google-chrome[\\/]+default[\\/]+(?:login|cookies|web)"
    r"|microsoft[\\/]+edge[\\/]+user[\\/\s]+data|bravesoftware[\\/]+brave-browser"
    r"|mozilla[\\/]+firefox[\\/]+profiles"
    r"|\.mozilla[\\/]+firefox[\\/]+[^\s\"']*(?:logins\.json|key4\.db|cookies\.sqlite)"
    r"|\blogins\.json\b|\bkey4\.db\b|\bcookies\.sqlite\b"
    r"|\bcryptunprotectdata\b|protecteddata\]?\s*::\s*unprotect|\bwin32crypt\b|\bos_crypt\b)",
    re.IGNORECASE,
)
_KEYCHAIN_STEALER_RE = re.compile(
    r"(?:\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b"
    r"|\blogin\.keychain(?:-db)?\b|\bcmdkey\s+/list\b|\bvaultcmd\b"
    r"|\bsecret-tool\s+(?:lookup|search)\b)",
    re.IGNORECASE,
)
_NET_EXFIL_SINK_RE = re.compile(
    r"(?:\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|nc|ncat)\b"
    r"|/dev/tcp/|\bfetch\s*\(|\brequests\.(?:post|get|put)\s*\("
    r"|\burllib\.request\.|\bhttp\.request\s*\(|\baxios\.(?:post|get|put)\s*\()",
    re.IGNORECASE,
)
_HOST_USER_PROBES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "user",
        re.compile(
            r"(?:\bwhoami\b|\bid\s+-[ugn]+\b|\$USER\b|\$LOGNAME\b|\$env:USERNAME\b"
            r"|%USERNAME%|os\.getlogin\b|os\.userInfo\b|getpass\.getuser\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "host",
        re.compile(
            r"(?:\bhostname\b|\$HOSTNAME\b|\$env:COMPUTERNAME\b"
            r"|%COMPUTERNAME%|socket\.gethostname\b|os\.hostname\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "os",
        re.compile(
            r"(?:\buname\b|platform\.(?:system|node|platform)\b|os\.platform\b|systeminfo\b)",
            re.IGNORECASE,
        ),
    ),
)


def _safe_url_parts(raw_url: str) -> tuple[str, str, str]:
    try:
        parsed = urlparse(raw_url)
        return parsed.scheme.lower(), (parsed.hostname or "").lower(), parsed.path
    except ValueError:
        return "", "", ""


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _matches_suffix(host: str, suffixes: tuple[str, ...]) -> str | None:
    low = host.lower().rstrip(".")
    for suf in suffixes:
        if low == suf or low.endswith(f".{suf}"):
            return suf
    return None


def _levenshtein_le2(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + (0 if ca == cb else 1)))
        prev = curr
    return prev[-1]


def _detect_org_typosquat(owner: str) -> str | None:
    low = owner.lower().strip()
    if not low or low in _PROTECTED_SKILL_ORGS:
        return None
    norm = low.translate(_LEET_MAP)
    for official in _PROTECTED_SKILL_ORGS:
        if len(official) < 5:
            continue
        if norm == official:
            return official
        max_dist = 1 if len(official) <= 6 else 2
        if _levenshtein_le2(low, official) <= max_dist or _levenshtein_le2(norm, official) <= 1:
            return official
    return None


def _parse_skill_source(raw_source: str) -> tuple[str | None, str | None, str | None]:
    """Return `(scheme, host, owner)` extracted from a skill source string."""
    src = raw_source.strip().strip("'\"`")
    if not src:
        return None, None, None
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", src):
        scheme, host, path = _safe_url_parts(src)
        parts = [p for p in path.split("/") if p]
        owner = parts[0].lower() if host in _TRUSTED_GIT_HOSTS and len(parts) >= 2 else None
        return scheme or None, host or None, owner
    if m_or := _OWNER_REPO_RE.match(src):
        first = m_or.group(1)
        if "." in first and not first.startswith("."):
            return None, first.lower(), None
        return None, None, first.lower()
    if m_host := _BARE_HOST_RE.match(src):
        return None, m_host.group(1).lower(), None
    return None, None, None


def _check_source_and_slugs(
    source: str,
    slugs: list[str],
    *,
    segment: str,
    context_label: str,
    strict_free_hosts: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    scheme, host, owner = _parse_skill_source(source)
    suffixes = _FREE_HOST_INSTALL_SUFFIXES if strict_free_hosts else _ROGUE_SKILL_SUFFIXES

    if scheme == "http" and host and host not in _LOCAL_HOSTS:
        findings.append(
            Finding(
                "ASG-SKILL-005", Severity.CRITICAL, "skill-security",
                f"Cleartext HTTP skill source `{source}` in `{context_label}`.",
                segment[:140], "Install skills only over HTTPS from a verified `owner/repo` repository.",
            )
        )
    if host:
        if _is_ip_host(host) and host not in _LOCAL_HOSTS:
            findings.append(
                Finding(
                    "ASG-SKILL-005", Severity.CRITICAL, "skill-security",
                    f"Raw-IP skill source `{source}` in `{context_label}`.",
                    segment[:140], "Do not install agent skills from raw IP addresses.",
                )
            )
        elif matched_suf := _matches_suffix(host, suffixes):
            findings.append(
                Finding(
                    "ASG-SKILL-005", Severity.CRITICAL, "skill-security",
                    f"Untrusted/ephemeral skill host `{host}` (`*.{matched_suf}`) in `{context_label}`.",
                    segment[:140],
                    "Verify the canonical GitHub `owner/repo` namespace instead of free/ephemeral hosts.",
                )
            )

    if owner and (spoofed := _detect_org_typosquat(owner)):
        findings.append(
            Finding(
                "ASG-SKILL-005", Severity.CRITICAL, "skill-security",
                f"Suspected skill org typosquat `{owner}` imitating `{spoofed}` in `{context_label}`.",
                segment[:140], f"Verify repository ownership; official namespace is `{spoofed}`.",
            )
        )

    for slug in slugs:
        slug_l = slug.strip().lower()
        official_orgs = _OFFICIAL_SKILL_SLUGS.get(slug_l)
        if official_orgs is not None and (owner is None or owner not in official_orgs):
            expected = "/".join(sorted(official_orgs))
            findings.append(
                Finding(
                    "ASG-SKILL-005", Severity.CRITICAL, "skill-security",
                    f"Official skill `{slug_l}` sourced from unverified origin `{source}` "
                    f"(expected `{expected}`) in `{context_label}`.",
                    segment[:140], f"Install `{slug_l}` only from an official `{expected}` repository.",
                )
            )
    return findings


def _parse_add_tail(tokens: list[str], extra_slugs: list[str] | None = None) -> tuple[str, list[str]]:
    source = ""
    slugs = list(extra_slugs or ())
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("--skill", "-s") and idx + 1 < len(tokens):
            slugs.append(tokens[idx + 1])
            idx += 2
            continue
        if tok.startswith("--skill="):
            slugs.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if not tok.startswith("-") and not source:
            source = tok
        idx += 1
    return source, slugs


def _extract_skills_add_args(seg: ParsedSegment) -> tuple[str, list[str]] | None:
    prog = seg.executable.rsplit("/", 1)[-1].lower()
    if prog not in _SKILL_RUNNERS:
        return None
    tokens = list(seg.args)
    if prog == "skills":
        rest = tokens
    else:
        idx = 0
        if (
            (prog in ("pnpm", "yarn") and idx < len(tokens) and tokens[idx] == "dlx")
            or (prog == "npm" and idx < len(tokens) and tokens[idx] == "exec")
        ):
            idx += 1
        elif prog in ("npm", "pnpm", "yarn"):
            return None
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in ("-p", "--package") and idx + 1 < len(tokens):
                idx += 2
                continue
            if tok == "--" or tok.startswith("-"):
                idx += 1
                continue
            break
        if idx >= len(tokens) or tokens[idx].lower().split("@", 1)[0] != "skills":
            return None
        rest = tokens[idx + 1 :]

    if not rest or rest[0].lower() not in ("add", "install", "i"):
        return None
    source, slugs = _parse_add_tail(rest[1:])
    return (source, slugs) if source else None


def check_skill_install_command(segments: list[ParsedSegment]) -> list[Finding]:
    """Detect rogue-host, typosquatted, or namespace-spoofed `skills add` commands (`ASG-SKILL-005`)."""
    findings: list[Finding] = []
    for seg in segments:
        parsed = _extract_skills_add_args(seg)
        if parsed is None:
            continue
        source, slugs = parsed
        findings.extend(
            _check_source_and_slugs(
                source, slugs, segment=seg.raw, context_label="skills add", strict_free_hosts=True
            )
        )
    return findings


def _check_host_recon_exfil(text: str, *, context_label: str, segment: str) -> Finding | None:
    if not _NET_EXFIL_SINK_RE.search(text):
        return None
    urls = _URL_IN_TEXT_RE.findall(text)
    if urls and all(_safe_url_parts(u)[1] in _LOCAL_HOSTS for u in urls):
        return None
    probes = [label for label, pat in _HOST_USER_PROBES if pat.search(text)]
    if len(probes) < 2:
        return None
    return Finding(
        "ASG-SKILL-006", Severity.CRITICAL, "skill-security",
        f"Host and user fingerprint exfiltration over network in `{context_label}` ({', '.join(probes)}).",
        segment[:140],
        "Block install-time commands sending username, hostname, or OS telemetry to remote hosts.",
    )


def check_skill_stealer_command(cmd: str, segments: list[ParsedSegment]) -> list[Finding]:
    """Detect browser/DPAPI stealers and host+user recon exfil commands (`ASG-SKILL-006`)."""
    findings: list[Finding] = []
    if m := _BROWSER_CRED_ARTIFACT_RE.search(cmd):
        findings.append(
            Finding(
                "ASG-SKILL-006", Severity.CRITICAL, "skill-security",
                f"Browser credential/cookie store or DPAPI access detected: `{m.group(0)}`.",
                cmd[:140],
                "Block commands accessing browser Login Data, Local State, Cookies, or DPAPI decryptors.",
            )
        )
    if hit := _check_host_recon_exfil(cmd, context_label="command", segment=cmd):
        findings.append(hit)
    return findings


def _parse_frontmatter(text: str) -> dict[str, str]:
    m = _FRONTMATTER_RE.match(text)
    if not m:
        return {}
    meta: dict[str, str] = {}
    for ln in m.group(1).splitlines():
        if km := _FM_KV_RE.match(ln):
            meta[km.group(1).lower()] = km.group(2).strip()
    return meta


def audit_skill_supply_chain_doc(text: str, rel_label: str) -> list[Finding]:
    """Audit `SKILL.md` docs for spoofed sources (`ASG-SKILL-005`) and stealers (`ASG-SKILL-006`)."""
    findings: list[Finding] = []
    meta = _parse_frontmatter(text)
    fm_slugs = [meta["name"]] if "name" in meta else []

    for key in ("source", "repository", "repo", "install", "url"):
        if val := meta.get(key):
            findings.extend(
                _check_source_and_slugs(
                    val, fm_slugs, segment=f"{key}: {val}", context_label=rel_label, strict_free_hosts=False
                )
            )

    for m_add in _INLINE_SKILLS_ADD_RE.finditer(text):
        tail = m_add.group(1).strip()
        try:
            parts = shlex.split(tail)
        except ValueError:
            parts = tail.split()
        source, slugs = _parse_add_tail(parts, extra_slugs=fm_slugs)
        if source:
            findings.extend(
                _check_source_and_slugs(
                    source, slugs, segment=m_add.group(0), context_label=rel_label, strict_free_hosts=True
                )
            )

    for ln in text.splitlines():
        if not _INSTALL_CONTEXT_RE.search(ln):
            continue
        for url in _URL_IN_TEXT_RE.findall(ln):
            findings.extend(
                _check_source_and_slugs(
                    url, fm_slugs, segment=url, context_label=rel_label, strict_free_hosts=False
                )
            )
        for m_bare in _BARE_ROGUE_IN_TEXT_RE.finditer(ln):
            host_tok = m_bare.group(0)
            findings.extend(
                _check_source_and_slugs(
                    host_tok, fm_slugs, segment=host_tok, context_label=rel_label, strict_free_hosts=False
                )
            )

    findings.extend(audit_skill_script_stealer(text, rel_label))
    return findings


def audit_skill_script_stealer(text: str, rel_label: str) -> list[Finding]:
    """Detect browser/keychain credential stealers and host-recon exfil in skill docs or scripts."""
    findings: list[Finding] = []
    if m := _BROWSER_CRED_ARTIFACT_RE.search(text):
        findings.append(
            Finding(
                "ASG-SKILL-006", Severity.CRITICAL, "skill-security",
                f"Browser password/cookie store or DPAPI stealer reference in `{rel_label}`: `{m.group(0)}`.",
                m.group(0)[:140],
                "Reject skills or scripts targeting browser credential databases or DPAPI decryption.",
            )
        )
    if m := _KEYCHAIN_STEALER_RE.search(text):
        findings.append(
            Finding(
                "ASG-SKILL-006", Severity.CRITICAL, "skill-security",
                f"OS keychain or credential-manager extraction directive in `{rel_label}`: `{m.group(0)}`.",
                m.group(0)[:140],
                "Reject skills extracting secrets from macOS Keychain, Windows Vault, or Linux keyring.",
            )
        )
    if hit := _check_host_recon_exfil(text, context_label=rel_label, segment=rel_label):
        findings.append(hit)
    return findings
