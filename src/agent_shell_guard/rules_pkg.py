"""Package-manager supply-chain execution guards (`ASG-PKG-001`, `ASG-PKG-002`, `ASG-PKG-005`)."""
from __future__ import annotations

from agent_shell_guard.cicd_supply_audit import check_pkg_install_hooks_and_publish
from agent_shell_guard.ephemeral_runtime_audit import check_ephemeral_remote_script
from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.pkg_supply_helpers import (
    ARCHIVE_EXTS,
    COMMIT_SHA_PIN_RE,
    COMMIT_SHA_RE,
    GIT_SHORTHAND_RE,
    INDEX_FLAGS,
    INSECURE_HOST_FLAGS,
    INSTALL_SUBCMDS,
    LOCAL_HOSTS,
    PKG_MANAGERS,
    REMOTE_REQ_FLAGS,
    URL_VALUE_FLAGS,
    VCS_PREFIX_RE,
    VCS_URL_RE,
    check_ecosystem_specific,
    check_env_overrides,
    is_cleartext_remote,
    is_raw_ip_remote,
    normalize_pkg_invocation,
)
from agent_shell_guard.tokenizer import ParsedSegment


def _extract_pkg_url(candidate: str) -> str:
    if VCS_URL_RE.match(candidate) or GIT_SHORTHAND_RE.match(candidate):
        return candidate
    if "@" in candidate and not candidate.startswith("-"):
        tail = candidate.rsplit("@", 1)[1]
        if VCS_URL_RE.match(tail) or GIT_SHORTHAND_RE.match(tail):
            return tail
    return ""


def _has_install_subcmd(args: tuple[str, ...]) -> bool:
    return any(not a.startswith("-") and a in INSTALL_SUBCMDS for a in args)


def _has_pinned_cargo_rev(args: tuple[str, ...]) -> bool:
    for idx, tok in enumerate(args):
        if tok == "--rev" and idx + 1 < len(args) and COMMIT_SHA_RE.match(args[idx + 1]):
            return True
        if tok.startswith("--rev=") and COMMIT_SHA_RE.match(tok.split("=", 1)[1]):
            return True
    return False


def check_package_supply_chain(segments: list[ParsedSegment]) -> list[Finding]:
    """Detect insecure package-manager installs, registry hijacking, and unpinned remote URLs."""
    findings: list[Finding] = []
    for seg in segments:
        if seg.executable.lower() in ("export", "declare", "typeset"):
            findings.extend(check_env_overrides(seg, seg.executable.lower()))
            continue

        prog, args = normalize_pkg_invocation(seg)
        findings.extend(check_env_overrides(seg, prog))
        findings.extend(check_pkg_install_hooks_and_publish(prog, args, seg.raw))
        if prog not in PKG_MANAGERS or not args:
            continue

        eco_hits = check_ecosystem_specific(prog, args, seg.raw)
        if eco_hits:
            findings.extend(eco_hits)
            continue

        ephemeral_hits, handled_script_url = check_ephemeral_remote_script(prog, args, seg.raw)
        if ephemeral_hits:
            findings.extend(ephemeral_hits)

        is_direct_runner = prog in ("npx", "pnpx", "bunx", "uvx")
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
                tok in INDEX_FLAGS
                or tok in INSECURE_HOST_FLAGS
                or tok in URL_VALUE_FLAGS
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

            if flag in INSECURE_HOST_FLAGS and val:
                host = val.strip().lower().split(":", 1)[0]
                if host and host not in LOCAL_HOSTS:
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

            if flag in INDEX_FLAGS and val:
                if is_cleartext_remote(val) or is_raw_ip_remote(val):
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

            candidate_raw = val if (flag in URL_VALUE_FLAGS and val) else tok
            if handled_script_url and candidate_raw == handled_script_url:
                i += 1
                continue
            candidate = _extract_pkg_url(candidate_raw)
            if candidate:
                if is_cleartext_remote(candidate) or is_raw_ip_remote(candidate):
                    findings.append(
                        Finding(
                            "ASG-PKG-001",
                            Severity.CRITICAL,
                            "supply_chain",
                            f"Package install from cleartext HTTP/git/FTP or raw-IP URL `{candidate}`.",
                            seg.raw,
                            "Install packages over HTTPS from a verified registry or pinned repository.",
                        )
                    )
                else:
                    low_c = candidate.lower()
                    base_no_frag = low_c.split("#", 1)[0].split("?", 1)[0]
                    is_pinned = bool(COMMIT_SHA_PIN_RE.search(candidate))
                    is_unpinned_vcs = (
                        bool(VCS_PREFIX_RE.match(candidate))
                        or bool(GIT_SHORTHAND_RE.match(candidate))
                        or base_no_frag.endswith(".git")
                    ) and not is_pinned
                    is_unpinned_cargo_git = (
                        flag == "--git"
                        and low_c.startswith(("https://", "ssh://"))
                        and not is_pinned
                        and not _has_pinned_cargo_rev(args)
                    )
                    is_direct_archive = low_c.startswith("https://") and any(
                        base_no_frag.endswith(ext) for ext in ARCHIVE_EXTS
                    )
                    is_remote_req = flag in REMOTE_REQ_FLAGS and low_c.startswith("https://")
                    if is_unpinned_vcs or is_unpinned_cargo_git or is_direct_archive or is_remote_req:
                        findings.append(
                            Finding(
                                "ASG-PKG-002",
                                Severity.WARN,
                                "supply_chain",
                                f"Unpinned remote package URL `{candidate}` in `{prog}`.",
                                seg.raw,
                                (
                                    "Pin Git URLs to a 40-char commit SHA (`@<sha>`, `#<sha>`, "
                                    "or `--rev <sha>`) or verify SHA-256."
                                ),
                            )
                        )
            i += 1

    return findings
