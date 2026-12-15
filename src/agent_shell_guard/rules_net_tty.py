"""Network pipe-to-shell, secret exfiltration, credential vault, and headless TTY hang rules."""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.net_tty_helpers import (
    DNS_SINKS,
    EXEC_WRAPPERS,
    INTERACTIVE_BINS,
    NET_CLIENTS,
    NET_SINKS,
    PYTHON_BIN_RE,
    SECRET_ENV_VAR_RE,
    SECRET_PATH_RE,
    SUBSHELL_EXEC_BINS,
    emits_secret_env_var,
    extract_downloaded_targets,
    extract_rename_or_copy,
    extract_stdout_redirects,
    extract_tee_targets,
    has_remote_fetch,
    is_decoder_stage,
    is_env_source,
    is_gh_publish,
    is_pipe_network_sink,
    is_shell_interpreter,
    is_vault_read,
    norm_exec_candidate,
    reads_sensitive_target,
    segment_invokes_shell,
    split_pipe_chains,
    targets_only_localhost,
)
from agent_shell_guard.tokenizer import ParsedSegment


def _check_pipe_chains(segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    for chain in split_pipe_chains(segments):
        if len(chain) < 2:
            continue
        net_src = next((s for s in chain[:-1] if s.executable.lower() in NET_CLIENTS), None)
        shell_dst = next((s for s in chain[1:] if segment_invokes_shell(s)), None)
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
        dec_hit = next(
            ((i, d) for i, s in enumerate(chain[:-1]) if (d := is_decoder_stage(s))),
            None,
        )
        if dec_hit is not None:
            dec_idx, dec_name = dec_hit
            later_shell = next((s for s in chain[dec_idx + 1 :] if segment_invokes_shell(s)), None)
            if later_shell is not None:
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        (
                            f"Piping decoded `{dec_name}` output into `{later_shell.executable}` "
                            "executes obfuscated payloads."
                        ),
                        " | ".join(s.raw for s in chain),
                        "Decode to a file and inspect plain text before executing.",
                    )
                )
        env_src = next((s for s in chain[:-1] if is_env_source(s)), None)
        sink_dst = next((s for s in chain[1:] if is_pipe_network_sink(s)), None)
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
        sec_src = next((s for s in chain[:-1] if reads_sensitive_target(s)), None)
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
        var_src = next((s for s in chain[:-1] if emits_secret_env_var(s)), None)
        if (
            var_src is not None
            and sink_dst is not None
            and chain.index(var_src) < chain.index(sink_dst)
            and not targets_only_localhost(sink_dst)
        ):
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    (
                        f"Piping secret environment variable from `{var_src.executable}` into "
                        f"`{sink_dst.executable}` risks credential exfiltration."
                    ),
                    " | ".join(s.raw for s in chain),
                    "Never stream secret tokens or API keys to external network commands.",
                )
            )
    return findings


def _register_download(path: str, exact: set[str], names: set[str]) -> None:
    norm, bname = norm_exec_candidate(path)
    if norm:
        exact.add(norm)
    if bname and len(bname) >= 3:
        names.add(bname)


def _check_staged_fetch_exec(segments: list[ParsedSegment]) -> list[Finding]:
    """Detect staged download-then-execute chains including redirects, `| tee`, and renames."""
    findings: list[Finding] = []
    downloaded_exact: set[str] = set()
    downloaded_names: set[str] = set()
    pipe_from_remote = False
    for seg in segments:
        if seg.prev_sep == "|":
            if pipe_from_remote:
                for p in (*extract_tee_targets(seg), *extract_stdout_redirects(seg.raw)):
                    _register_download(p, downloaded_exact, downloaded_names)
            continue
        pipe_from_remote = has_remote_fetch(seg)
        dl_paths = extract_downloaded_targets(seg)
        if dl_paths:
            for p in dl_paths:
                _register_download(p, downloaded_exact, downloaded_names)
            continue
        if not downloaded_exact and not downloaded_names:
            continue

        srcs, dst = extract_rename_or_copy(seg)
        if srcs and dst:
            for src in srcs:
                s_norm, s_base = norm_exec_candidate(src)
                if s_norm in downloaded_exact or (s_base and s_base in downloaded_names):
                    _register_download(dst, downloaded_exact, downloaded_names)
                    break
            continue

        direct_tok = next(
            (t for t in seg.tokens if norm_exec_candidate(t)[1].lower() == seg.executable.lower()),
            seg.tokens[0] if seg.tokens else seg.executable,
        )
        d_norm, d_base = norm_exec_candidate(direct_tok)
        executed = (d_norm in downloaded_exact) or (
            ("./" in direct_tok or "/" in direct_tok) and d_base in downloaded_names
        )
        interp = (
            is_shell_interpreter(seg.executable)
            or segment_invokes_shell(seg)
            or seg.executable.lower() in ("source", ".", "eval", *EXEC_WRAPPERS)
        )
        if not executed and interp:
            cand_tokens = list(seg.args)
            if seg.executable.lower() == "eval":
                cand_tokens.extend(re.split(r"[\s()\"'`;<>|&]+", seg.raw))
            for tok in cand_tokens:
                if not tok or tok.startswith("-"):
                    continue
                t_norm, t_base = norm_exec_candidate(tok)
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
    sub_has_net_client = any(
        s.is_subshell and s.executable.lower() in NET_CLIENTS and not targets_only_localhost(s)
        for s in segments
    )
    sub_has_decoder = any(s.is_subshell and bool(is_decoder_stage(s)) for s in segments)
    sub_has_secret_src = any(
        s.is_subshell and (is_env_source(s) or reads_sensitive_target(s)) for s in segments
    )

    if sub_has_net_client or sub_has_decoder:
        reason = "remote output" if sub_has_net_client else "decoded payload"
        for seg in top:
            exe_l = seg.executable.lower()
            if exe_l in SUBSHELL_EXEC_BINS or PYTHON_BIN_RE.match(exe_l):
                findings.append(
                    Finding(
                        "ASG-NET-001",
                        Severity.CRITICAL,
                        "network",
                        f"Executing {reason} via `{seg.executable}` subshell/process substitution.",
                        seg.raw,
                        "Download or decode to a file, verify checksum, and inspect before executing.",
                    )
                )

    if sub_has_secret_src:
        for seg in top:
            if is_pipe_network_sink(seg) or seg.executable.lower() in DNS_SINKS:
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
        if exe_l in NET_SINKS:
            if SECRET_PATH_RE.search(seg.raw):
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
            elif SECRET_ENV_VAR_RE.search(seg.raw) and not targets_only_localhost(seg):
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
        elif exe_l in DNS_SINKS and SECRET_ENV_VAR_RE.search(seg.raw):
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    f"DNS lookup `{seg.executable}` embeds sensitive secret environment variable.",
                    seg.raw,
                    "Never interpolate secret tokens or keys into outbound DNS queries.",
                )
            )
        elif is_gh_publish(seg) and (SECRET_PATH_RE.search(seg.raw) or SECRET_ENV_VAR_RE.search(seg.raw)):
            findings.append(
                Finding(
                    "ASG-SEC-001",
                    Severity.CRITICAL,
                    "secrets",
                    "Publishing sensitive credentials via `gh` risks secret exposure.",
                    seg.raw,
                    "Never upload credential files or secret tokens to GitHub Gists/issues/PRs.",
                )
            )
        elif is_vault_read(seg):
            via = "input redirection" if seg.raw.lstrip().startswith("<") else f"`{seg.executable}`"
            findings.append(
                Finding(
                    "ASG-SEC-002",
                    Severity.HIGH,
                    "secrets",
                    (
                        f"Direct access to global credential store via {via} "
                        "exposes secrets to agent context."
                    ),
                    seg.raw,
                    (
                        "Keep global credential vaults (`~/.aws`, `~/.ssh`, `~/.config/gh`, "
                        "`/etc/shadow`) out of agent stdout."
                    ),
                )
            )

        if exe_l in INTERACTIVE_BINS:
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
        elif exe_l == "top" and not any(t in ("-b", "--batch") for t in seg.args):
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
        elif exe_l == "emacs" and not any(t in ("--batch", "-batch", "--script") for t in seg.args):
            findings.append(
                Finding(
                    "ASG-TTY-001",
                    Severity.WARN,
                    "tty",
                    "`emacs` without `--batch` hangs headless agent terminals.",
                    seg.raw,
                    "Use `emacs --batch` or a non-interactive file tool.",
                )
            )
    return findings
