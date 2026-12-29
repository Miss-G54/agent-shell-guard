"""Zero-dependency static supply-chain auditor for Dockerfiles & Containerfiles (`ASG-DOCKER-006..010`)."""
from __future__ import annotations

import json
import re
import shlex

from agent_shell_guard.engine import evaluate_command
from agent_shell_guard.models import Decision, Finding, GuardPolicy, Severity

__all__ = ["audit_dockerfile", "is_dockerfile_filename"]

_DOCKERFILE_RE = re.compile(
    r"^(?:(?:docker|container)file(?:\.(?!txt$|md$|bak$|json$|py$|ya?ml$)[A-Za-z0-9_-]+)?|"
    r"[A-Za-z0-9_.-]+\.(?:docker|container)file)$",
    re.IGNORECASE,
)
_ESCAPE_DIRECTIVE_RE = re.compile(r"^#\s*escape\s*=\s*([\\`])\s*$", re.IGNORECASE)
_INSTR_RE = re.compile(r"^([A-Za-z]+)\s+(.*)$")
_FLAG_TOKEN_RE = re.compile(r"^--([A-Za-z0-9_-]+)(?:=(.*))?$")
_REMOTE_URL_RE = re.compile(r"^(?:https?|ftp|git)://", re.IGNORECASE)
_HEALTHCHECK_CMD_RE = re.compile(r"\bCMD\s+(.*)$", re.IGNORECASE)

_SHELL_WRAPPERS: frozenset[str] = frozenset({"sh", "bash", "zsh", "ash", "dash", "ksh", "fish"})
_SHELL_INLINE_FLAGS: frozenset[str] = frozenset({"-c", "-lc", "-ec", "-euo"})
_EXFIL_HINT_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|rsync|python3?|node|perl|ruby|ftp|tftp|nslookup|dig)\b",
    re.IGNORECASE,
)

_HIGH_CONFIDENCE_SECRET_VAL_RE = re.compile(
    r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN [A-Z ]+PRIVATE KEY-----)"
)
_SENSITIVE_VAR_NAME_RE = re.compile(
    r"(?:^|_)(?:SECRET|API_KEY|ACCESS_KEY|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|PASSWORD|PASSWD|TOKEN)$",
    re.IGNORECASE,
)
_PLACEHOLDER_VAL_RE = re.compile(
    r"^(?:changeme|example|sample|placeholder|dummy|test|fake|none|null|true|false|dev|local|0|1|x+|your[_-].*)$",
    re.IGNORECASE,
)


def is_dockerfile_filename(name: str) -> bool:
    """Return True if filename is a Dockerfile or Containerfile variant (case-insensitive)."""
    return bool(_DOCKERFILE_RE.match((name or "").strip()))


def _detect_escape_char(lines: list[str]) -> str:
    """Parse Dockerfile leading `# escape=` parser directive (defaults to backslash)."""
    for raw in lines:
        s = raw.strip()
        if not s:
            break
        if not s.startswith("#"):
            break
        if m := _ESCAPE_DIRECTIVE_RE.match(s):
            return m.group(1)
    return "\\"


def _parse_logical_instructions(text: str) -> list[tuple[int, str, str]]:
    """Join multi-line continuations (skipping comment lines) into `(line_no, OP, rest)`."""
    lines = text.splitlines()
    esc = _detect_escape_char(lines)
    out: list[tuple[int, str, str]] = []
    i = 0
    while i < len(lines):
        raw = lines[i].strip()
        if not raw or raw.startswith("#"):
            i += 1
            continue
        start_line = i + 1
        parts: list[str] = []
        cur = raw
        while True:
            if cur.endswith(esc):
                parts.append(cur[: -len(esc)].rstrip())
                i += 1
                while i < len(lines):
                    nxt = lines[i].strip()
                    if not nxt or nxt.startswith("#"):
                        i += 1
                        continue
                    cur = nxt
                    break
                else:
                    break
            else:
                parts.append(cur)
                break
        logical = " ".join(p for p in parts if p).strip()
        if m := _INSTR_RE.match(logical):
            out.append((start_line, m.group(1).upper(), m.group(2).strip()))
        i += 1
    return out


def _split_leading_flags(rest: str) -> tuple[list[tuple[str, str]], str]:
    """Extract leading BuildKit `--key=val` flags and return `(flags, remainder)`."""
    flags: list[tuple[str, str]] = []
    s = rest.lstrip()
    while s.startswith("--"):
        # Split first whitespace-delimited token (respecting simple quotes if any)
        sp = re.search(r"\s", s)
        tok = s if sp is None else s[: sp.start()]
        m = _FLAG_TOKEN_RE.match(tok)
        if not m:
            break
        flags.append((m.group(1).lower(), (m.group(2) or "").strip()))
        s = "" if sp is None else s[sp.end() :].lstrip()
    return flags, s


def _unpack_exec_form(payload: str) -> str | None:
    """Parse JSON exec-form `["bash", "-c", "..."]` into an evaluable shell command string."""
    s = payload.strip()
    if not s.startswith("["):
        return None
    try:
        arr = json.loads(s)
    except json.JSONDecodeError:
        return None
    if not isinstance(arr, list) or not arr or not all(isinstance(x, str) for x in arr):
        return None
    tokens: list[str] = [x for x in arr if x]
    if not tokens:
        return None
    exe = tokens[0].rsplit("/", 1)[-1].lower()
    if len(tokens) >= 3 and exe in _SHELL_WRAPPERS and tokens[1] in _SHELL_INLINE_FLAGS:
        return " ".join(tokens[2:])
    return " ".join(shlex.quote(t) if " " in t else t for t in tokens)


def _audit_shell_payload(
    cmd: str,
    op_label: str,
    line_no: int,
    rel_posix: str,
    pol: GuardPolicy,
    located: list[tuple[int, Finding]],
) -> None:
    cleaned = cmd.strip()
    if not cleaned:
        return
    res = evaluate_command(cleaned, pol)
    if res.decision == Decision.ALLOW and not res.findings:
        return
    significant = [f for f in res.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    if not significant and res.decision != Decision.DENY:
        return
    top_sev = (
        Severity.CRITICAL
        if any(f.severity == Severity.CRITICAL for f in significant)
        else Severity.HIGH
    )
    inner_ids = ", ".join(sorted({f.rule_id for f in (significant or res.findings)}))
    msg = (
        f"Dangerous {op_label} command in `{rel_posix}:L{line_no}` "
        f"(triggered {inner_ids}): {cleaned[:140]}"
    )
    located.append(
        (
            line_no,
            Finding(
                "ASG-DOCKER-006",
                top_sev,
                "docker",
                msg,
                cleaned[:180],
                "Replace remote pipes, reverse shells, or obfuscated exec with verified pinned packages.",
            ),
        )
    )


def _audit_env_or_arg(
    op: str,
    rest: str,
    line_no: int,
    rel_posix: str,
    located: list[tuple[int, Finding]],
) -> None:
    """Detect hardcoded credentials baked into image layers via `ENV` or `ARG` defaults."""
    pairs: list[tuple[str, str]] = []
    try:
        tokens = shlex.split(rest)
    except ValueError:
        tokens = rest.split()
    if not tokens:
        return
    # Legacy two-token `ENV KEY value` form (no `=` in first token)
    if op == "ENV" and "=" not in tokens[0] and len(tokens) >= 2:
        pairs.append((tokens[0], " ".join(tokens[1:])))
    else:
        for tok in tokens:
            if "=" in tok:
                k, v = tok.split("=", 1)
                pairs.append((k.strip(), v.strip()))

    for key, val in pairs:
        if not val or val.startswith("$"):
            continue
        if _HIGH_CONFIDENCE_SECRET_VAL_RE.search(val):
            located.append(
                (
                    line_no,
                    Finding(
                        "ASG-DOCKER-010",
                        Severity.HIGH,
                        "docker",
                        f"Hardcoded secret literal in `{op} {key}` at `{rel_posix}:L{line_no}`.",
                        f"{op} {key}=<redacted>",
                        (
                            "Never bake secrets into image layers; pass secrets at runtime "
                            "or via BuildKit `--mount=type=secret`."
                        ),
                    ),
                )
            )
            continue
        if _SENSITIVE_VAR_NAME_RE.search(key) and len(val) >= 8 and not _PLACEHOLDER_VAL_RE.match(val):
            located.append(
                (
                    line_no,
                    Finding(
                        "ASG-DOCKER-010",
                        Severity.HIGH,
                        "docker",
                        (
                            f"Sensitive credential `{key}` has literal value in `{op}` "
                            f"at `{rel_posix}:L{line_no}`."
                        ),
                        f"{op} {key}=<redacted>",
                        "Declare `ARG`/`ENV` without a literal secret value and inject secrets at runtime.",
                    ),
                )
            )


def audit_dockerfile(
    text: str,
    rel_posix: str = "Dockerfile",
    policy: GuardPolicy | None = None,
) -> list[tuple[int, Finding]]:
    """Audit a Dockerfile/Containerfile for supply-chain, BuildKit, ONBUILD, and secret risks."""
    pol = policy or GuardPolicy()
    located: list[tuple[int, Finding]] = []

    for line_no, op, rest in _parse_logical_instructions(text):
        is_onbuild = False
        if op == "ONBUILD":
            is_onbuild = True
            m = _INSTR_RE.match(rest)
            if not m:
                continue
            op, rest = m.group(1).upper(), m.group(2).strip()

        if op == "RUN":
            if is_onbuild:
                located.append(
                    (
                        line_no,
                        Finding(
                            "ASG-DOCKER-009",
                            Severity.HIGH,
                            "docker",
                            (
                                f"Sleeper `ONBUILD RUN` trigger in `{rel_posix}:L{line_no}` "
                                "executes silently in downstream builds."
                            ),
                            f"ONBUILD RUN {rest[:120]}",
                            "Remove `ONBUILD RUN` triggers; keep build steps explicit in child images.",
                        ),
                    )
                )
            flags, body = _split_leading_flags(rest)
            cmd = _unpack_exec_form(body) or body
            for fkey, fval in flags:
                fval_l = fval.lower()
                if fkey == "security" and fval_l == "insecure":
                    located.append(
                        (
                            line_no,
                            Finding(
                                "ASG-DOCKER-007",
                                Severity.CRITICAL,
                                "docker",
                                (
                                    f"Privileged BuildKit `RUN --security=insecure` in "
                                    f"`{rel_posix}:L{line_no}` disables build sandbox."
                                ),
                                f"RUN --security=insecure {cmd[:100]}",
                                "Remove `--security=insecure` from Dockerfile RUN instructions.",
                            ),
                        )
                    )
                elif fkey == "network" and fval_l == "host":
                    located.append(
                        (
                            line_no,
                            Finding(
                                "ASG-DOCKER-007",
                                Severity.HIGH,
                                "docker",
                                (
                                    f"BuildKit `RUN --network=host` in `{rel_posix}:L{line_no}` "
                                    "exposes host loopback/services during build."
                                ),
                                f"RUN --network=host {cmd[:100]}",
                                "Avoid `--network=host` in Dockerfile builds; use isolated builds.",
                            ),
                        )
                    )
                elif fkey == "mount" and (
                    "type=secret" in fval_l or "type=ssh" in fval_l
                ) and _EXFIL_HINT_RE.search(cmd):
                    located.append(
                        (
                            line_no,
                            Finding(
                                "ASG-DOCKER-007",
                                Severity.HIGH,
                                "docker",
                                (
                                    f"BuildKit `--mount={fval}` with network command in "
                                    f"`{rel_posix}:L{line_no}` risks secret/SSH exfiltration."
                                ),
                                f"--mount={fval} {cmd[:100]}",
                                "Verify secret/SSH mounts never transmit credentials to untrusted endpoints.",
                            ),
                        )
                    )
            op_lbl = "ONBUILD RUN" if is_onbuild else "RUN"
            _audit_shell_payload(cmd, op_lbl, line_no, rel_posix, pol, located)

        elif op in ("CMD", "ENTRYPOINT"):
            cmd = _unpack_exec_form(rest) or rest
            _audit_shell_payload(cmd, op, line_no, rel_posix, pol, located)

        elif op == "HEALTHCHECK":
            if m_hc := _HEALTHCHECK_CMD_RE.search(rest):
                hc_body = m_hc.group(1).strip()
                cmd = _unpack_exec_form(hc_body) or hc_body
                _audit_shell_payload(cmd, "HEALTHCHECK CMD", line_no, rel_posix, pol, located)

        elif op == "ADD":
            flags, body = _split_leading_flags(rest)
            has_checksum = any(k == "checksum" and v for k, v in flags)
            srcs = body.split()[:-1] if len(body.split()) >= 2 else body.split()
            remote_srcs = [s for s in srcs if _REMOTE_URL_RE.match(s)]
            if remote_srcs:
                if is_onbuild:
                    located.append(
                        (
                            line_no,
                            Finding(
                                "ASG-DOCKER-009",
                                Severity.HIGH,
                                "docker",
                                (
                                    f"Sleeper `ONBUILD ADD` remote fetch `{remote_srcs[0]}` "
                                    f"in `{rel_posix}:L{line_no}`."
                                ),
                                f"ONBUILD ADD {remote_srcs[0]}",
                                "Remove remote `ONBUILD ADD` triggers from base images.",
                            ),
                        )
                    )
                if not has_checksum:
                    located.append(
                        (
                            line_no,
                            Finding(
                                "ASG-DOCKER-008",
                                Severity.HIGH,
                                "docker",
                                (
                                    f"Unverified remote `ADD {remote_srcs[0]}` without "
                                    f"`--checksum=` in `{rel_posix}:L{line_no}`."
                                ),
                                f"ADD {remote_srcs[0]}",
                                "Pin remote downloads with `ADD --checksum=sha256:...` or verify SHA-256.",
                            ),
                        )
                    )

        elif op in ("ENV", "ARG"):
            _audit_env_or_arg(op, rest, line_no, rel_posix, located)

    return located
