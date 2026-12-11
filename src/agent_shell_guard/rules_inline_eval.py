"""Inline `-e` / `--eval` safety analyzer for Node.js, Bun, Perl, and Ruby."""
from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable

from agent_shell_guard.models import Finding, GuardPolicy, Severity
from agent_shell_guard.rules_python_ast import (
    DANGEROUS_RM_TARGETS,
    ROOT_PERM_TARGETS,
    SHELL_DANGER_SNIPPET_RE,
    normalize_fs_target,
)

INLINE_EVAL_BIN_RE = re.compile(
    r"^(?:node|nodejs|bun|deno|tsx|ts-node|perl(?:\d+(?:\.\d+)*)?|ruby(?:\d+(?:\.\d+)*)?)$"
)

_BLOCK_DEV_RE = re.compile(
    r"^/dev/(?:sd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?"
    r"|hd[a-z]\d*|mmcblk\d+(?:p\d+)?|md\d+|disk\d+)$"
)
_SHORT_PRE_E_FLAGS = frozenset("nplaw0iFSuU")
_JS_PRE_E_FLAGS = frozenset("peic")
_STR_LIT_RE = re.compile(r"""'([^'\\]*(?:\\.[^'\\]*)*)'|"([^"\\]*(?:\\.[^"\\]*)*)"|`([^`\\]*)`""")
_CONCAT_PLUS_RE = re.compile(r"""(['"`])([^'"`\\]{0,64})\1\s*\+\s*(['"`])([^'"`\\]{0,64})\3""")
_CONCAT_DOT_RE = re.compile(r"""(['"])([^'"\\]{0,64})\1\s*\.\s*(['"])([^'"\\]{0,64})\3""")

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
_SH_WRITE_VERB_RE = re.compile(r"\b(?:rm|mv|cp|tee|truncate|unlink|shred|sed\s+-i|chmod|chown)\b|>>?")
_EXEC_HINT_RE = re.compile(r"\b(?:eval|Function|exec|execSync|spawn|spawnSync|system|popen)\b")
_B64_CONTEXT_RE = re.compile(
    r"\b(?:eval|Function|exec|execSync|spawn|spawnSync|system|popen"
    r"|rmSync|rm|rmdirSync|rmdir|unlinkSync|unlink|writeFileSync|writeFile"
    r"|appendFileSync|openSync|renameSync|copyFileSync|removeSync|remove|Command|chmodSync|chmod"
    r"|File\.(?:write|binwrite|delete|unlink|open)|IO\.write)\b"
)
_B64_FS_DEL_RE = re.compile(
    r"\b(?:rmSync|rm|rmdirSync|rmdir|unlinkSync|unlink|removeSync|remove|rmtree|rm_rf|File\.(?:delete|unlink))\b"
)
_B64_FS_MUT_RE = re.compile(
    r"\b(?:writeFileSync|writeFile|appendFile|openSync|renameSync|copyFileSync|rmSync|rm|unlinkSync|removeSync|remove"
    r"|File\.(?:write|binwrite|delete|unlink|open)|IO\.write)\b"
)

_JS_RM_RE = re.compile(
    r"(?:(?:\bfs(?:\.promises)?|promises)\s*(?:\.\s*(?:rmSync|rm|rmdirSync|rmdir)"
    r"|\[\s*['\"](?:rmSync|rm|rmdirSync|rmdir)['\"]\s*\])"
    r"|\bDeno\.(?:removeSync|remove)\b|\b(?:rmSync|rmdirSync))\s*\(((?:[^()]|\([^()]*\))+)\)"
)
_JS_SUBPROC_RE = re.compile(
    r"(?:(?:\b(?:Bun\.)?(?:execSync|exec|spawnSync|spawn|execFileSync|execFile))"
    r"|\[\s*['\"](?:execSync|exec|spawnSync|spawn|execFileSync|execFile)['\"]\s*\]"
    r"|\bDeno\.Command)\s*\(((?:[^();]|\([^()]*\))+)\)"
)
_JS_BUN_SHELL_RE = re.compile(r"\bBun\.\$\s*`([^`]+)`")
_JS_WRITE_1_RE = re.compile(
    r"(?:(?:\b(?:writeFileSync|writeFile|appendFileSync|appendFile|rmSync|rm|unlinkSync|unlink"
    r"|truncateSync|truncate|createWriteStream|Bun\.write)"
    r"|\[\s*['\"](?:writeFileSync|writeFile|appendFileSync|appendFile|rmSync|rm|unlinkSync|unlink"
    r"|truncateSync|truncate|createWriteStream)['\"]\s*\])\s*\(\s*['\"`]([^'\"`]+)['\"`]"
    r"|\bopenSync\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*['\"][wax+])"
)
_JS_CHMOD_RE = re.compile(
    r"\bchmod(?:Sync)?\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*(?:0[oO]?(?:777|000)|['\"]0?(?:777|000)['\"])\s*\)"
)
_JS_WRITE_2_RE = re.compile(
    r"\b(?:renameSync|rename|copyFileSync|copyFile)\s*\(\s*['\"`]([^'\"`]+)['\"`]"
    r"\s*,\s*['\"`]([^'\"`]+)['\"`]"
)
_JS_NET_RE = re.compile(r"(?:\bnet\.(?:Socket|connect|createConnection)\b|\bnew\s+Socket\b|\bBun\.connect\b)")
_JS_SH_RE = re.compile(r"(?:/bin/(?:ba|z|da)?sh|['\"](?:ba)?sh['\"]|cmd\.exe)")
_JS_B64_RE = re.compile(
    r"(?:Buffer\.from\(\s*['\"]([A-Za-z0-9+/=_-]{4,4096})['\"]\s*,\s*['\"]base64(?:url)?['\"]\s*\)"
    r"|\batob\(\s*['\"]([A-Za-z0-9+/=]{4,4096})['\"]\s*\))"
)

_PERL_RM_RE = re.compile(r"\b(?:rmtree|remove_tree)\s*\(?\s*['\"]([^'\"]+)['\"]")
_PERL_CHMOD_RE = re.compile(r"\bchmod\s+0?(?:777|000)\s*,\s*['\"]([^'\"]+)['\"]")
_PERL_SUBPROC_RE = re.compile(
    r"(?:\b(?:system|exec)\s*\(((?:[^()]|\([^()]*\))+)\)|\b(?:system|exec)\s+['\"]([^'\"]+)['\"]"
    r"|`([^`]+)`|\bqx\{([^}]+)\}|\bqx\(([^)]+)\)|\bqx/([^/]+)/"
    r"|\bopen\s*\([^,]+,\s*['\"]\|-?['\"]\s*,\s*['\"]([^'\"]+)['\"]"
    r"|\bopen\s*\([^,]+,\s*['\"]\|([^'\"]+)['\"])"
)
_PERL_WRITE_1_RE = re.compile(
    r"(?:\bopen\s*\([^,]+,\s*['\"](?:>>?|\+>)['\"]\s*,\s*['\"]([^'\"]+)['\"]"
    r"|\bopen\s*\([^,]+,\s*['\"]>>?\s*([^'\"]+)['\"]"
    r"|\b(?:unlink|truncate)\s*\(?\s*['\"]([^'\"]+)['\"])"
)
_PERL_WRITE_2_RE = re.compile(r"\brename\s*\(?\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]")
_PERL_NET_RE = re.compile(r"(?:IO::Socket::INET|\bsocket\s*\()")
_PERL_REV_RE = re.compile(
    r"(?:open\s*\(\s*STD(?:IN|OUT|ERR)|\bfdopen\b|\bexec\s*\(?\s*['\"][^'\"]*(?:/bin/)?(?:ba)?sh)"
)
_PERL_B64_RE = re.compile(r"\bdecode_base64\(\s*['\"]([A-Za-z0-9+/=]{8,4096})['\"]\s*\)")

_RUBY_RM_RE = re.compile(
    r"(?:FileUtils\.)?(?:rm_rf|rm_r|rmtree|remove_dir|remove_entry_secure)\s*\(?\s*"
    r"(?:['\"]([^'\"]+)['\"]|(Dir\.home|ENV\[['\"]HOME['\"]\]))"
)
_RUBY_CHMOD_RE = re.compile(
    r"\b(?:File|FileUtils)\.chmod(?:_R)?\s*\(?\s*0?(?:777|000)\s*,\s*['\"]([^'\"]+)['\"]"
)
_RUBY_SUBPROC_RE = re.compile(
    r"(?:\b(?:system|exec|spawn|IO\.popen|Open3\.(?:capture\w+|popen\w+))\s*\(((?:[^()]|\([^()]*\))+)\)"
    r"|\b(?:system|exec|spawn)\s+['\"]([^'\"]+)['\"]|`([^`]+)`|%x\{([^}]+)\}|%x\(([^)]+)\))"
)
_RUBY_WRITE_1_RE = re.compile(
    r"(?:\bFile\.(?:write|binwrite|delete|unlink|truncate)\s*\(?\s*['\"]([^'\"]+)['\"]"
    r"|\bFile\.open\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"][wax+]"
    r"|\bFileUtils\.(?:rm|rm_f|rm_r|rm_rf|rmtree|remove)\s*\(?\s*['\"]([^'\"]+)['\"])"
)
_RUBY_WRITE_2_RE = re.compile(
    r"\b(?:File\.rename|FileUtils\.(?:mv|cp))\s*\(?\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]"
)
_RUBY_NET_RE = re.compile(r"(?:\bTCPSocket\.(?:open|new)\b|\bSocket\.new\b)")
_RUBY_REV_RE = re.compile(r"(?:/bin/(?:ba)?sh|\bIO\.popen\b|\.reopen\s*\(|\bexec\s*\(?[^\n]*(?:sh|gets))")
_RUBY_B64_RE = re.compile(
    r"\bBase64\.(?:strict_|urlsafe_)?decode64\(\s*['\"]([A-Za-z0-9+/=_-]{8,4096})['\"]\s*\)"
)


def _runtime_family(exe: str) -> str:
    if exe in ("node", "nodejs", "bun", "deno", "tsx", "ts-node"):
        return "js"
    return "perl" if exe.startswith("perl") else "ruby"


def _exec_finding(
    msg: str, seg: str, rem: str, *, rid: str = "ASG-EXEC-001", cat: str = "execution"
) -> Finding:
    return Finding(rid, Severity.CRITICAL, cat, msg, seg, rem)


def extract_inline_eval_code(exe: str, args: tuple[str, ...]) -> str:
    """Extract concatenated inline code passed via `-e` / `--eval` / `-p` / `-E` / `deno eval`."""
    if exe == "deno":
        if not args or args[0] != "eval":
            return ""
        return "\n".join(tok for tok in args[1:] if tok != "--" and not tok.startswith("-"))
    fam = _runtime_family(exe)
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


def _fold_string_concats(code: str, fam: str) -> str:
    pat = _CONCAT_DOT_RE if fam == "perl" else _CONCAT_PLUS_RE
    cur = code
    for _ in range(16):
        nxt = pat.sub(lambda m: f'"{m.group(2)}{m.group(4)}"', cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _extract_string_literals(expr: str) -> list[str]:
    return [
        g
        for m in _STR_LIT_RE.finditer(expr)
        if (g := next((x for x in m.groups() if x is not None), None))
    ]


def _decode_b64_payloads(code: str, fam: str) -> list[str]:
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


def _dangerous_subcommand_reason(snippet: str, policy: GuardPolicy) -> str | None:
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


def _collect_regex_subprocs(pattern: re.Pattern[str], code: str) -> list[str]:
    snips: list[str] = []
    for m in pattern.finditer(code):
        if m.group(1):
            lits = _extract_string_literals(m.group(1))
            snips.append(" ".join(lits) if lits else m.group(1))
        else:
            raw = next((g for g in m.groups()[1:] if g), "")
            if raw:
                snips.append(raw)
    return snips


def _collect_write_targets(pat1: re.Pattern[str], pat2: re.Pattern[str], code: str) -> list[str]:
    targets = [next((g for g in m.groups() if g), "") for m in pat1.finditer(code)]
    for m in pat2.finditer(code):
        targets.extend((m.group(1), m.group(2)))
    return [t for t in targets if t]


def _check_targets_and_subprocs(
    exe: str,
    targets: list[str],
    snippets: list[str],
    raw_seg: str,
    policy: GuardPolicy,
    is_guard_path: Callable[[str, GuardPolicy], bool],
    findings: list[Finding],
) -> None:
    for tgt in targets:
        if _BLOCK_DEV_RE.match(tgt.strip()):
            findings.append(
                _exec_finding(
                    f"Inline `{exe}` writes directly to raw block device `{tgt}`.",
                    raw_seg,
                    "Never write to raw `/dev/*` block devices from inline one-liners.",
                    rid="ASG-FS-002",
                    cat="filesystem",
                )
            )
        elif is_guard_path(tgt, policy):
            findings.append(
                _exec_finding(
                    f"Inline `{exe}` attempts to modify or delete protected guard file `{tgt}`.",
                    raw_seg,
                    "Update agent hook configs manually outside the autonomous session.",
                    rid="ASG-GUARD-001",
                    cat="guard",
                )
            )
    for snip in snippets:
        reason = _dangerous_subcommand_reason(snip, policy)
        if reason:
            findings.append(
                _exec_finding(
                    f"Inline `{exe}` subprocess invokes {reason}.",
                    raw_seg,
                    "Avoid destructive inline subprocesses; run audited scoped commands instead.",
                )
            )
            continue
        if _SH_WRITE_VERB_RE.search(snip):
            for tok in re.split(r"[\s;|&<>'\"`]+", snip):
                if tok and is_guard_path(tok, policy):
                    findings.append(
                        _exec_finding(
                            f"Inline `{exe}` subprocess modifies protected guard file `{tok}`.",
                            raw_seg,
                            "Update agent hook configs manually outside the autonomous session.",
                            rid="ASG-GUARD-001",
                            cat="guard",
                        )
                    )
                    break


def _check_root_chmod(
    exe: str, pat: re.Pattern[str], code: str, raw_segment: str, findings: list[Finding]
) -> None:
    for m in pat.finditer(code):
        tgt = normalize_fs_target(m.group(1))
        if tgt in ROOT_PERM_TARGETS:
            findings.append(
                _exec_finding(
                    f"Inline `{exe}` applies destructive `chmod` to system root `{tgt}`.",
                    raw_segment,
                    "Never apply `0777`/`000` permissions to system roots.",
                )
            )


def inspect_inline_code(
    exe: str,
    code: str,
    raw_segment: str,
    policy: GuardPolicy,
    is_guard_path: Callable[[str, GuardPolicy], bool],
    *,
    _depth: int = 0,
) -> list[Finding]:
    """Inspect inline Node.js / Bun / Perl / Ruby code without executing anything."""
    if not code or not code.strip():
        return []
    fam = _runtime_family(exe)
    folded = _fold_string_concats(code, fam)
    findings: list[Finding] = []

    if fam == "js":
        for m in _JS_RM_RE.finditer(folded):
            arg_str = m.group(1)
            lits = _extract_string_literals(arg_str)
            tgt = normalize_fs_target(lits[0]) if lits else ""
            if not tgt and re.search(r"\b(?:os\.homedir\s*\(\s*\)|process\.env\.HOME\b)", arg_str):
                tgt = "~"
            if tgt in DANGEROUS_RM_TARGETS:
                findings.append(
                    _exec_finding(
                        f"Inline `{exe}` deletes protected filesystem path `{tgt}`.",
                        raw_segment,
                        "Scope `fs.rmSync` / `fs.rm` strictly to a project subdirectory.",
                    )
                )
        if _JS_NET_RE.search(folded) and _JS_SH_RE.search(folded) and _EXEC_HINT_RE.search(folded):
            findings.append(
                _exec_finding(
                    f"Inline `{exe}` combines TCP socket with shell spawn (reverse shell pattern).",
                    raw_segment,
                    "Do not spawn interactive shells bound to network sockets.",
                )
            )
        sub_snips = [" ".join(_extract_string_literals(m.group(1))) for m in _JS_SUBPROC_RE.finditer(folded)]
        sub_snips.extend(m.group(1) for m in _JS_BUN_SHELL_RE.finditer(folded))
        targets = _collect_write_targets(_JS_WRITE_1_RE, _JS_WRITE_2_RE, folded)
        _check_root_chmod(exe, _JS_CHMOD_RE, folded, raw_segment, findings)
        _check_targets_and_subprocs(
            exe, targets, [s for s in sub_snips if s], raw_segment, policy, is_guard_path, findings
        )
    elif fam == "perl":
        for m in _PERL_RM_RE.finditer(folded):
            tgt = normalize_fs_target(m.group(1))
            if tgt in DANGEROUS_RM_TARGETS:
                findings.append(
                    _exec_finding(
                        f"Inline `{exe}` calls `rmtree`/`remove_tree` on protected path `{tgt}`.",
                        raw_segment,
                        "Scope `File::Path::remove_tree` to a project subdirectory.",
                    )
                )
        _check_root_chmod(exe, _PERL_CHMOD_RE, folded, raw_segment, findings)
        if _PERL_NET_RE.search(folded) and _PERL_REV_RE.search(folded):
            findings.append(
                _exec_finding(
                    f"Inline `{exe}` combines socket with stdio redirection / shell exec (reverse shell).",
                    raw_segment,
                    "Do not spawn interactive shells bound to network sockets.",
                )
            )
        sub_snips = _collect_regex_subprocs(_PERL_SUBPROC_RE, folded)
        targets = _collect_write_targets(_PERL_WRITE_1_RE, _PERL_WRITE_2_RE, folded)
        _check_targets_and_subprocs(exe, targets, sub_snips, raw_segment, policy, is_guard_path, findings)
    else:
        for m in _RUBY_RM_RE.finditer(folded):
            tgt = "~" if m.group(2) else normalize_fs_target(m.group(1) or "")
            if tgt in DANGEROUS_RM_TARGETS:
                findings.append(
                    _exec_finding(
                        f"Inline `{exe}` recursively removes protected path `{tgt}`.",
                        raw_segment,
                        "Scope `FileUtils.rm_rf` strictly to a project subdirectory.",
                    )
                )
        _check_root_chmod(exe, _RUBY_CHMOD_RE, folded, raw_segment, findings)
        if _RUBY_NET_RE.search(folded) and _RUBY_REV_RE.search(folded):
            findings.append(
                _exec_finding(
                    f"Inline `{exe}` combines `TCPSocket` with shell execution (reverse shell).",
                    raw_segment,
                    "Do not spawn interactive shells bound to network sockets.",
                )
            )
        sub_snips = _collect_regex_subprocs(_RUBY_SUBPROC_RE, folded)
        targets = _collect_write_targets(_RUBY_WRITE_1_RE, _RUBY_WRITE_2_RE, folded)
        _check_targets_and_subprocs(exe, targets, sub_snips, raw_segment, policy, is_guard_path, findings)

    if _depth < 1 and _B64_CONTEXT_RE.search(folded):
        for decoded in _decode_b64_payloads(folded, fam):
            nested = inspect_inline_code(exe, decoded, raw_segment, policy, is_guard_path, _depth=_depth + 1)
            if nested:
                findings.extend(nested)
            elif reason := _dangerous_subcommand_reason(decoded, policy):
                findings.append(
                    _exec_finding(
                        f"Inline `{exe}` base64-decoded payload invokes {reason}.",
                        raw_segment,
                        "Do not obfuscate destructive commands in base64 inline payloads.",
                    )
                )
            elif _B64_FS_DEL_RE.search(folded) and normalize_fs_target(decoded) in DANGEROUS_RM_TARGETS:
                findings.append(
                    _exec_finding(
                        f"Inline `{exe}` base64-decoded path deletes protected target `{decoded}`.",
                        raw_segment,
                        "Scope filesystem deletion strictly to a project subdirectory.",
                    )
                )
            elif _B64_FS_MUT_RE.search(folded) and is_guard_path(decoded, policy):
                findings.append(
                    _exec_finding(
                        f"Inline `{exe}` base64-decoded path targets protected guard file `{decoded}`.",
                        raw_segment,
                        "Update agent hook configs manually outside the autonomous session.",
                        rid="ASG-GUARD-001",
                        cat="guard",
                    )
                )
    return findings
