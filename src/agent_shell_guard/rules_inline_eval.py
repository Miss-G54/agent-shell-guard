"""Inline `-e` / `--eval` safety analyzer for Node.js, Bun, Deno, Perl, and Ruby."""
from __future__ import annotations

import re
from collections.abc import Callable

from agent_shell_guard.ephemeral_code_audit import check_inline_ephemeral_exfil
from agent_shell_guard.inline_eval_helpers import (
    dangerous_subcommand_reason,
    decode_b64_payloads,
    extract_inline_eval_code,
    extract_string_literals,
    normalize_inline_code,
    runtime_family,
)
from agent_shell_guard.models import Finding, GuardPolicy, Severity
from agent_shell_guard.net_download_helpers import is_localhost_url
from agent_shell_guard.rules_python_ast import (
    DANGEROUS_RM_TARGETS,
    ROOT_PERM_TARGETS,
    normalize_fs_target,
)

__all__ = ["INLINE_EVAL_BIN_RE", "extract_inline_eval_code", "inspect_inline_code"]

INLINE_EVAL_BIN_RE = re.compile(
    r"^(?:node|nodejs|bun|deno|tsx|ts-node|perl(?:\d+(?:\.\d+)*)?|ruby(?:\d+(?:\.\d+)*)?)$"
)

_BLOCK_DEV_RE = re.compile(
    r"^/dev/(?:sd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?"
    r"|hd[a-z]\d*|mmcblk\d+(?:p\d+)?|md\d+|disk\d+)$"
)
_SH_WRITE_VERB_RE = re.compile(r"\b(?:rm|mv|cp|tee|truncate|unlink|shred|sed\s+-i|chmod|chown)\b|>>?")
_EXEC_HINT_RE = re.compile(r"\b(?:eval|Function|exec|execSync|spawn|spawnSync|system|popen)\b")
_B64_CONTEXT_RE = re.compile(
    r"\b(?:eval|Function|exec|execSync|spawn|spawnSync|system|popen"
    r"|rmSync|rm|rmdirSync|rmdir|unlinkSync|unlink|writeFileSync|writeFile|writeTextFileSync|writeTextFile"
    r"|appendFileSync|openSync|renameSync|copyFileSync|removeSync|remove|truncateSync|truncate"
    r"|Command|chmodSync|chmod|File\.(?:write|binwrite|delete|unlink|open)|IO\.write)\b"
)
_B64_FS_DEL_RE = re.compile(
    r"\b(?:rmSync|rm|rmdirSync|rmdir|unlinkSync|unlink|removeSync|remove|rmtree|rm_rf|File\.(?:delete|unlink))\b"
)
_B64_FS_MUT_RE = re.compile(
    r"\b(?:writeFileSync|writeFile|writeTextFileSync|writeTextFile|appendFile|openSync|renameSync"
    r"|copyFileSync|rmSync|rm|unlinkSync|removeSync|remove|truncateSync|truncate"
    r"|File\.(?:write|binwrite|delete|unlink|open)|IO\.write)\b"
)

_JS_RM_RE = re.compile(
    r"(?:(?:\bfs(?:\.promises)?|promises|require\(\s*['\"](?:node:)?fs(?:/promises)?['\"]\s*\)(?:\s*\.\s*promises)?)\s*"
    r"(?:\.\s*(?:rmSync|rm|rmdirSync|rmdir)|\[\s*['\"](?:rmSync|rm|rmdirSync|rmdir)['\"]\s*\])"
    r"|\bDeno\.(?:removeSync|remove)\b|\b(?:rmSync|rmdirSync))\s*\(((?:[^()]|\([^()]*\))+)\)"
)
_JS_SUBPROC_RE = re.compile(
    r"(?:(?:\b(?:Bun\.)?(?:execSync|exec|spawnSync|spawn|execFileSync|execFile))"
    r"|\[\s*['\"](?:execSync|exec|spawnSync|spawn|execFileSync|execFile)['\"]\s*\]"
    r"|\bDeno\.Command)\s*\(((?:[^();]|\([^()]*\))+)\)"
)
_JS_BUN_SHELL_RE = re.compile(r"\bBun\.\$\s*`([^`]+)`")
_JS_WRITE_1_RE = re.compile(
    r"(?:(?:\b(?:writeFileSync|writeFile|writeTextFileSync|writeTextFile|appendFileSync|appendFile"
    r"|rmSync|rm|unlinkSync|unlink|truncateSync|truncate|createWriteStream|Bun\.write"
    r"|Deno\.(?:removeSync|remove|truncateSync|truncate))"
    r"|\[\s*['\"](?:writeFileSync|writeFile|appendFileSync|appendFile|rmSync|rm|unlinkSync|unlink"
    r"|truncateSync|truncate|createWriteStream)['\"]\s*\])\s*\(\s*['\"`]([^'\"`]+)['\"`]"
    r"|\bBun\.file\(\s*['\"`]([^'\"`]+)['\"`]\s*\)\s*\.\s*(?:delete|unlink)\s*\("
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

_PERL_RM_RE = re.compile(r"\b(?:rmtree|remove_tree)\s*\(?\s*['\"]([^'\"]+)['\"]")
_PERL_CHMOD_RE = re.compile(r"\bchmod(?:\s+|\s*\(\s*)0?(?:777|000)\s*,\s*['\"]([^'\"]+)['\"]")
_PERL_SUBPROC_RE = re.compile(
    r"(?:\b(?:system|exec)\s*\(((?:[^()]|\([^()]*\))+)\)|\b(?:system|exec)\s+['\"]([^'\"]+)['\"]"
    r"|`([^`]+)`|\bqx\{([^}]+)\}|\bqx\(([^)]+)\)|\bqx\[([^\]]+)\]|\bqx<([^>]+)>"
    r"|\bqx([!/|#])((?:\\.|(?!\8).)+)\8"
    r"|\bopen\s*\([^,]+,\s*['\"]\|-?['\"]\s*,\s*['\"]([^'\"]+)['\"]"
    r"|\bopen\s*\([^,]+,\s*['\"]\|([^'\"]+)['\"])"
)
_PERL_WRITE_1_RE = re.compile(
    r"(?:\bopen\s*\([^,]+,\s*['\"](?:>>?|\+>)['\"]\s*,\s*['\"]([^'\"]+)['\"]"
    r"|\bopen\s*\([^,]+,\s*['\"]>>?\s*([^'\"]+)['\"]"
    r"|\b(?:unlink|truncate)\s*\(?\s*['\"]([^'\"]+)['\"]"
    r"|\bunlink\s+qw[\(\[{<]([^)\]\}>]+)[\)\]\}>])"
)
_PERL_WRITE_2_RE = re.compile(
    r"\b(?:rename|move|copy)\s*\(?\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]"
)
_PERL_NET_RE = re.compile(r"(?:IO::Socket::INET|\bsocket\s*\()")
_PERL_REV_RE = re.compile(
    r"(?:open\s*\(\s*STD(?:IN|OUT|ERR)|\bfdopen\b|\bexec\s*\(?\s*['\"][^'\"]*(?:/bin/)?(?:ba)?sh)"
)

_RUBY_RM_RE = re.compile(
    r"(?:FileUtils\.)?(?:rm_rf|rm_r|rmtree|remove_dir|remove_entry_secure)\s*\(?\s*"
    r"(?:['\"]([^'\"]+)['\"]|(Dir\.home|ENV\[['\"]HOME['\"]\]))"
)
_RUBY_CHMOD_RE = re.compile(
    r"\b(?:File|FileUtils)\.chmod(?:_R)?\s*\(?\s*0[oO]?(?:777|000)\s*,\s*['\"]([^'\"]+)['\"]"
)
_RUBY_SUBPROC_RE = re.compile(
    r"(?:\b(?:system|exec|spawn|IO\.popen|Open3\.(?:capture\w+|popen\w+))\s*\(((?:[^()]|\([^()]*\))+)\)"
    r"|\b(?:system|exec|spawn)\s+['\"]([^'\"]+)['\"]|`([^`]+)`"
    r"|%x\{([^}]+)\}|%x\(([^)]+)\)|%x\[([^\]]+)\]|%x<([^>]+)>|%x([!/|#])((?:\\.|(?!\8).)+)\8)"
)
_RUBY_WRITE_1_RE = re.compile(
    r"(?:\b(?:File|IO)\.(?:write|binwrite|delete|unlink|truncate)\s*\(?\s*['\"]([^'\"]+)['\"]"
    r"|\bFile\.open\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"][wax+]"
    r"|\bFileUtils\.(?:rm|rm_f|rm_r|rm_rf|rmtree|remove)\s*\(?\s*['\"]([^'\"]+)['\"]"
    r"|\bPathname(?:\.new)?\(\s*['\"]([^'\"]+)['\"]\s*\)\s*\.\s*(?:unlink|delete|rmtree|write|binwrite|truncate))"
)
_RUBY_WRITE_2_RE = re.compile(
    r"\b(?:File\.rename|FileUtils\.(?:mv|cp))\s*\(?\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]"
)
_RUBY_NET_RE = re.compile(r"(?:\bTCPSocket\.(?:open|new)\b|\bSocket\.new\b)")
_RUBY_REV_RE = re.compile(r"(?:/bin/(?:ba)?sh|\bIO\.popen\b|\.reopen\s*\(|\bexec\s*\(?[^\n]*(?:sh|gets))")
_EXT_URL_RE = re.compile(r"https?://[^\s'\"`)]+", re.IGNORECASE)
_INLINE_FETCH_RE = {
    "js": re.compile(r"(?:\b(?:fetch|got)\s*\(|\bhttps?\.(?:get|request)\s*\(|\baxios\.\w+\s*\()"),
    "ruby": re.compile(r"(?:\bURI\.open\b|\bNet::HTTP\.(?:get|start)\b|\bopen-uri\b)"),
    "perl": re.compile(r"(?:LWP::(?:Simple|UserAgent)|HTTP::Tiny|\bget\s*\(\s*['\"]https?://)"),
}
_INLINE_EVAL_RE = re.compile(
    r"(?:\beval\b|\bnew\s+Function\b|\bvm\.runIn\w*\b|\b(?:instance|class|module)_eval\b|\bKernel\.eval\b)"
)


def _has_external_url(code: str) -> bool:
    urls = _EXT_URL_RE.findall(code)
    return any(not is_localhost_url(u) for u in urls)


def _exec_finding(
    msg: str, seg: str, rem: str, *, rid: str = "ASG-EXEC-001", cat: str = "execution"
) -> Finding:
    return Finding(rid, Severity.CRITICAL, cat, msg, seg, rem)


def _collect_regex_subprocs(pattern: re.Pattern[str], code: str) -> list[str]:
    snips: list[str] = []
    for m in pattern.finditer(code):
        if m.group(1):
            lits = extract_string_literals(m.group(1))
            snips.append(" ".join(lits) if lits else m.group(1))
        else:
            # Group 9 is the body of symmetric delimiter qx!/.../ or %x!/.../ (group 8 is delimiter)
            if len(m.groups()) >= 9 and m.group(9):
                delim = m.group(8) or ""
                body = m.group(9).replace(f"\\{delim}", delim) if delim else m.group(9)
                snips.append(body)
                continue
            raw = next((g for g in m.groups()[1:] if g), "")
            if raw:
                snips.append(raw)
    return snips


def _collect_write_targets(pat1: re.Pattern[str], pat2: re.Pattern[str], code: str) -> list[str]:
    targets: list[str] = []
    for m in pat1.finditer(code):
        raw = next((g for g in m.groups() if g), "")
        if raw:
            targets.extend(raw.split() if " " in raw and not raw.startswith("/") else [raw])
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
            findings.append(_exec_finding(
                f"Inline `{exe}` writes directly to raw block device `{tgt}`.",
                raw_seg, "Never write to raw `/dev/*` block devices from inline one-liners.",
                rid="ASG-FS-002", cat="filesystem",
            ))
        elif is_guard_path(tgt, policy):
            findings.append(_exec_finding(
                f"Inline `{exe}` attempts to modify or delete protected guard file `{tgt}`.",
                raw_seg, "Update agent hook configs manually outside the autonomous session.",
                rid="ASG-GUARD-001", cat="guard",
            ))
    for snip in snippets:
        reason = dangerous_subcommand_reason(snip, policy)
        if reason:
            findings.append(_exec_finding(
                f"Inline `{exe}` subprocess invokes {reason}.",
                raw_seg, "Avoid destructive inline subprocesses; run audited scoped commands instead.",
            ))
            continue
        if _SH_WRITE_VERB_RE.search(snip):
            for tok in re.split(r"[\s;|&<>'\"`]+", snip):
                if tok and is_guard_path(tok, policy):
                    findings.append(_exec_finding(
                        f"Inline `{exe}` subprocess modifies protected guard file `{tok}`.",
                        raw_seg, "Update agent hook configs manually outside the autonomous session.",
                        rid="ASG-GUARD-001", cat="guard",
                    ))
                    break


def _check_root_chmod(
    exe: str, pat: re.Pattern[str], code: str, raw_segment: str, findings: list[Finding]
) -> None:
    for m in pat.finditer(code):
        tgt = normalize_fs_target(m.group(1))
        if tgt in ROOT_PERM_TARGETS:
            findings.append(_exec_finding(
                f"Inline `{exe}` applies destructive `chmod` to system root `{tgt}`.",
                raw_segment, "Never apply `0777`/`000` permissions to system roots.",
            ))


def inspect_inline_code(
    exe: str,
    code: str,
    raw_segment: str,
    policy: GuardPolicy,
    is_guard_path: Callable[[str, GuardPolicy], bool],
    *,
    _depth: int = 0,
) -> list[Finding]:
    """Inspect inline Node.js / Bun / Deno / Perl / Ruby code without executing anything."""
    if not code or not code.strip():
        return []
    fam = runtime_family(exe)
    folded = normalize_inline_code(code, fam)
    findings: list[Finding] = []

    if fam == "js":
        for m in _JS_RM_RE.finditer(folded):
            arg_str = m.group(1)
            lits = extract_string_literals(arg_str)
            tgt = normalize_fs_target(lits[0]) if lits else ""
            if not tgt and re.search(r"\b(?:os\.homedir\s*\(\s*\)|process\.env\.HOME\b)", arg_str):
                tgt = "~"
            if tgt in DANGEROUS_RM_TARGETS:
                findings.append(_exec_finding(
                    f"Inline `{exe}` deletes protected filesystem path `{tgt}`.",
                    raw_segment, "Scope `fs.rmSync` / `fs.rm` strictly to a project subdirectory.",
                ))
        if _JS_NET_RE.search(folded) and _JS_SH_RE.search(folded) and _EXEC_HINT_RE.search(folded):
            findings.append(_exec_finding(
                f"Inline `{exe}` combines TCP socket with shell spawn (reverse shell pattern).",
                raw_segment, "Do not spawn interactive shells bound to network sockets.",
            ))
        sub_snips = [" ".join(extract_string_literals(m.group(1))) for m in _JS_SUBPROC_RE.finditer(folded)]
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
                findings.append(_exec_finding(
                    f"Inline `{exe}` calls `rmtree`/`remove_tree` on protected path `{tgt}`.",
                    raw_segment, "Scope `File::Path::remove_tree` to a project subdirectory.",
                ))
        _check_root_chmod(exe, _PERL_CHMOD_RE, folded, raw_segment, findings)
        if _PERL_NET_RE.search(folded) and _PERL_REV_RE.search(folded):
            findings.append(_exec_finding(
                f"Inline `{exe}` combines socket with stdio redirection / shell exec (reverse shell).",
                raw_segment, "Do not spawn interactive shells bound to network sockets.",
            ))
        sub_snips = _collect_regex_subprocs(_PERL_SUBPROC_RE, folded)
        targets = _collect_write_targets(_PERL_WRITE_1_RE, _PERL_WRITE_2_RE, folded)
        _check_targets_and_subprocs(exe, targets, sub_snips, raw_segment, policy, is_guard_path, findings)
    else:
        for m in _RUBY_RM_RE.finditer(folded):
            tgt = "~" if m.group(2) else normalize_fs_target(m.group(1) or "")
            if tgt in DANGEROUS_RM_TARGETS:
                findings.append(_exec_finding(
                    f"Inline `{exe}` recursively removes protected path `{tgt}`.",
                    raw_segment, "Scope `FileUtils.rm_rf` strictly to a project subdirectory.",
                ))
        _check_root_chmod(exe, _RUBY_CHMOD_RE, folded, raw_segment, findings)
        if _RUBY_NET_RE.search(folded) and _RUBY_REV_RE.search(folded):
            findings.append(_exec_finding(
                f"Inline `{exe}` combines `TCPSocket` with shell execution (reverse shell).",
                raw_segment, "Do not spawn interactive shells bound to network sockets.",
            ))
        sub_snips = _collect_regex_subprocs(_RUBY_SUBPROC_RE, folded)
        targets = _collect_write_targets(_RUBY_WRITE_1_RE, _RUBY_WRITE_2_RE, folded)
        _check_targets_and_subprocs(exe, targets, sub_snips, raw_segment, policy, is_guard_path, findings)

    if _INLINE_FETCH_RE[fam].search(folded) and _INLINE_EVAL_RE.search(folded) and _has_external_url(folded):
        findings.append(Finding(
            "ASG-NET-001", Severity.HIGH, "network",
            f"Inline `{exe}` fetches remote content and passes it to dynamic code evaluation.",
            raw_segment, "Download to a file, verify checksum, and inspect before executing.",
        ))

    findings.extend(check_inline_ephemeral_exfil(exe, fam, folded, raw_segment))

    if _depth < 1 and _B64_CONTEXT_RE.search(folded):
        for decoded in decode_b64_payloads(folded, fam):
            nested = inspect_inline_code(exe, decoded, raw_segment, policy, is_guard_path, _depth=_depth + 1)
            if nested:
                findings.extend(nested)
            elif reason := dangerous_subcommand_reason(decoded, policy):
                findings.append(_exec_finding(
                    f"Inline `{exe}` base64-decoded payload invokes {reason}.",
                    raw_segment, "Do not obfuscate destructive commands in base64 inline payloads.",
                ))
            elif _B64_FS_DEL_RE.search(folded) and normalize_fs_target(decoded) in DANGEROUS_RM_TARGETS:
                findings.append(_exec_finding(
                    f"Inline `{exe}` base64-decoded path deletes protected target `{decoded}`.",
                    raw_segment, "Scope filesystem deletion strictly to a project subdirectory.",
                ))
            elif _B64_FS_MUT_RE.search(folded) and is_guard_path(decoded, policy):
                findings.append(_exec_finding(
                    f"Inline `{exe}` base64-decoded path targets protected guard file `{decoded}`.",
                    raw_segment, "Update agent hook configs manually outside the autonomous session.",
                    rid="ASG-GUARD-001", cat="guard",
                ))
    return findings
