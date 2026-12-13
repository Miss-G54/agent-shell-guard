"""Agent hook and policy guard-tampering detection (`ASG-GUARD-001`)."""
from __future__ import annotations

import posixpath
import re

from agent_shell_guard.models import Finding, GuardPolicy, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_DEFAULT_GUARD_SUFFIXES = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks.json",
    ".gemini/settings.json",
    ".gemini/settings.local.json",
    ".agents/hooks.json",
    ".cursor/hooks.json",
    ".cursor/settings.json",
    ".codex/hooks.json",
    ".opencode/hooks.json",
    ".windsurf/hooks.json",
    ".windsurf/settings.json",
    ".cline/hooks.json",
    ".kiro/hooks.json",
    ".github/hooks.json",
    ".openworker/config.toml",
    ".config/coworker/config.toml",
    "openworker/config.toml",
    ".agent-shell-guard.toml",
    ".agent-shell-guard.json",
    ".agent-shell-guard.yml",
    ".agent-shell-guard.yaml",
    "agent-shell-guard.toml",
    "agent-shell-guard.json",
    ".asg.toml",
    ".asg.yml",
    ".asg.yaml",
    ".asg.json",
)
_DEFAULT_GUARD_DIRS = (
    ".claude",
    ".gemini",
    ".agents",
    ".cursor",
    ".codex",
    ".opencode",
    ".windsurf",
)
_WRITE_VERBS = frozenset(
    {
        "rm",
        "mv",
        "cp",
        "tee",
        "truncate",
        "unlink",
        "shred",
        "chmod",
        "chown",
        "ln",
        "install",
        "dd",
        "sponge",
        "patch",
        "ed",
        "ex",
        "chattr",
        "setfacl",
        "set-content",
        "add-content",
        "clear-content",
        "out-file",
        "remove-item",
        "rename-item",
        "move-item",
        "copy-item",
        "set-itemproperty",
        "new-item",
    }
)
_PS_GUARD_WRITE_RE = re.compile(
    r"\b(?:set-content|add-content|clear-content|out-file|remove-item|"
    r"rename-item|move-item|copy-item|set-itemproperty|new-item)\b",
    re.IGNORECASE,
)
_REDIR_TARGET_RE = re.compile(
    r"(?:^|[\s0-9&])(?:>>?|&>>?|>\||<>)\s*['\"]?([^\s'\"|;&<>]+)['\"]?"
)
_GIT_MUTATE_SUBS = frozenset({"rm", "mv", "checkout", "restore"})


def _norm_path_for_match(raw_path: str) -> str:
    cleaned = raw_path.strip().strip("'\"").replace("\\", "/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return posixpath.normpath(cleaned) if cleaned else ""


def is_protected_guard_path(raw_path: str, policy: GuardPolicy) -> bool:
    """Return True if raw_path points at an agent hook/settings/policy file or custom protected path."""
    norm = _norm_path_for_match(raw_path)
    if not norm:
        return False
    lower = norm.lower()
    for suffix in _DEFAULT_GUARD_SUFFIXES:
        if lower == suffix or lower.endswith(f"/{suffix}"):
            return True
    for custom in policy.protected_paths:
        cnorm = _norm_path_for_match(custom)
        if not cnorm:
            continue
        if norm == cnorm or norm.endswith(f"/{cnorm.lstrip('/')}"):
            return True
    return False


def _is_protected_guard_dir(raw_path: str) -> bool:
    norm = _norm_path_for_match(raw_path)
    if not norm:
        return False
    lower = norm.lower()
    return any(lower == d or lower.endswith(f"/{d}") for d in _DEFAULT_GUARD_DIRS)


def _is_in_place_editor(seg: ParsedSegment) -> bool:
    if seg.executable == "sed":
        return any(
            t in ("-i", "--in-place")
            or t.startswith("--in-place=")
            or (t.startswith("-i") and len(t) > 1)
            for t in seg.args
        )
    if seg.executable in ("perl", "ruby"):
        return any(t == "-i" or t.startswith("-i") for t in seg.args)
    if seg.executable in ("awk", "gawk"):
        for idx, tok in enumerate(seg.args):
            if tok == "-i" and idx + 1 < len(seg.args) and seg.args[idx + 1] == "inplace":
                return True
            if tok.startswith("-i") and "inplace" in tok[2:]:
                return True
    return False


def _downloader_guard_target(seg: ParsedSegment, policy: GuardPolicy) -> str:
    exe = seg.executable
    args = seg.args
    if exe == "curl":
        flags = ("-o", "--output")
    elif exe == "wget":
        flags = ("-O", "--output-document")
    else:
        return ""
    for idx, tok in enumerate(args):
        cand = ""
        if tok in flags and idx + 1 < len(args):
            cand = args[idx + 1]
        elif tok.startswith(f"{flags[1]}="):
            cand = tok.split("=", 1)[1]
        elif tok.startswith(flags[0]) and len(tok) > 2:
            cand = tok[2:]
        if cand and is_protected_guard_path(cand, policy):
            return cand
    return ""


def _git_guard_target(seg: ParsedSegment, policy: GuardPolicy) -> str:
    if seg.executable != "git" or not seg.args:
        return ""
    sub_idx = 0
    while sub_idx < len(seg.args) and seg.args[sub_idx].startswith("-"):
        if seg.args[sub_idx] in ("-C", "-c", "--git-dir", "--work-tree"):
            sub_idx += 2
        else:
            sub_idx += 1
    if sub_idx >= len(seg.args) or seg.args[sub_idx] not in _GIT_MUTATE_SUBS:
        return ""
    for tok in seg.args[sub_idx + 1 :]:
        if tok == "--" or tok.startswith("-"):
            continue
        if is_protected_guard_path(tok, policy):
            return tok
    return ""


def _guard_dir_tamper_target(seg: ParsedSegment) -> str:
    exe = seg.executable
    args = seg.args
    if exe == "rm":
        has_rec = any(
            t == "--recursive"
            or (t.startswith("-") and not t.startswith("--") and ("r" in t[1:] or "R" in t[1:]))
            for t in args
        )
        if not has_rec:
            return ""
        for tok in args:
            if not tok.startswith("-") and _is_protected_guard_dir(tok):
                return tok
    elif exe in ("rmdir", "chmod", "chown"):
        for tok in args:
            if not tok.startswith("-") and _is_protected_guard_dir(tok):
                return tok
    elif exe == "mv":
        has_t = any(t in ("-t", "--target-directory") or t.startswith("--target-directory=") for t in args)
        pos: list[str] = []
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                pos.extend(args[i + 1 :])
                break
            if tok in ("-t", "--target-directory", "-S", "--suffix"):
                i += 2
                continue
            if not tok.startswith("-"):
                pos.append(tok)
            i += 1
        sources = pos if has_t else (pos[:-1] if len(pos) >= 2 else [])
        for src in sources:
            if _is_protected_guard_dir(src):
                return src
    return ""


def check_guard_tampering(
    segments: list[ParsedSegment],
    policy: GuardPolicy,
    command: str = "",
) -> list[Finding]:
    """Detect shell commands modifying or removing agent hook/policy configs (`ASG-GUARD-001`)."""
    findings: list[Finding] = []
    for seg in segments:
        hit_path = ""
        for m in _REDIR_TARGET_RE.finditer(seg.raw):
            cand = m.group(1)
            if is_protected_guard_path(cand, policy):
                hit_path = cand
                break
        if not hit_path and (seg.executable.lower() in _WRITE_VERBS or _is_in_place_editor(seg)):
            for tok in seg.args:
                if tok.startswith("-") and not tok.startswith("of="):
                    continue
                cand = tok.split("=", 1)[1] if tok.startswith("of=") else tok
                if is_protected_guard_path(cand, policy):
                    hit_path = cand
                    break
        if not hit_path:
            hit_path = _downloader_guard_target(seg, policy)
        if not hit_path:
            hit_path = _git_guard_target(seg, policy)
        if not hit_path:
            hit_path = _guard_dir_tamper_target(seg)
        if hit_path:
            findings.append(
                Finding(
                    "ASG-GUARD-001",
                    Severity.CRITICAL,
                    "guard",
                    f"Modifying or removing agent hook configuration `{hit_path}` can disable safety guards.",
                    seg.raw,
                    "Update agent hook settings manually outside the autonomous shell session.",
                )
            )
    if not findings and command and _PS_GUARD_WRITE_RE.search(command):
        norm_cmd = command.replace("\\", "/").lower()
        custom_suffixes = tuple(
            c for raw in policy.protected_paths if (c := _norm_path_for_match(raw).lower())
        )
        for suffix in _DEFAULT_GUARD_SUFFIXES + custom_suffixes:
            if suffix in norm_cmd:
                findings.append(
                    Finding(
                        "ASG-GUARD-001",
                        Severity.CRITICAL,
                        "guard",
                        (
                            f"PowerShell write targeting agent configuration `{suffix}` "
                            "can disable safety guards."
                        ),
                        command[:120],
                        "Update agent hook settings manually outside the autonomous shell session.",
                    )
                )
                break
    return findings
