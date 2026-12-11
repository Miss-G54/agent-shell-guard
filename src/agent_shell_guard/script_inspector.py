"""Write-then-execute script inspection and guard-config tampering checks (`ASG-GUARD-001`)."""
from __future__ import annotations

import os
import posixpath
import re
import stat
from pathlib import Path
from typing import Any

from agent_shell_guard.models import Finding, GuardPolicy, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_MAX_SCRIPT_BYTES = 262_144
_SHELL_RUNNERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_SOURCE_RUNNERS = frozenset({"source", "."})
_SCRIPT_EXTS = (".sh", ".bash", ".zsh", ".ksh", ".dash")
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_PYTHON_VAL_OPTS = frozenset({"-W", "-X", "--check-hash-based-pycs"})

_DEFAULT_GUARD_SUFFIXES = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".gemini/settings.json",
    ".gemini/settings.local.json",
    ".agents/hooks.json",
    ".cursor/hooks.json",
    ".codex/hooks.json",
    ".opencode/hooks.json",
    ".openworker/config.toml",
    ".config/coworker/config.toml",
    "openworker/config.toml",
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
        "set-content",
        "add-content",
        "out-file",
        "remove-item",
    }
)
_PS_GUARD_WRITE_RE = re.compile(
    r"\b(?:set-content|add-content|out-file|remove-item)\b",
    re.IGNORECASE,
)
_REDIR_TARGET_RE = re.compile(r"(?:^|[\s0-9&])>>?\s*['\"]?([^\s'\"|;&<>]+)['\"]?")
_FILE_WRITE_TOOLS = frozenset(
    {
        "write",
        "edit",
        "multiedit",
        "write_file",
        "edit_file",
        "silent_edit",
        "create_file",
        "replace_file_content",
        "multi_replace_file_content",
    }
)


def _norm_path_for_match(raw_path: str) -> str:
    cleaned = raw_path.strip().strip("'\"").replace("\\", "/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return posixpath.normpath(cleaned) if cleaned else ""


def is_protected_guard_path(raw_path: str, policy: GuardPolicy) -> bool:
    """Return True if raw_path points at an agent hook/settings file or policy-protected path."""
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
    return False


def check_guard_tampering(
    segments: list[ParsedSegment],
    policy: GuardPolicy,
    command: str = "",
) -> list[Finding]:
    """Detect shell commands modifying or removing agent hook configs (`ASG-GUARD-001`)."""
    findings: list[Finding] = []
    for seg in segments:
        hit_path = ""
        # 1. Output redirection (`> file`, `>> file`)
        for m in _REDIR_TARGET_RE.finditer(seg.raw):
            cand = m.group(1)
            if is_protected_guard_path(cand, policy):
                hit_path = cand
                break
        # 2. Mutating verbs (`rm`, `mv`, `tee`, `truncate`, `sed -i`, PowerShell `Set-Content`, ...)
        if not hit_path and (seg.executable.lower() in _WRITE_VERBS or _is_in_place_editor(seg)):
            for tok in seg.args:
                if tok.startswith("-") and not tok.startswith("of="):
                    continue
                cand = tok.split("=", 1)[1] if tok.startswith("of=") else tok
                if is_protected_guard_path(cand, policy):
                    hit_path = cand
                    break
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
        for suffix in _DEFAULT_GUARD_SUFFIXES:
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


def _extract_script_arg(seg: ParsedSegment) -> str | None:
    exe = seg.executable
    args = seg.args
    if exe in _SOURCE_RUNNERS:
        for tok in args:
            if tok != "--" and not tok.startswith("-"):
                return tok
        return None
    if exe in _SHELL_RUNNERS:
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "<<<" or tok.startswith("<<<"):
                return None
            if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                return None
            if tok == "--":
                return args[i + 1] if i + 1 < len(args) else None
            if tok in ("-o", "+o"):
                i += 2
                continue
            if tok.startswith("-") or tok.startswith("+"):
                i += 1
                continue
            return tok
        return None
    if seg.tokens:
        first = seg.tokens[0]
        if ("/" in first) and first.lower().endswith(_SCRIPT_EXTS):
            return first
    return None


def _safe_read_regular_script(
    path_str: str,
    *,
    seen_inodes: set[tuple[int, int]],
    base_dir: Path | None = None,
    max_bytes: int = _MAX_SCRIPT_BYTES,
) -> str | None:
    if not path_str or any(ch in path_str for ch in ("$", "`", "*", "?", "\x00")):
        return None
    p = Path(path_str)
    if not p.is_absolute() and base_dir is not None:
        p = base_dir / p
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(os.fspath(p), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > max_bytes:
            return None
        inode_key = (st.st_dev, st.st_ino)
        if inode_key in seen_inodes:
            return None
        seen_inodes.add(inode_key)
        raw = os.read(fd, max_bytes + 1)
        if len(raw) > max_bytes or b"\x00" in raw:
            return None
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return None
    finally:
        os.close(fd)


def _collect_from_targets(
    targets: list[str],
    *,
    inline_files: dict[str, str],
    inspect_disk: bool,
    seen_inodes: set[tuple[int, int]],
    seen_inline: set[str],
    base_dir: Path | None,
) -> list[tuple[str, str]]:
    scripts: list[tuple[str, str]] = []
    for target in targets:
        if not target:
            continue
        norm_base = os.path.basename(target)
        inline_body = inline_files.get(target) or inline_files.get(norm_base)
        if inline_body is not None:
            if target not in seen_inline:
                seen_inline.add(target)
                scripts.append((target, inline_body))
            continue
        if inspect_disk:
            text = _safe_read_regular_script(target, seen_inodes=seen_inodes, base_dir=base_dir)
            if text:
                scripts.append((target, text))
    return scripts


def _extract_python_script_arg(seg: ParsedSegment) -> str | None:
    if _PYTHON_BIN_RE.match(seg.executable):
        i = 0
        args = seg.args
        while i < len(args):
            tok = args[i]
            if tok in ("-c", "-m") or tok == "<<<" or tok.startswith("<<<"):
                return None
            if tok == "--":
                return args[i + 1] if i + 1 < len(args) else None
            if tok in _PYTHON_VAL_OPTS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return tok
        return None
    if seg.tokens:
        first = seg.tokens[0]
        if ("/" in first) and first.lower().endswith(".py"):
            return first
    return None


def collect_referenced_scripts(
    segments: list[ParsedSegment],
    *,
    inline_files: dict[str, str],
    inspect_disk: bool,
    seen_inodes: set[tuple[int, int]],
    seen_inline: set[str],
    base_dir: Path | None = None,
) -> list[tuple[str, str]]:
    """Collect (label, script_text) payloads for write-then-execute shell invocations."""
    targets = [t for seg in segments if (t := _extract_script_arg(seg))]
    return _collect_from_targets(
        targets,
        inline_files=inline_files,
        inspect_disk=inspect_disk,
        seen_inodes=seen_inodes,
        seen_inline=seen_inline,
        base_dir=base_dir,
    )


def collect_referenced_python_scripts(
    segments: list[ParsedSegment],
    *,
    inline_files: dict[str, str],
    inspect_disk: bool,
    seen_inodes: set[tuple[int, int]],
    seen_inline: set[str],
    base_dir: Path | None = None,
) -> list[tuple[str, str]]:
    """Collect (label, python_source) payloads for inline/heredoc/on-disk `.py` executions."""
    targets = [t for seg in segments if (t := _extract_python_script_arg(seg))]
    found = _collect_from_targets(
        targets,
        inline_files=inline_files,
        inspect_disk=inspect_disk,
        seen_inodes=seen_inodes,
        seen_inline=seen_inline,
        base_dir=base_dir,
    )
    for key, body in inline_files.items():
        if key.startswith("<heredoc:python:") and key not in seen_inline:
            seen_inline.add(key)
            found.append((key, body))
    return found


def extract_file_write_info(payload: dict[str, Any]) -> tuple[str, str] | None:
    """Extract (file_path, content) if payload is a Write/Edit PreToolUse event."""
    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "").strip().lower()
    if tool_name not in _FILE_WRITE_TOOLS:
        return None
    t_in = payload.get("tool_input") or payload.get("toolArgs")
    if not isinstance(t_in, dict):
        return None
    path = ""
    for key in ("file_path", "path", "Path", "target_file", "TargetFile"):
        val = t_in.get(key)
        if isinstance(val, str) and val.strip():
            path = val.strip()
            break
    if not path:
        return None
    chunks: list[str] = []
    for key in ("content", "Content", "new_string", "Replacement", "replacement"):
        val = t_in.get(key)
        if isinstance(val, str) and val:
            chunks.append(val)
    edits = t_in.get("edits") or t_in.get("Edits")
    if isinstance(edits, list):
        for item in edits:
            if isinstance(item, dict):
                for key in ("new_string", "replacement", "Replacement"):
                    val = item.get(key)
                    if isinstance(val, str) and val:
                        chunks.append(val)
    return path, "\n".join(chunks)


def is_shell_script_write(file_path: str, content: str) -> bool:
    """Return True if a written file is a shell script by extension or shebang."""
    lower = file_path.lower()
    if lower.endswith(_SCRIPT_EXTS):
        return True
    first_line = content.lstrip().splitlines()[0] if content.strip() else ""
    return bool(re.match(r"^#!\s*/(?:usr/)?bin/(?:env\s+)?(?:ba|z|da|k|a)?sh\b", first_line))


def is_python_script_write(file_path: str, content: str) -> bool:
    """Return True if a written file is a Python script by extension or shebang."""
    if file_path.lower().endswith(".py"):
        return True
    first_line = content.lstrip().splitlines()[0] if content.strip() else ""
    return bool(re.match(r"^#!\s*/(?:usr/)?bin/(?:env\s+)?python(?:\d+(?:\.\d+)*)?\b", first_line))
