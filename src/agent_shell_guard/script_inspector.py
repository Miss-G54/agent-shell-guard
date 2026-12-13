"""Write-then-execute script inspection and guard-config tampering checks (`ASG-GUARD-001`)."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from agent_shell_guard.guard_tamper import (
    _norm_path_for_match,
    check_guard_tampering,
    is_protected_guard_path,
)
from agent_shell_guard.rules_inline_eval import INLINE_EVAL_BIN_RE
from agent_shell_guard.tokenizer import ParsedSegment

_MAX_SCRIPT_BYTES = 262_144
_SHELL_RUNNERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_SOURCE_RUNNERS = frozenset({"source", "."})
_SCRIPT_EXTS = (".sh", ".bash", ".zsh", ".ksh", ".dash")
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_PYTHON_VAL_OPTS = frozenset({"-W", "-X", "--check-hash-based-pycs"})
_INLINE_SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".ts", ".pl", ".rb")
_INLINE_EVAL_FLAGS = frozenset({"-e", "--eval", "-p", "--print", "-E", "eval"})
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


def _extract_stdin_redir(args: tuple[str, ...]) -> str | None:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "<" and i + 1 < len(args):
            return args[i + 1]
        if tok.startswith("<") and not tok.startswith("<<") and len(tok) > 1:
            return tok[1:]
        i += 1
    return None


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
            if tok.startswith(("--rcfile=", "--init-file=")):
                return tok.split("=", 1)[1]
            if tok in ("--rcfile", "--init-file") and i + 1 < len(args):
                return args[i + 1]
            if tok == "<" and i + 1 < len(args):
                return args[i + 1]
            if tok.startswith("<") and not tok.startswith("<<") and len(tok) > 1:
                return tok[1:]
            if tok == "--":
                return args[i + 1] if i + 1 < len(args) else None
            if tok in ("-o", "+o"):
                i += 2
                continue
            if tok.startswith("-") or tok.startswith("+"):
                i += 1
                continue
            return tok
        return _extract_stdin_redir(args)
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
            if tok == "<" and i + 1 < len(args):
                return args[i + 1]
            if tok.startswith("<") and not tok.startswith("<<") and len(tok) > 1:
                return tok[1:]
            if tok == "--":
                return args[i + 1] if i + 1 < len(args) else None
            if tok in _PYTHON_VAL_OPTS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return tok
        return _extract_stdin_redir(args)
    if seg.tokens:
        first = seg.tokens[0]
        if ("/" in first) and first.lower().endswith(".py"):
            return first
    return None


def _extract_inline_runtime_script(seg: ParsedSegment) -> tuple[str, str] | None:
    exe = seg.executable
    if not INLINE_EVAL_BIN_RE.match(exe):
        return None
    i = 0
    args = seg.args
    while i < len(args):
        tok = args[i]
        if tok in _INLINE_EVAL_FLAGS or tok == "<<<" or tok.startswith("<<<"):
            return None
        if tok == "<" and i + 1 < len(args):
            return exe, args[i + 1]
        if tok.startswith("<") and not tok.startswith("<<") and len(tok) > 1:
            return exe, tok[1:]
        if tok == "--":
            return (exe, args[i + 1]) if i + 1 < len(args) else None
        if tok.startswith("-"):
            i += 1
            continue
        if tok.lower().endswith(_INLINE_SCRIPT_EXTS) or "/" in tok:
            return exe, tok
        return None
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


def collect_referenced_inline_scripts(
    segments: list[ParsedSegment],
    *,
    inline_files: dict[str, str],
    inspect_disk: bool,
    seen_inodes: set[tuple[int, int]],
    seen_inline: set[str],
    base_dir: Path | None = None,
) -> list[tuple[str, str, str]]:
    """Collect (exe, label, code) payloads for Node/Bun/Deno/Perl/Ruby heredocs and scripts."""
    found: list[tuple[str, str, str]] = []
    for key, body in inline_files.items():
        if key.startswith("<heredoc:inline:") and key not in seen_inline:
            parts = key.split(":")
            exe = parts[2] if len(parts) >= 4 else "node"
            seen_inline.add(key)
            found.append((exe, key, body))
    for seg in segments:
        hit = _extract_inline_runtime_script(seg)
        if not hit:
            continue
        exe, target = hit
        for label, body in _collect_from_targets(
            [target],
            inline_files=inline_files,
            inspect_disk=inspect_disk,
            seen_inodes=seen_inodes,
            seen_inline=seen_inline,
            base_dir=base_dir,
        ):
            found.append((exe, label, body))
    return found


def extract_file_write_info(payload: dict[str, Any]) -> tuple[str, str] | None:
    """Extract (file_path, content) if payload is a Write/Edit PreToolUse event."""
    tcall = payload.get("toolCall")
    raw_name = payload.get("tool_name") or payload.get("toolName")
    if not raw_name and isinstance(tcall, dict):
        raw_name = tcall.get("name") or tcall.get("toolName")
    tool_name = str(raw_name or "").strip().lower()
    if tool_name not in _FILE_WRITE_TOOLS:
        return None
    t_in: Any = payload.get("tool_input")
    if t_in is None:
        if "toolArgs" in payload:
            t_in = payload.get("toolArgs")
        elif isinstance(tcall, dict):
            t_in = tcall.get("args")
    if isinstance(t_in, str):
        try:
            t_in = json.loads(t_in)
        except json.JSONDecodeError:
            return None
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


def detect_inline_script_runtime(file_path: str, content: str) -> str | None:
    """Return runtime name ('node'|'perl'|'ruby') if a written file targets an inline-eval runtime."""
    lower = file_path.lower()
    if lower.endswith((".js", ".mjs", ".cjs", ".ts")):
        return "node"
    if lower.endswith(".pl"):
        return "perl"
    if lower.endswith(".rb"):
        return "ruby"
    first_line = content.lstrip().splitlines()[0] if content.strip() else ""
    m = re.match(r"^#!\s*/(?:usr/)?bin/(?:env\s+)?(node|nodejs|bun|deno|perl|ruby)\b", first_line)
    return m.group(1) if m else None


__all__ = [
    "_norm_path_for_match",
    "check_guard_tampering",
    "collect_referenced_inline_scripts",
    "collect_referenced_python_scripts",
    "collect_referenced_scripts",
    "detect_inline_script_runtime",
    "extract_file_write_info",
    "is_protected_guard_path",
    "is_python_script_write",
    "is_shell_script_write",
]
