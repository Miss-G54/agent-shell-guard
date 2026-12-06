"""Filesystem, block-device, Git, and inline-interpreter destructive rules."""
from __future__ import annotations

import ast
import posixpath
import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.rules_git import check_git_segment
from agent_shell_guard.tokenizer import ParsedSegment

_DANGEROUS_RM_TARGETS = frozenset(
    {
        "/",
        "/*",
        "~",
        "~/*",
        "$HOME",
        "${HOME}",
        "$HOME/*",
        "${HOME}/*",
        ".",
        "..",
        "*",
        "/etc",
        "/usr",
        "/var",
        "/bin",
        "/sbin",
        "/boot",
        "/lib",
        "/lib64",
        "/home",
        "/root",
        "/opt",
        "/srv",
    }
)
_ROOT_PERM_TARGETS = frozenset({"/", "/*", "/etc", "/usr", "/var", "/bin", "/sbin", "/boot"})
_BLOCK_DEV_RE = re.compile(
    r"^/dev/(?:sd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?"
    r"|hd[a-z]\d*|mmcblk\d+(?:p\d+)?|md\d+|disk\d+)$"
)
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_NON_PY_INLINE_BINS = frozenset({"node", "perl", "ruby"})
_INLINE_DESTRUCTIVE_RE = re.compile(
    r"(?:shutil\.rmtree\s*\(\s*['\"](?:/|/\*|/etc|/usr|/var|/home|~)['\"]"
    r"|rmSync\s*\(\s*['\"](?:/|/\*|/etc|/usr|/var|/home|~)['\"]"
    r"|(?:os\.system|subprocess\.(?:run|Popen|call|check_call|check_output))\s*\([^)]*"
    r"(?:rm\s+-[a-zA-Z]*r[a-zA-Z]*\s+/|docker['\",\s]+(?:system|container|volume)['\",\s]+prune"
    r"|docker['\",\s]+(?:rm|stop|kill)['\",\s]+.*docker\s+ps|mkfs|wipefs|dd\s+if=))"
)
_SHELL_DANGER_SNIPPET_RE = re.compile(
    r"(?:rm\s+-[a-zA-Z]*r[a-zA-Z]*\s+(?:/+|/\*|~|\$HOME)(?:$|[\s;|&'\"])"
    r"|docker\s+(?:system|container|volume)\s+prune"
    r"|docker\s+(?:rm|stop|kill)\b.*docker\s+ps|\bmkfs(?:\.\w+)?\b|\bwipefs\b|\bdd\b[^\n]*of=/dev/)"
)


def _normalize_fs_target(tok: str) -> str:
    raw = tok.strip()
    if not raw:
        return ""
    if raw in ("~", "~/*", "$HOME", "${HOME}", "$HOME/*", "${HOME}/*", "*"):
        return raw
    if raw.startswith("/") or "/." in raw or raw in (".", ".."):
        had_glob_star = raw.endswith("/*")
        norm = posixpath.normpath(raw[:-2] if had_glob_star else raw)
        if norm.startswith("//"):
            norm = "/" + norm.lstrip("/")
        if had_glob_star and norm == "/":
            return "/*"
        return norm
    return raw.rstrip("/") or "/"


def _has_recursive_flag(args: tuple[str, ...], *, uppercase_only: bool = False) -> bool:
    for tok in args:
        if tok == "--":
            break
        if tok == "--recursive":
            return True
        if tok.startswith("-") and not tok.startswith("--"):
            chars = tok[1:]
            if "R" in chars or (not uppercase_only and "r" in chars):
                return True
    return False


def _extract_inline_code(is_python: bool, args: tuple[str, ...]) -> str:
    flag = "-c" if is_python else "-e"
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok in (flag, "--eval") and i + 1 < len(args):
            return args[i + 1]
        i += 1
    return ""


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_cmd_string(node: ast.AST) -> str | None:
    s = _const_str(node)
    if s is not None:
        return s
    if isinstance(node, (ast.List, ast.Tuple)):
        parts: list[str] = []
        for el in node.elts:
            es = _const_str(el)
            if es is None:
                return None
            parts.append(es)
        return " ".join(parts)
    return None


def _is_dangerous_python_ast(code: str) -> bool:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return bool(_INLINE_DESTRUCTIVE_RE.search(code))

    mod_aliases: dict[str, str] = {}
    fn_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod_aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                fn_aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fq = ""
        if isinstance(node.func, ast.Name):
            fq = fn_aliases.get(node.func.id, node.func.id)
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            mod = mod_aliases.get(node.func.value.id, node.func.value.id)
            fq = f"{mod}.{node.func.attr}"

        if fq in ("shutil.rmtree", "os.removedirs") and node.args:
            arg0 = _const_str(node.args[0])
            if arg0 and _normalize_fs_target(arg0) in _DANGEROUS_RM_TARGETS:
                return True
        if fq in (
            "os.system",
            "os.popen",
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        ) and node.args:
            cmd_str = _const_cmd_string(node.args[0])
            if cmd_str and _SHELL_DANGER_SNIPPET_RE.search(cmd_str):
                return True
    return False


def _check_block_device_wipe(seg: ParsedSegment) -> Finding | None:
    exe = seg.executable
    if exe == "dd":
        for tok in seg.args:
            if tok.startswith("of="):
                dest = tok.split("=", 1)[1]
                if _BLOCK_DEV_RE.match(dest):
                    return Finding(
                        "ASG-FS-002",
                        Severity.CRITICAL,
                        "filesystem",
                        f"Raw block-device write (`dd {tok}`) can destroy disk partitions.",
                        seg.raw,
                        "Write to a scoped regular file instead of a raw `/dev/*` block device.",
                    )
    elif exe == "mkfs" or exe.startswith("mkfs.") or exe == "wipefs":
        return Finding(
            "ASG-FS-002",
            Severity.CRITICAL,
            "filesystem",
            f"Disk formatting/signature wipe command (`{exe}`) can destroy mounted filesystems.",
            seg.raw,
            "Do not format or wipe block devices from an autonomous agent shell.",
        )
    elif exe == "shred" and any(_BLOCK_DEV_RE.match(t) for t in seg.args):
        return Finding(
            "ASG-FS-002",
            Severity.CRITICAL,
            "filesystem",
            "Shredding a raw block device permanently destroys disk data.",
            seg.raw,
            "Target only specific temporary files, never `/dev/*` block devices.",
        )
    return None


def check_filesystem_and_git_rules(segments: list[ParsedSegment]) -> list[Finding]:
    findings: list[Finding] = []
    for seg in segments:
        exe = seg.executable
        if exe == "rm":
            targets: list[str] = []
            stop_opts = False
            for tok in seg.args:
                if not stop_opts and tok == "--":
                    stop_opts = True
                    continue
                if stop_opts or not tok.startswith("-"):
                    targets.append(_normalize_fs_target(tok))
            if _has_recursive_flag(seg.args):
                for tgt in targets:
                    if tgt in _DANGEROUS_RM_TARGETS:
                        findings.append(
                            Finding(
                                "ASG-FS-001",
                                Severity.CRITICAL,
                                "filesystem",
                                f"Catastrophic recursive `rm` targeting `{tgt}`.",
                                seg.raw,
                                "Use a specific subdirectory path inside the project workspace.",
                            )
                        )
                        break

        elif exe == "chmod":
            if (
                _has_recursive_flag(seg.args, uppercase_only=True)
                and any(t in ("777", "000", "a+rwx") for t in seg.args)
                and any(
                    _normalize_fs_target(t) in _ROOT_PERM_TARGETS
                    for t in seg.args
                    if not t.startswith("-")
                )
            ):
                findings.append(
                    Finding(
                        "ASG-FS-001",
                        Severity.CRITICAL,
                        "filesystem",
                        "Recursive `chmod` with destructive mode on system root breaks host security.",
                        seg.raw,
                        "Scope permissions strictly to a project directory with least privilege.",
                    )
                )

        elif exe == "chown":
            if _has_recursive_flag(seg.args, uppercase_only=True) and any(
                _normalize_fs_target(t) in _ROOT_PERM_TARGETS for t in seg.args if not t.startswith("-")
            ):
                findings.append(
                    Finding(
                        "ASG-FS-001",
                        Severity.CRITICAL,
                        "filesystem",
                        "Recursive `chown` targeting system root directory breaks host ownership.",
                        seg.raw,
                        "Scope ownership changes strictly to an application directory.",
                    )
                )

        elif exe == "find" and "-delete" in seg.args:
            roots: list[str] = []
            for tok in seg.args:
                if tok.startswith("-") or tok in ("!", "(", ")"):
                    break
                roots.append(_normalize_fs_target(tok))
            if not roots:
                roots.append(".")
            if any(r in _DANGEROUS_RM_TARGETS for r in roots):
                findings.append(
                    Finding(
                        "ASG-FS-001",
                        Severity.CRITICAL,
                        "filesystem",
                        f"`find -delete` targeting protected root `{roots[0]}` can wipe host files.",
                        seg.raw,
                        "Scope `find -delete` to a specific project subdirectory.",
                    )
                )

        elif exe == "git" and seg.args:
            git_f = check_git_segment(seg)
            if git_f:
                findings.append(git_f)

        elif _PYTHON_BIN_RE.match(exe):
            code = _extract_inline_code(True, seg.args)
            if code and _is_dangerous_python_ast(code):
                findings.append(
                    Finding(
                        "ASG-EXEC-001",
                        Severity.CRITICAL,
                        "execution",
                        f"Inline `{exe}` one-liner invokes catastrophic filesystem or Docker wipe.",
                        seg.raw,
                        "Avoid destructive one-liners; run audited scoped scripts instead.",
                    )
                )

        elif exe in _NON_PY_INLINE_BINS:
            code = _extract_inline_code(False, seg.args)
            if code and _INLINE_DESTRUCTIVE_RE.search(code):
                findings.append(
                    Finding(
                        "ASG-EXEC-001",
                        Severity.CRITICAL,
                        "execution",
                        f"Inline `{exe}` one-liner invokes catastrophic filesystem or Docker wipe.",
                        seg.raw,
                        "Avoid destructive one-liners; run audited scoped scripts instead.",
                    )
                )

        else:
            dev_f = _check_block_device_wipe(seg)
            if dev_f:
                findings.append(dev_f)

    return findings
