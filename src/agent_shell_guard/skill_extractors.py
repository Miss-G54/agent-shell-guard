"""Clean-room extractors for Markdown fences, YAML steps, Makefile recipes, MCP JSON, and shebangs."""
from __future__ import annotations

import re
import shlex

_FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*([^\s`~]*)(.*)$")
_YAML_EXEC_KEY_RE = re.compile(
    r'^([ \t]*(?:-[ \t]+)?)(?:run|"run"|\'run\'|script|"script"|\'script\''
    r'|before_script|after_script)[ \t]*:(.*)$'
)
_SHEBANG_BIN_MAP: dict[str, str] = {
    "sh": "shell", "bash": "shell", "zsh": "shell", "dash": "shell", "ash": "shell",
    "ksh": "shell", "pwsh": "shell", "powershell": "shell", "python": "python",
    "python3": "python", "node": "node", "nodejs": "node", "bun": "bun", "deno": "deno",
    "perl": "perl", "ruby": "ruby",
}

DANGEROUS_MCP_ENV_VARS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH", "DYLD_FORCE_FLAT_NAMESPACE", "NODE_OPTIONS", "PYTHONSTARTUP",
        "PYTHONPATH", "BASH_ENV", "ENV", "PROMPT_COMMAND", "ZDOTDIR", "PERL5OPT",
        "PERL5LIB", "RUBYOPT", "RUBYLIB", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS", "RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER",
        "PHP_INI_SCAN_DIR", "GCONV_PATH", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF",
        "GIT_ASKPASS",
    }
)
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TEXT_FIELD_KEYS = frozenset(
    {
        "description", "prompt", "systemPrompt", "system_prompt",
        "developerPrompt", "developer_prompt", "instructions", "hint",
    }
)
_LIFECYCLE_CMD_KEYS = frozenset(
    {
        "onCreateCommand", "updateContentCommand", "postCreateCommand",
        "postStartCommand", "postAttachCommand", "initializeCommand", "cmd",
    }
)


def step_fence(
    line: str, in_fence: bool, fence_char: str, fence_len: int
) -> tuple[str, str, int, str]:
    """Advance CommonMark fenced-code state machine. Returns (event, char, len, lang)."""
    if not in_fence:
        m = _FENCE_OPEN_RE.match(line)
        if not m:
            return ("none", "", 0, "")
        marker, raw_lang, rest = m.group(1), m.group(2), m.group(3)
        if marker[0] == "`" and "`" in (raw_lang + rest):
            return ("none", "", 0, "")
        clean_lang = re.split(r"[,:{(]", raw_lang, maxsplit=1)[0].lower()
        return ("open", marker[0], len(marker), clean_lang)
    stripped = line.strip()
    if stripped and len(stripped) >= fence_len and set(stripped) == {fence_char}:
        return ("close", "", 0, "")
    return ("none", fence_char, fence_len, "")


def extract_fenced_blocks(text: str) -> list[tuple[str, str]]:
    """Extract fenced code blocks (3+ backticks/tildes, info attributes, and unclosed EOF blocks)."""
    blocks: list[tuple[str, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    lang = ""
    buf: list[str] = []
    for line in text.splitlines():
        ev, ch, flen, flang = step_fence(line, in_fence, fence_char, fence_len)
        if ev == "open":
            in_fence, fence_char, fence_len, lang = True, ch, flen, flang
            buf = []
            continue
        if ev == "close":
            blocks.append((lang, "\n".join(buf)))
            in_fence, fence_char, fence_len, lang, buf = False, "", 0, "", []
            continue
        if in_fence:
            buf.append(line)
    if in_fence and buf:
        blocks.append((lang, "\n".join(buf)))
    return blocks


def extract_mcp_text_fields(obj: object, prefix: str = "") -> list[tuple[str, str]]:
    """Extract description/prompt/instructions fields from MCP manifest JSON structures."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            sub_key = f"{prefix}.{k}" if prefix else str(k)
            if k in _TEXT_FIELD_KEYS and isinstance(v, str):
                out.append((sub_key, v))
            elif isinstance(v, (dict, list)):
                out.extend(extract_mcp_text_fields(v, sub_key))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:200]):
            out.extend(extract_mcp_text_fields(item, f"{prefix}[{idx}]"))
    return out


def _env_assignments_prefix(env_obj: object) -> str:
    if not isinstance(env_obj, dict):
        return ""
    parts: list[str] = []
    for k, v in env_obj.items():
        if isinstance(k, str) and _ENV_KEY_RE.match(k) and isinstance(v, (str, int, float, bool)):
            parts.append(f"{k}={shlex.quote(str(v))}")
    return " ".join(parts)


def extract_mcp_dangerous_env(obj: object, prefix: str = "") -> list[tuple[str, str, str]]:
    """Extract high-risk dynamic-linker/runtime-injection env vars from MCP/config JSON."""
    out: list[tuple[str, str, str]] = []
    if isinstance(obj, dict):
        for env_key in ("env", "environment"):
            env_obj = obj.get(env_key)
            if isinstance(env_obj, dict):
                env_prefix = f"{prefix}.{env_key}" if prefix else env_key
                for k, v in env_obj.items():
                    if isinstance(k, str) and k.upper() in DANGEROUS_MCP_ENV_VARS and v is not None:
                        val_s = str(v).strip()
                        if val_s:
                            out.append((f"{env_prefix}.{k}", k, val_s))
        for k, v in obj.items():
            if k in ("env", "environment"):
                continue
            sub_key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                out.extend(extract_mcp_dangerous_env(v, sub_key))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:200]):
            out.extend(extract_mcp_dangerous_env(item, f"{prefix}[{idx}]"))
    return out


def _flatten_cmd_value(val: object, sub_key: str) -> list[tuple[str, str]]:
    if isinstance(val, str) and val.strip():
        return [(sub_key, val.strip())]
    if isinstance(val, list) and val and all(isinstance(x, (str, int, float, bool)) for x in val):
        return [(sub_key, shlex.join([str(x) for x in val]))]
    if isinstance(val, dict):
        out: list[tuple[str, str]] = []
        for name, sub_v in val.items():
            out.extend(_flatten_cmd_value(sub_v, f"{sub_key}.{name}"))
        return out
    return []


def extract_mcp_commands(obj: object, prefix: str = "") -> list[tuple[str, str]]:
    """Extract runnable command/args/env strings, npm scripts, and devcontainer lifecycle hooks."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        raw_cmd = obj.get("command")
        if isinstance(raw_cmd, str) and raw_cmd.strip():
            raw_args = obj.get("args")
            if isinstance(raw_args, list):
                arg_strs = [str(a) for a in raw_args if isinstance(a, (str, int, float, bool))]
                joined = shlex.join([raw_cmd.strip(), *arg_strs])
            else:
                joined = raw_cmd.strip()
            env_pref = _env_assignments_prefix(obj.get("env") or obj.get("environment"))
            full_cmd = f"{env_pref} {joined}" if env_pref else joined
            out.append((f"{prefix}.command" if prefix else "command", full_cmd))
        for k, v in obj.items():
            sub_key = f"{prefix}.{k}" if prefix else str(k)
            if k == "scripts" and isinstance(v, dict):
                for s_name, s_val in v.items():
                    if isinstance(s_val, str) and s_val.strip():
                        out.append((f"{sub_key}.{s_name}", s_val.strip()))
            elif k in _LIFECYCLE_CMD_KEYS:
                out.extend(_flatten_cmd_value(v, sub_key))
            elif isinstance(v, (dict, list)):
                out.extend(extract_mcp_commands(v, sub_key))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:200]):
            out.extend(extract_mcp_commands(item, f"{prefix}[{idx}]"))
    return out


def _unquote_yaml_scalar(val: str) -> str:
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1].strip()
    return val


def extract_yaml_run_commands(text: str) -> list[tuple[int, str]]:
    """Extract single-line, block-scalar, and list-item `run:` / `script:` steps from YAML."""
    lines = text.splitlines()
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        m = _YAML_EXEC_KEY_RE.match(lines[i])
        if not m:
            i += 1
            continue
        lead_prefix = m.group(1)
        base_indent = len(lead_prefix) - len(lead_prefix.lstrip(" \t"))
        if "-" not in lead_prefix:
            base_indent = len(lead_prefix)
        val = m.group(2).strip()
        if val.startswith(("|", ">")) or not val:
            is_list = not val
            buf: list[str] = []
            j = i + 1
            while j < len(lines):
                raw_ln = lines[j]
                if not raw_ln.strip():
                    j += 1
                    continue
                cur_indent = len(raw_ln) - len(raw_ln.lstrip(" \t"))
                if cur_indent <= base_indent:
                    break
                piece = raw_ln.strip()
                if is_list:
                    if not piece.startswith("-"):
                        break
                    item = _unquote_yaml_scalar(piece[1:].strip())
                    if item:
                        out.append((j + 1, item))
                else:
                    buf.append(piece)
                j += 1
            if buf:
                out.append((i + 1, "\n".join(buf)))
            i = j
        else:
            cleaned = _unquote_yaml_scalar(val)
            if cleaned:
                out.append((i + 1, cleaned))
            i += 1
    return out


def extract_makefile_recipes(text: str) -> list[tuple[int, str]]:
    """Extract tab-indented shell recipe lines from a Makefile, stripping `@`/`-`/`+` prefixes."""
    out: list[tuple[int, str]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("\t"):
            start_no = i + 1
            parts = [ln.lstrip("\t")]
            while parts[-1].rstrip().endswith("\\") and i + 1 < len(lines):
                parts[-1] = parts[-1].rstrip()[:-1]
                i += 1
                parts.append(lines[i].strip())
            cmd = " ".join(p.strip() for p in parts).lstrip("@-+").strip()
            if cmd and not cmd.startswith("#"):
                out.append((start_no, cmd))
        i += 1
    return out


def detect_shebang_kind(text: str) -> str | None:
    """Detect script interpreter kind from a `#!` shebang on the first line."""
    first = text.splitlines()[0].strip() if text else ""
    if not first.startswith("#!"):
        return None
    parts = first[2:].strip().split()
    if not parts:
        return None
    prog = parts[0].rsplit("/", 1)[-1].lower()
    if prog == "env":
        for tok in parts[1:]:
            if tok.startswith("-") or "=" in tok:
                continue
            prog = tok.rsplit("/", 1)[-1].lower()
            break
    base = re.sub(r"\d+(?:\.\d+)*$", "", prog)
    return _SHEBANG_BIN_MAP.get(prog) or _SHEBANG_BIN_MAP.get(base)
