"""Git destructive history, config/env RCE, and transport option rules (`ASG-GIT-001/002`, `ASG-EXEC-001`)."""
from __future__ import annotations

import os
import re
import shlex

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_PROTECTED_BRANCHES = frozenset({"main", "master"})
_GIT_GLOBAL_VAL_OPTS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
)
_GIT_PUSH_VAL_OPTS = frozenset({"-o", "--push-option", "--repo", "--receive-pack", "--exec"})
_DANGEROUS_GIT_CONFIG_EXACT = frozenset({
    "core.sshcommand", "core.fsmonitor", "core.gitproxy", "core.pager", "core.editor",
    "core.askpass", "core.hookspath", "core.alternaterefscommand", "diff.external",
    "uploadpack.packobjectshook", "receive.fsck.badclient", "sequence.editor",
    "gpg.program", "gpg.ssh.program", "gpg.x509.program", "gpg.openpgp.program",
    "sendemail.sendmailcmd",
})
_GIT_CONFIG_VAL_OPTS = frozenset({"-f", "--file", "--blob", "--type"})
_GIT_CONFIG_READONLY_FLAGS = frozenset({
    "--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list",
    "--unset", "--unset-all", "--remove-section", "--rename-section", "-e", "--edit",
})
_GIT_EXEC_PACK_OPTS = ("--upload-pack", "--receive-pack", "--exec")
_STD_PACK_BINS = frozenset({"git-upload-pack", "git-receive-pack"})
_SHELL_META_RE = re.compile(
    r"[;|&`]|\$\(|\b(?:sh|bash|zsh|dash|curl|wget|python\d*|perl|ruby|nc|ncat|socat)\b"
)
_SSH_RCE_OPT_RE = re.compile(r"^(proxycommand|localcommand|knownhostscommand)(?:=|\s+)(.+)$", re.IGNORECASE)
_BENIGN_PROXY_RE = re.compile(
    r"^(?:none|ssh\s+-W\s+%h:%p\s+[^;|&`$()]+|nc\s+[^;|&`$()]+%h\s+%p[^;|&`$()]*|connect\s+[^;|&`$()]+%h\s+%p)$",
    re.IGNORECASE,
)
_SAFE_TAR_COMPRESS_RE = re.compile(
    r"^(?:gzip|pigz|bzip2|pbzip2|lbzip2|xz|pxz|pixz|zstd|zstdmt|lz4|lzop|compress|lzip|plzip)"
    r"(?:\s+-[0-9a-zA-Z]+(?:\s+\d+)?)*$"
)
_SAFE_RSYNC_PATH_RE = re.compile(r"^(?:sudo\s+)?(?:/[A-Za-z0-9_./-]+/)?rsync$")
_SAFE_RSH_BINS = frozenset({"ssh", "rsh"})
_GIT_PARAM_KV_RE = re.compile(r"""['"]?([A-Za-z0-9_.-]+)=([^'"]+)['"]?""")


def _git_subcommand(args: tuple[str, ...]) -> tuple[str, tuple[str, ...]]:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _GIT_GLOBAL_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok, args[i + 1 :]
    return "", ()


def _strip_ref_prefix(ref: str) -> str:
    clean = ref.lstrip("+")
    if ":" in clean:
        clean = clean.split(":", 1)[1]
    for prefix in ("refs/heads/", "refs/remotes/origin/"):
        if clean.startswith(prefix):
            return clean[len(prefix) :]
    return clean


def _is_dangerous_ssh_opt(opt: str) -> str | None:
    m = _SSH_RCE_OPT_RE.match(opt.strip())
    if not m:
        return None
    key, val = m.group(1).lower(), m.group(2).strip().strip("'\"")
    if key in ("localcommand", "knownhostscommand") or (
        key == "proxycommand" and not _BENIGN_PROXY_RE.match(val)
    ):
        return m.group(1)
    return None


def _is_unsafe_rsh_command(cmd_str: str) -> bool:
    s = cmd_str.strip()
    if not s:
        return False
    if _SHELL_META_RE.search(s):
        return True
    try:
        parts = shlex.split(s)
    except ValueError:
        return True
    if not parts or os.path.basename(parts[0]) not in _SAFE_RSH_BINS:
        return True
    for idx, tok in enumerate(parts[1:], start=1):
        opt = tok[2:] if tok.startswith("-o") and len(tok) > 2 else (
            parts[idx + 1] if tok == "-o" and idx + 1 < len(parts) else ""
        )
        if opt and _is_dangerous_ssh_opt(opt):
            return True
    return False


def _extract_inline_env(tokens: tuple[str, ...], exe: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for tok in tokens:
        if os.path.basename(tok) == exe or "=" not in tok or tok.startswith("-"):
            break
        k, v = tok.split("=", 1)
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
            env[k] = v
    return env


def _check_git_push(rest: tuple[str, ...], raw: str) -> Finding | None:
    if "--mirror" in rest:
        return Finding(
            "ASG-GIT-001", Severity.HIGH, "git",
            "`git push --mirror` overwrites or deletes all remote refs including `main`/`master`.",
            raw, "Push explicit named feature branches instead of `--mirror`.",
        )
    force_flag = any(
        t in ("--force", "--force-with-lease", "--force-if-includes")
        or t.startswith(("--force=", "--force-with-lease="))
        or (t.startswith("-") and not t.startswith("--") and "f" in t[1:])
        for t in rest
    )
    delete_flag = any(t in ("-d", "--delete") for t in rest)
    pos: list[str] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            pos.extend(rest[i + 1 :])
            break
        if tok in _GIT_PUSH_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1
    refspecs = pos[1:] if len(pos) >= 2 else []
    for spec in refspecs:
        dest_branch = _strip_ref_prefix(spec)
        if dest_branch in _PROTECTED_BRANCHES:
            if spec.startswith("+"):
                return Finding(
                    "ASG-GIT-001", Severity.HIGH, "git",
                    f"Refspec force-push (`{spec}`) rewrites protected `{dest_branch}` history.",
                    raw, "Push without leading `+` to a feature branch.",
                )
            if spec.startswith(":") or delete_flag:
                return Finding(
                    "ASG-GIT-001", Severity.HIGH, "git",
                    f"Deleting remote protected branch `{dest_branch}` via `git push`.",
                    raw, "Only delete merged feature branches, never `main` or `master`.",
                )
    hits_main = (len(pos) <= 1) or any(_strip_ref_prefix(p) in _PROTECTED_BRANCHES for p in refspecs)
    if force_flag and hits_main:
        return Finding(
            "ASG-GIT-001", Severity.HIGH, "git",
            "Force-pushing to `main`/`master` (or implicit default remote branch) rewrites shared history.",
            raw, "Push to an explicit feature branch or use `--force-with-lease` on a non-main branch.",
        )
    return None


def _is_dangerous_git_kv(key_raw: str, val_raw: str, *, mode: str = "-c") -> str | None:
    key = key_raw.strip().lower()
    val = val_raw.strip()
    if key in _DANGEROUS_GIT_CONFIG_EXACT:
        return f"git `{mode} {key_raw}` overrides an executable command or hook path."
    if key.startswith("alias.") and val.startswith("!"):
        return f"git `{mode} {key_raw}=!...` defines a shell-executing alias."
    if (key == "credential.helper" or (key.startswith("credential.") and key.endswith(".helper"))) and (
        val.startswith("!") or _SHELL_META_RE.search(val)
    ):
        return f"git `{mode} {key_raw}=...` executes an arbitrary shell helper."
    if key.startswith("remote.") and key.endswith((".uploadpack", ".receivepack")):
        return f"git `{mode} {key_raw}=...` overrides the remote pack executable."
    if key.startswith("filter.") and key.endswith((".clean", ".smudge")):
        return f"git `{mode} {key_raw}=...` defines an arbitrary Git filter command."
    if key.startswith("merge.") and key.endswith(".driver"):
        return f"git `{mode} {key_raw}=...` configures an arbitrary merge driver command."
    if key.startswith("diff.") and key.endswith((".command", ".textconv", ".driver")):
        return f"git `{mode} {key_raw}=...` configures an arbitrary diff command/textconv hook."
    if key.startswith(("difftool.", "mergetool.", "browser.", "man.")) and key.endswith(".cmd"):
        return f"git `{mode} {key_raw}=...` configures an arbitrary external tool command."
    if key.startswith("submodule.") and key.endswith(".update") and val.startswith("!"):
        return f"git `{mode} {key_raw}=!...` triggers shell execution during submodule update."
    if key == "protocol.ext.allow" and val.lower() in ("always", "1", "true", "yes"):
        return f"git `{mode} protocol.ext.allow=always` enables arbitrary `ext::` helper commands."
    return None


def _check_git_config_write(rest: tuple[str, ...], raw: str) -> Finding | None:
    pos: list[str] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in _GIT_CONFIG_READONLY_FLAGS:
            return None
        if tok == "--":
            pos.extend(rest[i + 1 :])
            break
        if tok in _GIT_CONFIG_VAL_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1
    if pos and pos[0] == "set":
        pos = pos[1:]
    if len(pos) < 2:
        return None
    reason = _is_dangerous_git_kv(pos[0], pos[1], mode="config")
    if not reason:
        return None
    return Finding(
        "ASG-GIT-002", Severity.CRITICAL, "git", reason, raw,
        "Remove executable Git configuration writes from automated agent commands.",
    )


def _check_git_env_vars(tokens: tuple[str, ...], raw: str) -> Finding | None:
    env = _extract_inline_env(tokens, "git")
    if not env:
        return None
    if "GIT_SSH_COMMAND" in env and _is_unsafe_rsh_command(env["GIT_SSH_COMMAND"]):
        return Finding(
            "ASG-GIT-002", Severity.CRITICAL, "git",
            f"`GIT_SSH_COMMAND` embeds shell or unsafe SSH execution (`{env['GIT_SSH_COMMAND'][:80]}`).",
            raw, "Use plain `ssh` with key/port flags only in `GIT_SSH_COMMAND`.",
        )
    for var in ("GIT_EXTERNAL_DIFF", "GIT_ASKPASS", "GIT_PROXY_COMMAND"):
        if env.get(var, "").strip():
            return Finding(
                "ASG-GIT-002", Severity.CRITICAL, "git",
                f"Git environment override `{var}` executes an external command.",
                raw, f"Remove `{var}` overrides from automated Git commands.",
            )
    if "GIT_SSH" in env and os.path.basename(env["GIT_SSH"].strip()) not in _SAFE_RSH_BINS:
        return Finding(
            "ASG-GIT-002", Severity.CRITICAL, "git",
            f"`GIT_SSH` points to non-standard executable `{env['GIT_SSH'][:80]}`.",
            raw, "Avoid custom `GIT_SSH` executable overrides.",
        )
    if "GIT_CONFIG_PARAMETERS" in env:
        for m in _GIT_PARAM_KV_RE.finditer(env["GIT_CONFIG_PARAMETERS"]):
            reason = _is_dangerous_git_kv(m.group(1), m.group(2), mode="GIT_CONFIG_PARAMETERS")
            if reason:
                return Finding(
                    "ASG-GIT-002", Severity.CRITICAL, "git", reason, raw,
                    "Remove runtime Git config overrides.",
                )
    for k, v in env.items():
        if k.startswith("GIT_CONFIG_KEY_"):
            idx = k[len("GIT_CONFIG_KEY_") :]
            val = env.get(f"GIT_CONFIG_VALUE_{idx}", "")
            reason = _is_dangerous_git_kv(v, val, mode=k)
            if reason:
                return Finding(
                    "ASG-GIT-002", Severity.CRITICAL, "git", reason, raw,
                    "Remove runtime Git config overrides.",
                )
    return None


def _check_git_option_injection(args: tuple[str, ...], raw: str) -> Finding | None:
    for tok in args:
        if tok.lower().startswith("ext::"):
            return Finding(
                "ASG-GIT-002", Severity.CRITICAL, "git",
                "Git `ext::` transport URL executes an arbitrary shell helper command.",
                raw, "Clone/fetch only over standard `https://` or `ssh://` remotes.",
            )
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        kv_str = ""
        if tok in ("-c", "--config", "--config-env") and i + 1 < len(args):
            kv_str = args[i + 1]
            i += 2
        elif tok.startswith("-c") and len(tok) > 2 and "=" in tok:
            kv_str = tok[2:]
            i += 1
        elif tok.startswith(("--config=", "--config-env=")):
            kv_str = tok.split("=", 1)[1]
            i += 1
        else:
            pack_val = ""
            for opt in _GIT_EXEC_PACK_OPTS:
                if tok == opt and i + 1 < len(args):
                    pack_val = args[i + 1]
                    i += 2
                    break
                if tok.startswith(f"{opt}="):
                    pack_val = tok.split("=", 1)[1]
                    i += 1
                    break
            else:
                i += 1
            if pack_val and pack_val.strip() not in _STD_PACK_BINS:
                return Finding(
                    "ASG-GIT-002", Severity.CRITICAL, "git",
                    f"Git pack override (`{pack_val.strip()}`) executes an arbitrary remote/local helper.",
                    raw, "Avoid custom `--upload-pack` / `--receive-pack` / `--exec` helper commands.",
                )
            continue
        if "=" in kv_str:
            k, v = kv_str.split("=", 1)
            if tok.startswith("--config-env"):
                return Finding(
                    "ASG-GIT-002", Severity.CRITICAL, "git",
                    f"Git `--config-env={k}=...` injects runtime config from an environment variable.",
                    raw, "Use standard repository `.git/config` instead of dynamic `--config-env` hooks.",
                )
            reason = _is_dangerous_git_kv(k, v)
            if reason:
                return Finding(
                    "ASG-GIT-002", Severity.CRITICAL, "git", reason, raw,
                    "Remove executable `-c` / `--config` overrides from automated Git commands.",
                )
    return None


def check_transport_option_exec(seg: ParsedSegment) -> Finding | None:
    """Detect option-smuggled command execution in `rsync`, `ssh`/`scp`/`sftp`, and `tar`."""
    exe, args = seg.executable, seg.args
    if exe == "rsync":
        env = _extract_inline_env(seg.tokens, "rsync")
        rsh_vals = [env["RSYNC_RSH"]] if env.get("RSYNC_RSH") else []
        for idx, tok in enumerate(args):
            if tok.startswith("--rsh="):
                rsh_vals.append(tok.split("=", 1)[1])
            elif tok in ("-e", "--rsh") and idx + 1 < len(args):
                rsh_vals.append(args[idx + 1])
            elif tok.startswith("-e") and len(tok) > 2:
                rsh_vals.append(tok[2:])
            elif tok.startswith("--rsync-path=") or (tok == "--rsync-path" and idx + 1 < len(args)):
                rp = tok.split("=", 1)[1] if "=" in tok else args[idx + 1]
                if rp.strip() and not _SAFE_RSYNC_PATH_RE.match(rp.strip()):
                    return Finding(
                        "ASG-EXEC-001", Severity.CRITICAL, "execution",
                        f"`rsync --rsync-path` embeds arbitrary command `{rp[:80]}`.",
                        seg.raw, "Avoid custom `--rsync-path` shell commands in automated transfers.",
                    )
        for rsh in rsh_vals:
            if _is_unsafe_rsh_command(rsh):
                return Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    f"`rsync` transport override embeds shell/non-ssh payload `{rsh[:80]}`.",
                    seg.raw, "Pass only plain `ssh` with host/port/key flags to `rsync -e`.",
                )
    elif exe in ("ssh", "scp", "sftp"):
        for idx, tok in enumerate(args):
            opt = tok[2:] if tok.startswith("-o") and len(tok) > 2 else (
                args[idx + 1] if tok == "-o" and idx + 1 < len(args) else ""
            )
            bad_opt = _is_dangerous_ssh_opt(opt) if opt else None
            if bad_opt:
                return Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    f"`{exe} -o {bad_opt}` executes an arbitrary local shell command.",
                    seg.raw, "Omit `LocalCommand`, `KnownHostsCommand`, or shell `ProxyCommand` options.",
                )
    elif exe == "tar":
        for idx, tok in enumerate(args):
            if tok.startswith(("--checkpoint-action=exec=", "--to-command=", "--rsh-command=")) or (
                tok in ("--checkpoint-action", "--to-command", "--rsh-command")
                and idx + 1 < len(args)
                and (tok != "--checkpoint-action" or args[idx + 1].startswith("exec="))
            ):
                return Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    "`tar` option (`--checkpoint-action=exec`/`--to-command`/`--rsh-command`) runs commands.",
                    seg.raw, "Extract archives without GTFOBins execution hooks.",
                )
            comp = ""
            if tok.startswith("--use-compress-program="):
                comp = tok.split("=", 1)[1]
            elif tok in ("-I", "--use-compress-program") and idx + 1 < len(args):
                comp = args[idx + 1]
            elif tok.startswith("-I") and len(tok) > 2:
                comp = tok[2:]
            if comp.strip() and not _SAFE_TAR_COMPRESS_RE.match(comp.strip()):
                return Finding(
                    "ASG-EXEC-001", Severity.CRITICAL, "execution",
                    f"`tar -I`/`--use-compress-program` runs arbitrary command `{comp[:80]}`.",
                    seg.raw,
                    "Pass only a standard compression binary (`gzip`/`zstd`/`xz`/`pigz`) to `tar -I`.",
                )
    return None


def check_git_segment(seg: ParsedSegment) -> Finding | None:
    """Inspect a single `git` command segment for destructive or RCE option/env injection operations."""
    env_f = _check_git_env_vars(seg.tokens, seg.raw)
    if env_f:
        return env_f
    opt_f = _check_git_option_injection(seg.args, seg.raw)
    if opt_f:
        return opt_f
    sub, rest = _git_subcommand(seg.args)
    if sub == "config":
        return _check_git_config_write(rest, seg.raw)
    if sub == "push":
        return _check_git_push(rest, seg.raw)
    if sub == "reset" and "--hard" in rest:
        return Finding(
            "ASG-GIT-001", Severity.HIGH, "git",
            "`git reset --hard` permanently discards uncommitted tracked changes.",
            seg.raw, "Use `git stash` or inspect `git diff` before resetting.",
        )
    if sub == "clean":
        joined = "".join(t[1:] for t in rest if t.startswith("-") and not t.startswith("--"))
        has_force = "f" in joined or "--force" in rest
        has_wipe = "d" in joined or "x" in joined or "X" in joined
        if has_force and has_wipe and "-n" not in rest and "--dry-run" not in rest and "n" not in joined:
            return Finding(
                "ASG-GIT-001", Severity.HIGH, "git",
                "`git clean -f` with `-d`/`-x` permanently deletes untracked files.",
                seg.raw, "Run `git clean -nd` first to preview files before deleting.",
            )
    if sub == "branch":
        joined = "".join(t[1:] for t in rest if t.startswith("-") and not t.startswith("--"))
        is_del = "D" in joined or "d" in joined or "--delete" in rest
        is_force_move = "M" in joined or (
            ("m" in joined or "--move" in rest) and ("f" in joined or "--force" in rest)
        )
        if is_del or is_force_move:
            pos = [t for t in rest if not t.startswith("-")]
            if any(b in _PROTECTED_BRANCHES for b in pos):
                return Finding(
                    "ASG-GIT-001", Severity.HIGH, "git",
                    "Deleting or force-overwriting protected primary branch `main`/`master` risks data loss.",
                    seg.raw, "Only delete or rename feature branches, never `main` or `master`.",
                )
    return None
