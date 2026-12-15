"""Shell wrapper binary stripping and inline `-c` / `<<<` payload extraction."""
from __future__ import annotations

import os
import re
import shlex

_WRAPPER_VAL_OPTS_BY_BIN: dict[str, frozenset[str]] = {
    "sudo": frozenset({
        "-u", "--user", "-g", "--group", "-C", "--close-from", "-p", "--prompt",
        "-r", "--role", "-t", "--type", "-h", "--host", "-U", "--other-user",
        "-D", "--chdir", "-R", "--chroot",
    }),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}),
    "command": frozenset(),
    "builtin": frozenset(),
    "nohup": frozenset(),
    "setsid": frozenset(),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "--class", "-n", "--classdata", "-p", "-P", "-u"}),
    "stdbuf": frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}),
    "strace": frozenset({"-e", "-o", "-p", "-s", "-u", "-P", "-S", "-E", "-b", "-I", "-O", "-X"}),
    "ltrace": frozenset({"-e", "-o", "-p", "-s", "-u", "-F", "-l", "-x"}),
    "unshare": frozenset({
        "-S", "-G", "-R", "-w", "--root", "--wd", "--setuid", "--setgid",
        "--map-user", "--map-group", "--propagation",
    }),
    "nsenter": frozenset({
        "-t", "--target", "-S", "-G", "-r", "-w", "--root", "--wd", "--setuid", "--setgid",
    }),
    "prlimit": frozenset({"-p", "--pid", "-o", "--output"}),
    "chroot": frozenset({"--userspec", "--groups"}),
    "taskset": frozenset({"-p", "--pid", "-c", "--cpu-list"}),
    "chrt": frozenset({"-p", "--pid"}),
    "bwrap": frozenset({
        "--proc", "--dev", "--tmpfs", "--mqueue", "--dir", "--remount-ro",
        "--chdir", "--unsetenv", "--lock-file", "--sync-fd", "--uid", "--gid",
        "--hostname", "--cap-add", "--cap-drop", "--perms", "--size",
        "--seccomp", "--add-seccomp-fd", "--exec-label", "--file-label",
        "--block-fd", "--userns-block-fd", "--info-fd", "--json-status-fd", "--args",
    }),
    "proot": frozenset({
        "-r", "--rootfs", "-b", "--bind", "-m", "--mount", "-q", "--qemu",
        "-w", "--pwd", "--cwd", "-k", "--kernel-release", "-i", "--change-id",
        "-v", "--verbose",
    }),
    "aa-exec": frozenset({"-p", "--profile", "-n", "--namespace", "-f", "--file"}),
    "runcon": frozenset({"-t", "--type", "-u", "--user", "-r", "--role", "-l", "--range"}),
    "fakeroot": frozenset({"-l", "--lib", "-f", "--faked", "-s", "-i", "-b"}),
    "eatmydata": frozenset(),
    "unbuffer": frozenset(),
    "chronic": frozenset(),
    "faketime": frozenset({"-f"}),
    "proxychains": frozenset({"-f"}),
    "proxychains4": frozenset({"-f"}),
    "torsocks": frozenset({"-u", "--user", "-p", "--pass", "-a", "--address", "-P", "--port"}),
    "tsocks": frozenset(),
    "sshpass": frozenset({"-p", "-f", "-d", "-P"}),
    "flock": frozenset({"-w", "--timeout", "-E", "--conflict-exit-code"}),
    "caffeinate": frozenset({"-t", "-w"}),
    "time": frozenset({"-f", "--format", "-o", "--output"}),
    "exec": frozenset({"-a"}),
    "runuser": frozenset({
        "-u", "--user", "-g", "--group", "-G", "--supp-group",
        "-s", "--shell", "-w", "--whitelist-environment",
    }),
    "su": frozenset({
        "-g", "--group", "-G", "--supp-group", "-s", "--shell", "-w", "--whitelist-environment",
    }),
    "linux32": frozenset(),
    "linux64": frozenset(),
    "setarch": frozenset(),
    "rlwrap": frozenset({"-H", "-f", "-p", "-S", "-b", "-D", "-t"}),
    "numactl": frozenset({"-N", "-m", "-i", "-p", "-C", "--cpunodebind", "--membind", "--physcpubind"}),
    "cgexec": frozenset({"-g"}),
    "busybox": frozenset(),
    "setpriv": frozenset({
        "--reuid", "--regid", "--groups", "--inh-caps", "--ambient-caps",
        "--bounding-set", "--securebits", "--selinux-label", "--apparmor-profile",
    }),
    "firejail": frozenset({
        "--profile", "--net", "--dns", "--private", "--whitelist", "--blacklist",
        "--read-only", "--env", "--name", "--output", "--rlimit-fsize", "--cpu",
    }),
    "catchsegv": frozenset(),
    "pkexec": frozenset({"--user"}),
}
_WRAPPER_TWO_VAL_OPTS_BY_BIN: dict[str, frozenset[str]] = {
    "bwrap": frozenset({
        "--bind", "--bind-try", "--dev-bind", "--dev-bind-try",
        "--ro-bind", "--ro-bind-try", "--bind-data", "--ro-bind-data",
        "--file", "--symlink", "--setenv", "--chmod",
    }),
}
_TIMEOUT_VAL_OPTS = frozenset({"-k", "--kill-after", "-s", "--signal"})
_SKIP_ONE_POS_WRAPPERS = frozenset({"chroot", "flock", "setarch", "chrt", "faketime", "taskset", "runcon"})
_SKIP_POS_SUPPRESSORS: dict[str, tuple[str, ...]] = {
    "taskset": ("-c", "--cpu-list", "-p", "--pid"),
    "chrt": ("-p", "--pid", "-m", "--max"),
    "runcon": ("-t", "--type", "-u", "--user", "-r", "--role", "-l", "--range"),
    "faketime": ("-f",),
}
_CONTROL_PREFIXES = frozenset({"do", "then", "else", "elif", "!", "{", "}"})
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SHELL_C_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "rbash", "mksh", "fish", "pdksh"})
_C_FLAG_WRAPPERS = frozenset({"su", "runuser", "script", "flock"})


def is_balanced_outer_pair(text: str, opener: str, closer: str) -> bool:
    """Return True if outer opener/closer delimiters span the entire trimmed string."""
    depth = 0
    in_s = False
    in_d = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and not in_s and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch == opener:
                depth += 1
            elif ch == closer:
                depth -= 1
                if (depth == 0 and i < n - 1) or depth < 0:
                    return False
        i += 1
    return depth == 0


def unwrap_group(segment: str) -> str:
    """Strip one `(...)` layer or redundant outer `{ ...; }` grouping layers."""
    cur = segment.strip()
    if len(cur) >= 2 and cur[0] == "(" and cur[-1] == ")" and is_balanced_outer_pair(cur, "(", ")"):
        return cur[1:-1].strip()
    while (
        len(cur) > 2
        and cur.startswith("{")
        and cur.endswith("}")
        and cur[1] in " \t\n"
        and is_balanced_outer_pair(cur, "{", "}")
    ):
        cur = cur[1:-1].strip().rstrip(";").strip()
    return cur


def safe_shlex_split(segment: str) -> list[str]:
    """Split shell tokens with POSIX quoting, falling back to whitespace split on unclosed quotes."""
    try:
        return shlex.split(segment, comments=False, posix=True)
    except ValueError:
        return segment.split()


def space_unquoted_herestrings(segment: str) -> str:
    """Insert spaces around unquoted `<<<` so `bash<<<"cmd"` tokenizes as `['bash', '<<<', 'cmd']`."""
    if "<<<" not in segment:
        return segment
    out: list[str] = []
    in_s = False
    in_d = False
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if ch == "\\" and not in_s and i + 1 < n:
            out.append(segment[i : i + 2])
            i += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
            out.append(ch)
            i += 1
            continue
        if ch == '"' and not in_s:
            in_d = not in_d
            out.append(ch)
            i += 1
            continue
        if not in_s and not in_d and segment[i : i + 3] == "<<<":
            out.append(" <<< ")
            i += 3
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_c_opt(tok: str) -> bool:
    return (
        tok in ("-c", "--command")
        or tok.startswith("--command=")
        or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:])
    )


def _has_c_flag(tokens: list[str], start: int) -> bool:
    for tok in tokens[start:]:
        if tok == "--":
            return False
        if _is_c_opt(tok):
            return True
    return False


def _matches_suppressor(opt: str, prefixes: tuple[str, ...]) -> bool:
    for pref in prefixes:
        if opt == pref:
            return True
        if pref.startswith("--") and opt.startswith(pref + "="):
            return True
        if len(pref) == 2 and opt.startswith(pref) and len(opt) > 2:
            return True
    return False


def strip_wrappers(tokens: list[str]) -> tuple[str, tuple[str, ...]]:
    """Strip leading shell keywords, env assignments, and wrapper binaries with per-wrapper options."""
    work = list(tokens)
    idx = 0
    while idx < len(work):
        tok = work[idx]
        if tok in _CONTROL_PREFIXES or _ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = os.path.basename(tok)
        if base in _C_FLAG_WRAPPERS and _has_c_flag(work, idx + 1):
            return base, tuple(work[idx + 1 :])
        if base in _WRAPPER_VAL_OPTS_BY_BIN:
            val_opts = _WRAPPER_VAL_OPTS_BY_BIN[base]
            two_val_opts = _WRAPPER_TWO_VAL_OPTS_BY_BIN.get(base, frozenset())
            suppressors = _SKIP_POS_SUPPRESSORS.get(base, ())
            suppress_pos_skip = False
            next_idx = idx + 1
            expanded_split = False
            while next_idx < len(work) and (
                work[next_idx].startswith("-") or (base == "env" and _ASSIGN_RE.match(work[next_idx]))
            ):
                opt = work[next_idx]
                if opt == "--":
                    next_idx += 1
                    break
                if suppressors and _matches_suppressor(opt, suppressors):
                    suppress_pos_skip = True
                if base == "env" and (
                    opt in ("-S", "--split-string")
                    or opt.startswith("--split-string=")
                    or (opt.startswith("-S") and len(opt) > 2)
                ):
                    if opt.startswith("--split-string="):
                        split_arg = opt.split("=", 1)[1]
                        tail = work[next_idx + 1 :]
                    elif opt.startswith("-S") and len(opt) > 2:
                        split_arg = opt[2:]
                        tail = work[next_idx + 1 :]
                    elif next_idx + 1 < len(work):
                        split_arg = work[next_idx + 1]
                        tail = work[next_idx + 2 :]
                    else:
                        break
                    work = safe_shlex_split(split_arg) + tail
                    idx = 0
                    expanded_split = True
                    break
                if opt in two_val_opts:
                    next_idx += 3
                elif opt in val_opts:
                    next_idx += 2
                else:
                    next_idx += 1
            if expanded_split:
                continue
            if base in _SKIP_ONE_POS_WRAPPERS and not suppress_pos_skip and next_idx < len(work):
                next_idx += 1
            if next_idx >= len(work):
                return base, tuple(work[idx + 1 :])
            idx = next_idx
            continue
        if base == "timeout":
            idx += 1
            while idx < len(work) and work[idx].startswith("-"):
                opt = work[idx]
                if opt == "--":
                    idx += 1
                    break
                idx += 2 if opt in _TIMEOUT_VAL_OPTS else 1
            if idx < len(work):
                idx += 1  # skip duration argument
            continue
        break
    if idx >= len(work):
        return "", ()
    return os.path.basename(work[idx]), tuple(work[idx + 1 :])


def extract_shell_c_payload(exe: str, args: tuple[str, ...]) -> str | None:
    """Extract inline command string passed to `eval`, `sh -c`/`<<<`, `su`/`runuser`/`script -c`, `watch`."""
    if exe == "eval" and args:
        return " ".join(args)
    if exe in _C_FLAG_WRAPPERS:
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                break
            if tok.startswith("--command="):
                return tok.split("=", 1)[1]
            if _is_c_opt(tok) and i + 1 < len(args):
                return args[i + 1]
            i += 1
        return None
    if exe == "watch":
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-n", "--interval"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            break
        return " ".join(args[i:]) if i < len(args) else None
    if exe not in _SHELL_C_BINS:
        return None
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "<<<":
            return args[i + 1] if i + 1 < len(args) else None
        if tok.startswith("<<<") and len(tok) > 3:
            return tok[3:]
        if tok == "--":
            break
        if tok.startswith("--command="):
            return tok.split("=", 1)[1]
        if tok == "--command":
            return args[i + 1] if i + 1 < len(args) else None
        if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
            return args[i + 1] if i + 1 < len(args) else None
        i += 1
    return None
