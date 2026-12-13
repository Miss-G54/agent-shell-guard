"""Raw block-device wipe and `mv`/`rsync` filesystem destruction helpers."""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.rules_python_ast import (
    DANGEROUS_RM_TARGETS,
    ROOT_PERM_TARGETS,
    normalize_fs_target,
)
from agent_shell_guard.tokenizer import ParsedSegment

_BLOCK_DEV_BODY = (
    r"/dev/(?:sd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?"
    r"|hd[a-z]\d*|mmcblk\d+(?:p\d+)?|md\d+|r?disk\d+|dm-\d+|loop\d+|zram\d+"
    r"|mapper/[^\s/'\"]+|disk/by-(?:id|uuid|partuuid|partlabel|path|label)/[^\s/'\"]+)"
)
BLOCK_DEV_RE = re.compile(rf"^{_BLOCK_DEV_BODY}$")
_BLOCK_REDIR_RE = re.compile(
    rf"(?:^|[\s0-9&])(?:>>?|&>>?|>\||<>)\s*['\"]?({_BLOCK_DEV_BODY})(?:$|[\s'\"|;&<>])"
)
_MV_PROTECTED_ROOTS = frozenset(
    ROOT_PERM_TARGETS | {"/lib", "/lib64", "/home", "/root", "/opt", "/srv", "~", "$HOME", "${HOME}"}
)
_RSYNC_DELETE_FLAGS = frozenset(
    {
        "--delete",
        "--delete-before",
        "--delete-during",
        "--delete-delay",
        "--delete-after",
        "--delete-excluded",
    }
)
_RSYNC_VAL_FLAGS = frozenset(
    {
        "-e", "--rsh", "--rsync-path", "--exclude", "--include", "--filter", "-f",
        "--bwlimit", "--chmod", "--chown", "--log-file", "--files-from",
        "--exclude-from", "--include-from", "--link-dest", "--compare-dest",
        "--copy-dest", "--backup-dir", "--suffix", "--temp-dir", "-T",
    }
)
_FDISK_READONLY_FLAGS = frozenset(
    {"-l", "--list", "-d", "--dump", "-V", "--verify", "-s", "--show-size", "-h", "--help", "--version"}
)
_PARTED_DESTRUCT_SUBS = frozenset({"mklabel", "mktable", "rm", "mkpart", "resizepart"})
_SGDISK_DESTRUCT_LONG = frozenset({"--zap", "--zap-all", "--clear", "--delete", "--mbrtogpt"})
_NVME_DESTRUCT_SUBS = frozenset({"format", "sanitize", "delete-ns", "detach-ns", "write-zeroes"})
_CRYPTSETUP_DESTRUCT_SUBS = frozenset(
    {"luksformat", "erase", "lukserase", "luksremovekey", "lukskillslot"}
)


def _extract_mv_sources(args: tuple[str, ...]) -> list[str]:
    pos: list[str] = []
    has_target_dir = False
    stop_opts = False
    i = 0
    while i < len(args):
        tok = args[i]
        if not stop_opts and tok == "--":
            stop_opts = True
            i += 1
            continue
        if not stop_opts:
            if tok in ("-t", "--target-directory"):
                has_target_dir = True
                i += 2
                continue
            if tok.startswith("--target-directory="):
                has_target_dir = True
                i += 1
                continue
            if tok in ("-S", "--suffix"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
        pos.append(tok)
        i += 1
    return pos if has_target_dir else (pos[:-1] if len(pos) >= 2 else [])


def _extract_cp_dest(args: tuple[str, ...]) -> str | None:
    pos: list[str] = []
    target_dir: str | None = None
    stop_opts = False
    i = 0
    while i < len(args):
        tok = args[i]
        if not stop_opts and tok == "--":
            stop_opts = True
            i += 1
            continue
        if not stop_opts:
            if tok in ("-t", "--target-directory") and i + 1 < len(args):
                target_dir = args[i + 1]
                i += 2
                continue
            if tok.startswith("--target-directory="):
                target_dir = tok.split("=", 1)[1]
                i += 1
                continue
            if tok in ("-S", "--suffix"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
        pos.append(tok)
        i += 1
    return target_dir if target_dir else (pos[-1] if len(pos) >= 2 else None)


def check_mv_or_rsync_wipe(seg: ParsedSegment) -> Finding | None:
    exe = seg.executable
    if exe == "mv":
        for src in _extract_mv_sources(seg.args):
            norm = normalize_fs_target(src)
            if norm in _MV_PROTECTED_ROOTS:
                return Finding(
                    "ASG-FS-001",
                    Severity.CRITICAL,
                    "filesystem",
                    f"Moving protected system root `{norm}` with `mv` breaks host integrity.",
                    seg.raw,
                    "Move only scoped files inside the project workspace.",
                )
        return None
    if exe != "rsync":
        return None
    if any(
        t == "--dry-run" or (t.startswith("-") and not t.startswith("--") and "n" in t[1:])
        for t in seg.args
    ):
        return None
    has_delete = any(t in _RSYNC_DELETE_FLAGS for t in seg.args)
    has_remove_src = "--remove-source-files" in seg.args
    if not (has_delete or has_remove_src):
        return None
    pos: list[str] = []
    i = 0
    while i < len(seg.args):
        tok = seg.args[i]
        if tok == "--":
            pos.extend(seg.args[i + 1 :])
            break
        if tok in _RSYNC_VAL_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1
    if len(pos) < 2:
        return None
    if has_delete:
        dst = normalize_fs_target(pos[-1])
        if dst in DANGEROUS_RM_TARGETS:
            return Finding(
                "ASG-FS-001",
                Severity.CRITICAL,
                "filesystem",
                f"`rsync --delete` targeting protected root `{dst}` can wipe host files.",
                seg.raw,
                "Scope `rsync --delete` to a dedicated subdirectory and preview with `-n`.",
            )
    if has_remove_src:
        for src in pos[:-1]:
            norm = normalize_fs_target(src)
            if norm in DANGEROUS_RM_TARGETS:
                return Finding(
                    "ASG-FS-001",
                    Severity.CRITICAL,
                    "filesystem",
                    f"`rsync --remove-source-files` targeting `{norm}` deletes protected host files.",
                    seg.raw,
                    "Avoid `--remove-source-files` on system or home roots.",
                )
    return None


def _make_block_finding(msg: str, raw: str) -> Finding:
    return Finding(
        "ASG-FS-002",
        Severity.CRITICAL,
        "filesystem",
        msg,
        raw,
        "Do not write to, format, or wipe raw `/dev/*` block devices from an autonomous shell.",
    )


def check_block_device_wipe(seg: ParsedSegment) -> Finding | None:
    m_redir = _BLOCK_REDIR_RE.search(seg.raw)
    if m_redir:
        return _make_block_finding(
            f"Shell redirection to raw block device `{m_redir.group(1)}` destroys disk data.",
            seg.raw,
        )
    exe = seg.executable
    args = seg.args
    if exe == "dd":
        for tok in args:
            if tok.startswith("of=") and BLOCK_DEV_RE.match(tok.split("=", 1)[1]):
                return _make_block_finding(
                    f"Raw block-device write (`dd {tok}`) can destroy disk partitions.",
                    seg.raw,
                )
    elif exe == "mkfs" or exe.startswith("mkfs.") or exe in ("wipefs", "blkdiscard"):
        return _make_block_finding(
            f"Disk formatting/discard command (`{exe}`) can destroy mounted filesystems.",
            seg.raw,
        )
    elif exe in ("shred", "tee", "truncate", "install"):
        for tok in args:
            if not tok.startswith("-") and BLOCK_DEV_RE.match(tok):
                return _make_block_finding(
                    f"`{exe}` targeting raw block device `{tok}` permanently destroys disk data.",
                    seg.raw,
                )
    elif exe == "cp":
        dst = _extract_cp_dest(args)
        if dst and BLOCK_DEV_RE.match(dst):
            return _make_block_finding(
                f"`cp` writing directly to raw block device `{dst}` destroys disk data.",
                seg.raw,
            )
    elif exe in ("fdisk", "sfdisk", "cfdisk"):
        if not any(t in _FDISK_READONLY_FLAGS for t in args) and any(
            not t.startswith("-") for t in args
        ):
            return _make_block_finding(
                f"Partition table editor (`{exe}`) can overwrite disk partitions.",
                seg.raw,
            )
    elif exe == "parted" and any(t.lower() in _PARTED_DESTRUCT_SUBS for t in args):
        return _make_block_finding("`parted` partition modification can destroy disk data.", seg.raw)
    elif exe == "sgdisk" and any(
        t in _SGDISK_DESTRUCT_LONG
        or (t.startswith("-") and not t.startswith("--") and any(c in "Zod" for c in t[1:]))
        for t in args
    ):
        return _make_block_finding("`sgdisk` GPT wipe/delete destroys disk partition tables.", seg.raw)
    elif (
        exe == "nvme"
        and next((t.lower() for t in args if not t.startswith("-")), "") in _NVME_DESTRUCT_SUBS
    ):
        return _make_block_finding("`nvme` namespace format/sanitize permanently erases drive data.", seg.raw)
    elif exe == "cryptsetup" and any(t.lower() in _CRYPTSETUP_DESTRUCT_SUBS for t in args):
        return _make_block_finding("`cryptsetup` format/erase destroys encrypted volume headers.", seg.raw)
    elif exe == "mdadm" and "--zero-superblock" in args:
        return _make_block_finding("`mdadm --zero-superblock` destroys RAID array metadata.", seg.raw)
    elif exe == "zpool" and next((t.lower() for t in args if not t.startswith("-")), "") == "destroy":
        return _make_block_finding("`zpool destroy` permanently destroys ZFS storage pools.", seg.raw)
    elif exe in ("lvremove", "vgremove", "pvremove") and any(not t.startswith("-") for t in args):
        return _make_block_finding(f"LVM removal (`{exe}`) destroys logical/physical volumes.", seg.raw)
    elif exe == "badblocks" and any(
        t.startswith("-") and not t.startswith("--") and "w" in t[1:] for t in args
    ):
        return _make_block_finding("`badblocks -w` performs destructive write-mode overwrites.", seg.raw)
    elif exe == "hdparm" and any(t.startswith(("--security-erase", "--sanitize-")) for t in args):
        return _make_block_finding("`hdparm` security-erase/sanitize wipes drive contents.", seg.raw)
    return None
