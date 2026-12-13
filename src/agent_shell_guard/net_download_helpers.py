"""URL predicates and staged remote download target extractors."""
from __future__ import annotations

import os
import posixpath
import re
from urllib.parse import urlparse

from agent_shell_guard.tokenizer import ParsedSegment

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
ANY_URL_RE = re.compile(
    r"(?:https?|ftps?|sftp|tftp|dict|gopher|ldaps?|wss?|smb)://[^\s'\"]+", re.IGNORECASE
)
HTTP_URL_RE = re.compile(r"https?://[^\s'\"]+", re.IGNORECASE)
_DOWNLOADERS = frozenset(
    {
        "curl", "wget", "iwr", "invoke-webrequest", "irm", "invoke-restmethod",
        "aria2c", "fetch", "http", "https", "xh", "curlie",
    }
)
_STDOUT_REDIR_RE = re.compile(
    r"(?:^|[\s;|&])(?:1|&)?>>?\s*([^\s;&|<>'\"`]+|'[^']+'|\"[^\"]+\")"
)


def is_localhost_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return (parsed.hostname or "").lower() in LOCAL_HOSTS


def has_remote_fetch(seg: ParsedSegment) -> bool:
    if seg.executable.lower() not in _DOWNLOADERS:
        return False
    return any(not is_localhost_url(u) for u in ANY_URL_RE.findall(seg.raw))


def extract_stdout_redirects(raw: str) -> list[str]:
    targets: list[str] = []
    for m in _STDOUT_REDIR_RE.finditer(raw):
        cand = m.group(1).strip().strip("'\"")
        if cand and not cand.startswith("&") and cand not in ("-", "/dev/null"):
            targets.append(cand)
    return targets


def extract_tee_targets(seg: ParsedSegment) -> list[str]:
    if seg.executable.lower() != "tee":
        return []
    return [a for a in seg.args if not a.startswith("-") and a not in ("-", "/dev/null")]


def extract_rename_or_copy(seg: ParsedSegment) -> tuple[list[str], str]:
    if seg.executable.lower() not in ("mv", "cp", "install"):
        return [], ""
    pos = [a for a in seg.args if not a.startswith("-")]
    if len(pos) < 2:
        return [], ""
    return pos[:-1], pos[-1]


def extract_downloaded_targets(seg: ParsedSegment) -> list[str]:
    """Return local file paths downloaded from non-localhost URLs in a fetch segment."""
    exe_l = seg.executable.lower()
    if exe_l not in _DOWNLOADERS:
        return []
    urls = [u for u in ANY_URL_RE.findall(seg.raw) if not is_localhost_url(u)]
    if not urls:
        return []
    ps_clients = ("iwr", "invoke-webrequest", "irm", "invoke-restmethod")
    is_ps = exe_l in ps_clients
    out_flags = (
        ("-O", "--output-document")
        if exe_l == "wget"
        else (("-outfile",) if is_ps else ("-o", "--output"))
    )
    short_out_ch = (
        "O"
        if exe_l == "wget"
        else ("o" if exe_l in ("curl", "aria2c", "fetch", "http", "https", "xh", "curlie") else "")
    )
    dir_flags_map = {
        "curl": ("--output-dir",),
        "wget": ("-P", "--directory-prefix"),
        "aria2c": ("-d", "--dir"),
    }
    dir_flags = dir_flags_map.get(exe_l, ())
    paths: list[str] = []
    out_dir = ""
    remote_name = False
    args = seg.args
    i = 0
    while i < len(args):
        tok, tok_l = args[i], args[i].lower()
        if dir_flags and tok in dir_flags and i + 1 < len(args):
            out_dir = args[i + 1]
            i += 2
            continue
        if dir_flags and any(tok.startswith(f"{fl}=") for fl in dir_flags):
            out_dir = tok.split("=", 1)[1]
            i += 1
            continue
        matched_out = (tok_l in out_flags) if is_ps else (tok in out_flags)
        if matched_out and i + 1 < len(args):
            paths.append(args[i + 1])
            i += 2
            continue
        matched_eq = (
            any(tok_l.startswith(f"{fl}=") for fl in out_flags)
            if is_ps
            else any(tok.startswith(f"{fl}=") for fl in out_flags)
        )
        if matched_eq:
            paths.append(tok.split("=", 1)[1])
            i += 1
            continue
        if (
            short_out_ch
            and tok.startswith("-")
            and not tok.startswith("--")
            and short_out_ch in tok[1:]
        ):
            after = tok[1 + tok[1:].index(short_out_ch) + 1 :]
            if after:
                paths.append(after)
            elif i + 1 < len(args):
                paths.append(args[i + 1])
                i += 2
                continue
        if exe_l == "curl" and (
            tok == "--remote-name"
            or (tok.startswith("-") and not tok.startswith("--") and "O" in tok[1:])
        ):
            remote_name = True
        i += 1
    paths.extend(extract_stdout_redirects(seg.raw))
    if not paths and (remote_name or exe_l in ("wget", "aria2c")):
        for u in urls:
            if bname := posixpath.basename(urlparse(u).path):
                paths.append(posixpath.join(out_dir, bname) if out_dir else bname)
    elif out_dir:
        paths = [p if "/" in p else posixpath.join(out_dir, p) for p in paths]
    return [p for p in paths if p and p not in ("-", "/dev/null")]


def norm_exec_candidate(raw: str) -> tuple[str, str]:
    cleaned = raw.strip().strip("'\"").replace("\\", "/")
    norm = posixpath.normpath(cleaned) if cleaned else ""
    return norm, os.path.basename(norm)
