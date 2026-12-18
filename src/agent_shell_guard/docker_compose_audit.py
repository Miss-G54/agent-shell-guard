"""Zero-dependency static auditor for Docker Compose container-escape risks (`ASG-DOCKER-005`)."""
from __future__ import annotations

import posixpath
import re

from agent_shell_guard.models import Finding, Severity

__all__ = ["audit_docker_compose_yaml", "is_compose_filename"]

_COMPOSE_FILE_RE = re.compile(r"^(?:docker-)?compose(?:\.[A-Za-z0-9_.-]+)?\.ya?ml$", re.IGNORECASE)
_KV_RE = re.compile(
    r"""^([ \t]*)(?:-[ \t]+)?(?:(["'])([A-Za-z_][A-Za-z0-9_-]*)\2|([A-Za-z_][A-Za-z0-9_-]*))[ \t]*:(.*)$"""
)
_ANCHOR_TAG_RE = re.compile(r"^(?:(?:&[A-Za-z0-9_.-]+|!![A-Za-z0-9_.-]+|![A-Za-z0-9_.-]+)\s+)+")
_HOME_VAR_RE = re.compile(r"^\$(?:\{(?:HOME|USERPROFILE)(?:[:?-][^}]*)?\}|(?:HOME|USERPROFILE))(?=/|$)")

_HOST_NS_KEYS: dict[str, tuple[Severity, str]] = {
    "pid": (Severity.CRITICAL, "Host PID namespace sharing (`pid: host`)"),
    "userns_mode": (Severity.CRITICAL, "Host user namespace sharing (`userns_mode: host`)"),
    "network_mode": (Severity.HIGH, "Host network namespace sharing (`network_mode: host`)"),
    "ipc": (Severity.HIGH, "Host IPC namespace sharing (`ipc: host`)"),
    "uts": (Severity.HIGH, "Host UTS namespace sharing (`uts: host`)"),
}

_CRITICAL_CAPS: frozenset[str] = frozenset(
    {
        "ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO",
        "DAC_READ_SEARCH", "DAC_OVERRIDE", "BPF", "PERFMON",
    }
)
_HIGH_CAPS: frozenset[str] = frozenset({"NET_ADMIN", "NET_RAW", "SYS_CHROOT", "MKNOD", "SETUID", "SETGID"})
_IGNORED_SECTIONS: frozenset[str] = frozenset(
    {"environment", "labels", "args", "command", "entrypoint", "configs", "healthcheck", "logging"}
)
_UNCONFINED_SEC_OPT_RE = re.compile(
    r"^(?:(?:seccomp|apparmor|systempaths)\s*[:=]\s*unconfined|label\s*[:=]\s*disable)$",
    re.IGNORECASE,
)

_DAEMON_SOCKETS: tuple[str, ...] = (
    "docker.sock",
    "podman.sock",
    "containerd.sock",
    "crio.sock",
    "/pipe/docker_engine",
)
_SAFE_HOST_MOUNTS: frozenset[str] = frozenset(
    {"/etc/localtime", "/etc/timezone", "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/shm"}
)
_SENSITIVE_ABS_EXACT: frozenset[str] = frozenset(
    {"/", "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/var/run", "/run", "/var/lib/docker"}
)
_SENSITIVE_ABS_PREFIXES: tuple[str, ...] = (
    "/etc/", "/root/", "/proc/", "/sys/", "/dev/", "/boot/", "/var/lib/docker/",
)
_SENSITIVE_HOME_SUFFIXES: tuple[str, ...] = (
    "/.ssh", "/.aws", "/.kube", "/.gnupg", "/.config/gcloud", "/.docker",
)
_DANGEROUS_DEVICE_RE = re.compile(
    r"^/dev/(?:k?mem|port|sd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|hd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|disk(?:/.*)?)$",
    re.IGNORECASE,
)


def is_compose_filename(name: str) -> bool:
    """Return True if `name` matches standard Docker Compose / Compose Spec YAML filenames."""
    return bool(_COMPOSE_FILE_RE.match(name.strip()))


def _strip_yaml_comment(raw: str) -> str:
    in_quote = ""
    for i, ch in enumerate(raw):
        if in_quote:
            if ch == in_quote and (i == 0 or raw[i - 1] != "\\"):
                in_quote = ""
        elif ch in ("'", '"'):
            in_quote = ch
        elif ch == "#" and (i == 0 or raw[i - 1] in (" ", "\t")):
            return raw[:i].rstrip()
    return raw.rstrip()


def _unquote(val: str) -> str:
    s = _ANCHOR_TAG_RE.sub("", val.strip()).strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1].strip()
    return s


def _split_flow_items(inner: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quote = ""
    depth = 0
    for ch in inner:
        if in_quote:
            buf.append(ch)
            if ch == in_quote:
                in_quote = ""
        elif ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
        elif ch in ("[", "{"):
            depth += 1
            buf.append(ch)
        elif ch in ("]", "}"):
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_flow_list(val: str) -> list[str]:
    s = _ANCHOR_TAG_RE.sub("", val.strip()).strip()
    if not (s.startswith("[") and s.endswith("]")):
        return []
    return [_unquote(part) for part in _split_flow_items(s[1:-1]) if _unquote(part)]


def _parse_flow_mapping(val: str) -> list[tuple[str, str]]:
    s = _ANCHOR_TAG_RE.sub("", val.strip()).strip()
    if not (s.startswith("{") and s.endswith("}")):
        return []
    pairs: list[tuple[str, str]] = []
    for item in _split_flow_items(s[1:-1]):
        if ":" not in item:
            continue
        k, v = item.split(":", 1)
        pairs.append((_unquote(k).lower(), v.strip()))
    return pairs


def _norm_posix_abs(path: str) -> str:
    collapsed = "/" + path.lstrip("/")
    return posixpath.normpath(collapsed)


def _normalize_mount_source(src: str) -> str:
    s = _unquote(src).strip().replace("\\", "/")
    return _HOME_VAR_RE.sub("~", s)


def _check_cap_item(item: str, lineno: int, rel_label: str) -> Finding | None:
    cap = _unquote(item).upper()
    if cap.startswith("CAP_"):
        cap = cap[4:]
    if cap in _CRITICAL_CAPS:
        return Finding(
            "ASG-DOCKER-005",
            Severity.CRITICAL,
            "docker",
            f"Compose service grants dangerous capability `{cap}` in `{rel_label}:L{lineno}`.",
            f"cap_add: {item}",
            f"Remove `{cap}` from `cap_add` and use `cap_drop: [ALL]` with minimal capabilities.",
        )
    if cap in _HIGH_CAPS:
        return Finding(
            "ASG-DOCKER-005",
            Severity.HIGH,
            "docker",
            f"Compose service grants elevated capability `{cap}` in `{rel_label}:L{lineno}`.",
            f"cap_add: {item}",
            f"Verify `{cap}` is strictly required; prefer least-privilege container capabilities.",
        )
    return None


def _check_sec_opt_item(item: str, lineno: int, rel_label: str) -> Finding | None:
    val = _unquote(item)
    if _UNCONFINED_SEC_OPT_RE.match(val):
        return Finding(
            "ASG-DOCKER-005",
            Severity.HIGH,
            "docker",
            f"Compose service disables confinement via `security_opt: {val}` in `{rel_label}:L{lineno}`.",
            f"security_opt: {val}",
            "Keep seccomp, AppArmor, and SELinux labels enabled (use `no-new-privileges:true`).",
        )
    return None


def _check_volume_source(raw_src: str, raw_entry: str, lineno: int, rel_label: str) -> Finding | None:
    src = _normalize_mount_source(raw_src)
    if not src:
        return None
    src_l = src.lower()
    if any(sock in src_l for sock in _DAEMON_SOCKETS):
        return Finding(
            "ASG-DOCKER-005",
            Severity.CRITICAL,
            "docker",
            f"Compose service mounts container runtime socket `{src}` in `{rel_label}:L{lineno}`.",
            raw_entry[:120],
            "Remove container daemon socket mounts (`docker.sock`) to prevent root host takeover.",
        )
    if src.startswith(("./", "../")):
        norm_rel = posixpath.normpath(src)
        parts = [p for p in norm_rel.split("/") if p]
        if len(parts) >= 2 and parts[0] == ".." and parts[1] == "..":
            return Finding(
                "ASG-DOCKER-005",
                Severity.CRITICAL,
                "docker",
                f"Compose volume traverses outside project root (`{src}`) in `{rel_label}:L{lineno}`.",
                raw_entry[:120],
                "Bind-mount only dedicated project subdirectories without parent-directory traversal.",
            )
        return None
    if src.startswith("/"):
        norm_abs = _norm_posix_abs(src)
        if norm_abs in _SAFE_HOST_MOUNTS:
            return None
        if norm_abs in _SENSITIVE_ABS_EXACT or any(norm_abs.startswith(p) for p in _SENSITIVE_ABS_PREFIXES):
            return Finding(
                "ASG-DOCKER-005",
                Severity.CRITICAL,
                "docker",
                f"Compose service bind-mounts sensitive host path `{norm_abs}` in `{rel_label}:L{lineno}`.",
                raw_entry[:120],
                "Bind-mount only dedicated project or data subdirectories, never host OS roots.",
            )
        return None
    if src.startswith("~"):
        norm_home = "~" + posixpath.normpath("/" + src[1:].lstrip("/"))
        norm_home_l = norm_home.lower()
        if any(
            norm_home_l == f"~{suf}" or norm_home_l.startswith(f"~{suf}/")
            for suf in _SENSITIVE_HOME_SUFFIXES
        ):
            return Finding(
                "ASG-DOCKER-005",
                Severity.CRITICAL,
                "docker",
                f"Compose service bind-mounts host credential directory `{src}` in `{rel_label}:L{lineno}`.",
                raw_entry[:120],
                "Do not bind-mount host SSH/cloud/Kubernetes credential directories into containers.",
            )
    return None


def _check_volume_short_item(item: str, lineno: int, rel_label: str) -> Finding | None:
    val = _unquote(item)
    if val.startswith("{") and val.endswith("}"):
        for k, v in _parse_flow_mapping(val):
            if k == "source":
                return _check_volume_source(v, val, lineno, rel_label)
        return None
    if ":" not in val:
        return None
    src = val.split(":", 1)[0].strip()
    return _check_volume_source(src, val, lineno, rel_label)


def _check_device_item(item: str, lineno: int, rel_label: str) -> Finding | None:
    val = _unquote(item)
    if val.startswith("{") and val.endswith("}"):
        for k, v in _parse_flow_mapping(val):
            if k == "source":
                return _check_device_item(v, lineno, rel_label)
        return None
    host_dev = val.split(":", 1)[0].strip().replace("\\", "/")
    if host_dev.startswith("/"):
        host_dev = _norm_posix_abs(host_dev)
    if host_dev in _SAFE_HOST_MOUNTS:
        return None
    if _DANGEROUS_DEVICE_RE.match(host_dev):
        return Finding(
            "ASG-DOCKER-005",
            Severity.CRITICAL,
            "docker",
            f"Compose service exposes raw host device `{host_dev}` in `{rel_label}:L{lineno}`.",
            val[:120],
            "Remove raw host block-device or memory-device mappings from `devices:`.",
        )
    return None


def _check_scalar_kv(
    key: str, val_raw: str, raw_seg: str, lineno: int, rel_label: str
) -> list[tuple[int, Finding]]:
    out: list[tuple[int, Finding]] = []
    val_unq = _unquote(val_raw).lower()
    if key == "privileged" and val_unq in ("true", "yes", "on", "1"):
        out.append(
            (
                lineno,
                Finding(
                    "ASG-DOCKER-005",
                    Severity.CRITICAL,
                    "docker",
                    f"Compose service runs with `privileged: true` in `{rel_label}:L{lineno}`.",
                    raw_seg[:120],
                    "Remove `privileged: true` and grant only specific least-privilege capabilities.",
                ),
            )
        )
    elif key in _HOST_NS_KEYS and val_unq == "host":
        sev, desc = _HOST_NS_KEYS[key]
        out.append(
            (
                lineno,
                Finding(
                    "ASG-DOCKER-005",
                    sev,
                    "docker",
                    f"{desc} in `{rel_label}:L{lineno}`.",
                    raw_seg[:120],
                    f"Remove `{key}: host` to preserve container namespace isolation.",
                ),
            )
        )
    elif key in ("cap_add", "security_opt", "volumes", "devices") and _ANCHOR_TAG_RE.sub(
        "", val_raw.strip()
    ).startswith("["):
        checker = {
            "cap_add": _check_cap_item,
            "security_opt": _check_sec_opt_item,
            "volumes": _check_volume_short_item,
            "devices": _check_device_item,
        }[key]
        for item in _parse_flow_list(val_raw):
            if hit := checker(item, lineno, rel_label):
                out.append((lineno, hit))
    return out


def audit_docker_compose_yaml(text: str, rel_label: str) -> list[tuple[int, Finding]]:
    """Audit a Docker Compose YAML file and return `(line_no, Finding)` tuples."""
    results: list[tuple[int, Finding]] = []
    active_section = ""
    section_indent = -1
    ignored_indent = -1
    block_scalar_indent = -1
    flow_list_key = ""
    flow_list_start = 1
    flow_list_buf: list[str] = []

    checkers = {
        "cap_add": _check_cap_item,
        "security_opt": _check_sec_opt_item,
        "volumes": _check_volume_short_item,
        "devices": _check_device_item,
    }

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        cleaned = _strip_yaml_comment(raw_line)
        stripped = cleaned.strip()
        if not stripped:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" \t"))

        if block_scalar_indent >= 0:
            if indent > block_scalar_indent:
                continue
            block_scalar_indent = -1

        if flow_list_key:
            flow_list_buf.append(stripped)
            if "]" in stripped:
                joined = " ".join(flow_list_buf)
                for item in _parse_flow_list(joined):
                    if hit := checkers[flow_list_key](item, flow_list_start, rel_label):
                        results.append((flow_list_start, hit))
                flow_list_key = ""
                flow_list_buf = []
            continue

        if ignored_indent >= 0:
            if indent > ignored_indent:
                continue
            ignored_indent = -1

        if active_section and indent <= section_indent and not stripped.startswith("-"):
            active_section = ""
            section_indent = -1

        if active_section and stripped.startswith("-"):
            item_raw = stripped[1:].strip()
            if active_section in ("cap_add", "security_opt"):
                if hit := checkers[active_section](item_raw, lineno, rel_label):
                    results.append((lineno, hit))
                continue
            m_long = _KV_RE.match(cleaned)
            lk = (m_long.group(3) or m_long.group(4)).lower() if m_long else ""
            if active_section == "volumes":
                if lk == "source" and m_long is not None:
                    sv = m_long.group(5).strip()
                    if hit := _check_volume_source(sv, f"source: {sv}", lineno, rel_label):
                        results.append((lineno, hit))
                elif lk not in ("type", "target", "read_only", "bind") and (
                    hit := _check_volume_short_item(item_raw, lineno, rel_label)
                ):
                    results.append((lineno, hit))
                continue
            if active_section == "devices":
                if lk == "source" and m_long is not None:
                    if hit := _check_device_item(m_long.group(5).strip(), lineno, rel_label):
                        results.append((lineno, hit))
                elif lk not in ("target", "permissions") and (
                    hit := _check_device_item(item_raw, lineno, rel_label)
                ):
                    results.append((lineno, hit))
                continue

        m = _KV_RE.match(cleaned)
        if not m:
            continue
        key = (m.group(3) or m.group(4)).lower()
        val_raw = m.group(5).strip()
        val_clean = _ANCHOR_TAG_RE.sub("", val_raw).strip()

        if val_clean.startswith(("|", ">")):
            block_scalar_indent = indent
            continue

        if active_section == "volumes" and key == "source" and indent > section_indent:
            if hit := _check_volume_source(val_raw, f"source: {val_raw}", lineno, rel_label):
                results.append((lineno, hit))
            continue
        if active_section == "devices" and key == "source" and indent > section_indent:
            if hit := _check_device_item(val_raw, lineno, rel_label):
                results.append((lineno, hit))
            continue

        if key in _IGNORED_SECTIONS and not val_clean:
            ignored_indent = indent
            continue

        if val_clean.startswith("{") and val_clean.endswith("}"):
            for fk, fv in _parse_flow_mapping(val_clean):
                results.extend(_check_scalar_kv(fk, fv, f"{fk}: {fv}", lineno, rel_label))
            continue

        if key in checkers and val_clean.startswith("[") and "]" not in val_clean:
            flow_list_key = key
            flow_list_start = lineno
            flow_list_buf = [val_clean]
            continue

        hits = _check_scalar_kv(key, val_raw, stripped, lineno, rel_label)
        if hits:
            results.extend(hits)
            continue

        if key in checkers and not val_clean:
            active_section = key
            section_indent = indent

    return results
