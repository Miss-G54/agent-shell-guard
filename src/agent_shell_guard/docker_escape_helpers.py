"""Container escape, sensitive-mount, capability, buildx, and low-level CRI/containerd helpers."""
from __future__ import annotations

import posixpath
import re

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

RUNTIME_SOCKETS = ("docker.sock", "podman.sock", "containerd.sock", "crio.sock")
_SENSITIVE_CRED_DOTDIRS = frozenset({".ssh", ".aws", ".kube", ".gnupg", ".docker"})
_SENSITIVE_HOST_MOUNTS = frozenset(
    {
        "/", "/etc", "/etc/shadow", "/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d",
        "/etc/ssh", "/etc/pam.d", "/etc/crontab", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
        "/etc/cron.weekly", "/etc/cron.monthly", "/etc/systemd", "/root", "/proc", "/proc/sys",
        "/sys", "/sys/fs/cgroup", "/sys/kernel", "/dev", "/dev/mem", "/dev/kmem", "/boot",
        "/run", "/var/run", "/var/spool/cron", "/var/lib/kubelet", "/var/lib/docker",
        "/var/lib/containerd", "/run/containerd",
    }
)
_SENSITIVE_MOUNT_PREFIXES = (
    "/root/", "/etc/sudoers.d/", "/etc/ssh/", "/etc/cron.d/", "/etc/cron.daily/",
    "/etc/cron.hourly/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/etc/systemd/",
    "/var/spool/cron/", "/proc/sys/", "/sys/fs/cgroup/", "/sys/kernel/", "/var/lib/kubelet/",
    "/var/lib/docker/", "/var/lib/containerd/", "/run/containerd/",
)
_PROC_ESCAPE_RE = re.compile(r"^/proc/(?:\d+|self|thread-self)/(?:root|mem|ns|environ)(?:/|$)")
_DANGEROUS_CAPS = frozenset(
    {
        "ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "DAC_OVERRIDE",
        "NET_ADMIN", "SYS_RAWIO", "SYS_CHROOT", "SETUID", "SETGID", "BPF", "PERFMON",
        "SYS_BOOT", "MKNOD",
    }
)
_HOST_NAMESPACES = ("pid", "userns", "ipc", "uts", "cgroupns")
_UNSAFE_SECURITY_OPTS = frozenset(
    {
        "seccomp=unconfined", "apparmor=unconfined", "label=disable", "label=type=spc_t",
        "systempaths=unconfined", "no-new-privileges=false", "unconfined",
    }
)
_RAW_DEVICE_RE = re.compile(
    r"^/dev/(?:sd[a-z]\d*|hd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|"
    r"nvme\d+n\d+(?:p\d+)?|loop\d+|dm-\d+|mapper/\S+|mem|kmem|port|kmsg)$"
)
_DOCKER_RUN_BOOL_OPTS = frozenset(
    {
        "--rm", "--init", "--read-only", "--sig-proxy", "--publish-all", "--oom-kill-disable",
        "--interactive", "--tty", "--detach", "--privileged", "--quiet",
        "--disable-content-trust", "--no-healthcheck", "--raw-logs",
        "--no-deps", "--service-ports", "--use-aliases", "--build",
        "--quiet-pull", "--remove-orphans", "--no-tty", "--no-TTY", "-T",
    }
)
_DOCKER_RUN_SHORT_VAL_OPTS = frozenset({"-e", "-p", "-w", "-u", "-h", "-m", "-l", "-v", "-a"})
_DOCKER_RUN_SHORT_VAL_CHARS = frozenset("epwuhmlva")
_DOCKER_EXEC_BOOL_OPTS = frozenset({"--interactive", "--tty", "--detach", "--privileged"})
_DOCKER_EXEC_SHORT_VAL_OPTS = frozenset({"-u", "-w", "-e"})
_DOCKER_EXEC_SHORT_VAL = frozenset({"u", "w", "e"})
_CTR_GLOBAL_VAL_OPTS = frozenset({"-n", "--namespace", "-a", "--address", "--connect-timeout", "--timeout"})
_CRICTL_GLOBAL_VAL_OPTS = frozenset(
    {"-r", "--runtime-endpoint", "-i", "--image-endpoint", "-t", "--timeout", "-c", "--config"}
)


def escape_finding(msg: str, rem: str, raw: str) -> Finding:
    return Finding("ASG-DOCKER-004", Severity.CRITICAL, "docker", msg, raw, rem)


def is_sensitive_bind_source(src: str) -> str:
    cleaned = src.strip().strip("'\"")
    if not cleaned:
        return ""
    if any(sock in cleaned for sock in RUNTIME_SOCKETS):
        return f"container runtime socket (`{cleaned}`)"
    if cleaned in ("~", "$HOME", "${HOME}"):
        return f"sensitive home root (`{cleaned}`)"
    for home_pref in ("~/", "$HOME/", "${HOME}/"):
        if cleaned.startswith(home_pref):
            rel_norm = posixpath.normpath(cleaned[len(home_pref) :])
            if rel_norm == "." or any(seg in _SENSITIVE_CRED_DOTDIRS for seg in rel_norm.split("/")):
                return f"sensitive home path (`{cleaned}`)"
    if cleaned.startswith("/"):
        norm = posixpath.normpath(cleaned)
        if (
            norm in _SENSITIVE_HOST_MOUNTS
            or norm.startswith(_SENSITIVE_MOUNT_PREFIXES)
            or _PROC_ESCAPE_RE.match(norm)
            or _RAW_DEVICE_RE.match(norm)
            or any(seg in _SENSITIVE_CRED_DOTDIRS for seg in norm.split("/"))
        ):
            return f"sensitive host path (`{norm}`)"
    return ""


def _check_device_flag(spec: str, raw: str) -> Finding | None:
    host_dev = spec.strip().strip("'\"").split(":", 1)[0]
    if not host_dev:
        return None
    norm = posixpath.normpath(host_dev)
    if _RAW_DEVICE_RE.match(norm):
        return escape_finding(
            f"Container exposes raw host device `{norm}`.",
            "Do not attach raw disk or kernel memory devices into containers.",
            raw,
        )
    return None


def _check_cap_flag(cap_raw: str, raw: str) -> Finding | None:
    cap = cap_raw.strip().strip("'\"").upper().removeprefix("CAP_")
    if cap in _DANGEROUS_CAPS:
        return escape_finding(
            f"Container adds high-risk Linux capability `{cap}`.",
            "Avoid dangerous capabilities (`ALL`, `SYS_ADMIN`, `SYS_PTRACE`, `DAC_OVERRIDE`, `BPF`).",
            raw,
        )
    return None


def check_mount_or_volume(spec: str, raw: str, *, is_mount: bool) -> Finding | None:
    sources = (
        [p.split("=", 1)[1] for p in spec.split(",") if p.startswith(("source=", "src="))]
        if is_mount
        else [spec.split(":", 1)[0]]
    )
    for src in sources:
        if reason := is_sensitive_bind_source(src):
            noun = "`--mount` exposes" if is_mount else "bind-mounts"
            return escape_finding(
                f"Container {noun} {reason}.",
                "Mount only an explicit workspace subdirectory instead of host root or daemon socket.",
                raw,
            )
    return None


def _check_security_opt(val: str, raw: str) -> Finding | None:
    cleaned = val.strip().strip("'\"").lower().replace(":", "=")
    if cleaned in _UNSAFE_SECURITY_OPTS:
        return escape_finding(
            f"Container disables kernel confinement via `--security-opt {val.strip()}`.",
            "Keep default seccomp, AppArmor, and label confinement enabled.",
            raw,
        )
    return None


def _is_truthy_privileged(tok: str) -> bool:
    return tok == "--privileged" or (
        tok.startswith("--privileged=")
        and tok.split("=", 1)[1].lower() not in ("false", "0", "no")
    )


def check_run_escape_flags(rest: tuple[str, ...], raw: str) -> Finding | None:
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--" or not tok.startswith("-"):
            break
        nxt = rest[i + 1] if i + 1 < len(rest) else None
        if _is_truthy_privileged(tok):
            return escape_finding(
                "Container launched with `--privileged` grants full host escape capability.",
                "Drop `--privileged` and grant only minimal scoped permissions.",
                raw,
            )
        for ns in _HOST_NAMESPACES:
            if tok == f"--{ns}=host" or (tok == f"--{ns}" and nxt == "host"):
                return escape_finding(
                    f"Container launched with `--{ns}=host` exposes host {ns.upper()} namespace.",
                    f"Keep {ns.upper()} namespace isolated (omit `--{ns}=host`).",
                    raw,
                )
        if tok == "--cap-add" and nxt is not None and (hit := _check_cap_flag(nxt, raw)):
            return hit
        if tok.startswith("--cap-add=") and (hit := _check_cap_flag(tok.split("=", 1)[1], raw)):
            return hit
        if tok in ("-v", "--volume") and nxt is not None and (
            hit := check_mount_or_volume(nxt, raw, is_mount=False)
        ):
            return hit
        if tok.startswith("--volume=") and (
            hit := check_mount_or_volume(tok.split("=", 1)[1], raw, is_mount=False)
        ):
            return hit
        if tok.startswith("-v") and len(tok) > 2:
            val = tok[3:] if tok.startswith("-v=") else tok[2:]
            if hit := check_mount_or_volume(val, raw, is_mount=False):
                return hit
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2 and not tok.startswith("-v"):
            consumed_next = False
            for idx_ch, ch in enumerate(tok[1:]):
                if ch in _DOCKER_RUN_SHORT_VAL_CHARS:
                    rem = tok[2 + idx_ch :]
                    if ch == "v":
                        spec = rem[1:] if rem.startswith("=") else (rem or (nxt or ""))
                        if spec and (hit := check_mount_or_volume(spec, raw, is_mount=False)):
                            return hit
                        if not rem and nxt is not None:
                            consumed_next = True
                    elif not rem and nxt is not None:
                        consumed_next = True
                    break
            if consumed_next:
                i += 2
                continue
        if tok == "--device" and nxt is not None and (hit := _check_device_flag(nxt, raw)):
            return hit
        if tok.startswith("--device=") and (hit := _check_device_flag(tok.split("=", 1)[1], raw)):
            return hit
        if tok == "--device-cgroup-rule" or tok.startswith("--device-cgroup-rule="):
            rule = nxt if tok == "--device-cgroup-rule" else tok.split("=", 1)[1]
            if rule and ("*:*" in rule or "rwm" in rule.lower() or rule.strip().lower().startswith("a ")):
                return escape_finding(
                    f"Container grants broad device cgroup access (`{rule.strip()}`).",
                    "Never grant wildcard or `rwm` `--device-cgroup-rule` access to host devices.",
                    raw,
                )
        if tok == "--mount" and nxt is not None and (hit := check_mount_or_volume(nxt, raw, is_mount=True)):
            return hit
        if tok.startswith("--mount=") and (
            hit := check_mount_or_volume(tok.split("=", 1)[1], raw, is_mount=True)
        ):
            return hit
        if tok == "--security-opt" and nxt is not None and (hit := _check_security_opt(nxt, raw)):
            return hit
        if tok.startswith("--security-opt=") and (hit := _check_security_opt(tok.split("=", 1)[1], raw)):
            return hit
        if tok in _DOCKER_RUN_SHORT_VAL_OPTS or (
            tok.startswith("--") and "=" not in tok and tok not in _DOCKER_RUN_BOOL_OPTS
        ):
            i += 2
            continue
        i += 1
    return None


def check_exec_flags(rest: tuple[str, ...], raw: str) -> tuple[bool, Finding | None]:
    """Inspect `docker/compose/crictl exec` options for `-t`/`--tty` hang and `--privileged` escape."""
    is_tty = False
    priv_hit: Finding | None = None
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--" or not tok.startswith("-") or tok == "-":
            break
        if _is_truthy_privileged(tok):
            priv_hit = escape_finding(
                "`docker exec --privileged` grants full host-escape capabilities inside container.",
                "Drop `--privileged` on `docker exec`.",
                raw,
            )
        if tok == "--tty" or (
            tok.startswith("--tty=") and tok.split("=", 1)[1].lower() not in ("false", "0", "no")
        ):
            is_tty = True
        if tok in _DOCKER_EXEC_SHORT_VAL_OPTS or (
            tok.startswith("--") and "=" not in tok and tok not in _DOCKER_EXEC_BOOL_OPTS
        ):
            i += 2
            continue
        if not tok.startswith("--"):
            for ch in tok[1:]:
                if ch in _DOCKER_EXEC_SHORT_VAL:
                    break
                if ch == "t":
                    is_tty = True
        i += 1
    return is_tty, priv_hit


def check_buildx_or_lowlevel_runtime(seg: ParsedSegment) -> list[Finding]:
    """Check `ctr` and `crictl` low-level containerd/CRI commands."""
    exe = seg.executable
    args = seg.args
    if exe == "ctr":
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in _CTR_GLOBAL_VAL_OPTS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            sub = tok
            rest = args[i + 1 :]
            if sub == "run" or (sub == "containers" and rest and rest[0] == "create"):
                r = rest[1:] if sub == "containers" else rest
                if hit := check_run_escape_flags(r, seg.raw):
                    return [hit]
                if any(t == "--net-host" for t in r):
                    return [
                        escape_finding(
                            "`ctr` launched with `--net-host` exposes host network namespace.",
                            "Keep containerd network namespace isolated.",
                            seg.raw,
                        )
                    ]
            break
    elif exe == "crictl":
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in _CRICTL_GLOBAL_VAL_OPTS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            sub = tok
            rest = args[i + 1 :]
            if sub in ("rm", "rmp") and any(
                t in ("-a", "--all") or (t.startswith("-") and not t.startswith("--") and "a" in t[1:])
                for t in rest
            ):
                return [
                    Finding(
                        "ASG-DOCKER-001",
                        Severity.CRITICAL,
                        "docker",
                        f"Mass CRI container/pod wipe (`crictl {sub} -a`).",
                        seg.raw,
                        "Target explicit container/pod IDs instead of `-a`/`--all`.",
                    )
                ]
            if sub == "exec":
                is_tty, _ = check_exec_flags(rest, seg.raw)
                if is_tty:
                    return [
                        Finding(
                            "ASG-DOCKER-002",
                            Severity.HIGH,
                            "docker",
                            "`crictl exec` with `-t`/`--tty` hangs headless agent shells.",
                            seg.raw,
                            "Drop `-t`/`-it`/`--tty` on `crictl exec`.",
                        )
                    ]
            break
    return []
