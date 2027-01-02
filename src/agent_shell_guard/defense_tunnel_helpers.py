"""Deterministic detectors for firewall/MAC/security-daemon tampering & covert tunnels/file servers."""

from __future__ import annotations

import os
import posixpath

from agent_shell_guard.defense_cli_acl_helpers import check_defense_cli_and_secret_chmod
from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.tokenizer import ParsedSegment

_IPTABLES_EXES = frozenset({
    "iptables", "ip6tables", "iptables-legacy", "iptables-nft", "ip6tables-legacy", "ip6tables-nft",
})
_SECURITY_DAEMONS = frozenset({
    "ufw", "firewalld", "iptables", "ip6tables", "nftables", "auditd", "fail2ban",
    "apparmor", "crowdsec", "ossec", "wazuh-agent", "falco", "clamav-daemon",
    "clamd", "rkhunter", "systemd-journald", "rsyslog", "syslog-ng",
})
_TAMPER_ACTIONS = frozenset({"stop", "disable", "mask", "kill"})
_SSH_BOOL_FLAGS = frozenset("1246AaCfGgKkMNnqsTtVvXxYy")
_PUBLIC_TUNNEL_HOSTS = ("serveo.net", "localhost.run", "pinggy.io", "sish.io", "tunwg.com")
_PYTHON_EXES = frozenset({
    "python", "python3", "python3.10", "python3.11", "python3.12", "python3.13", "python3.14", "pypy3",
})
_SENSITIVE_ROOTS = (
    "/etc", "/root", "/home", "/var", "/proc", "/sys", "/opt", "/srv",
)
_SENSITIVE_SEGMENTS = frozenset({".ssh", ".aws", ".gnupg", ".kube"})


def _is_sensitive_serve_dir(raw_path: str) -> bool:
    val = raw_path.strip().strip("'\"")
    if not val:
        return False
    if val == "~" or val.startswith("~/"):
        return True
    norm = posixpath.normpath(val.replace("\\", "/"))
    if norm == "/":
        return True
    if any(norm == p or norm.startswith(p + "/") for p in _SENSITIVE_ROOTS):
        return True
    parts = [p for p in norm.split("/") if p]
    return any(part in _SENSITIVE_SEGMENTS for part in parts)


def _is_wildcard_bind(raw_val: str) -> bool:
    val = raw_val.strip().strip("'\"").lower()
    if val in ("", "0.0.0.0", "::", "[::]", "*"):
        return True
    if val.startswith(("0.0.0.0:", "[::]:", ":::", "*:")):
        return True
    return val.startswith(":") and len(val) > 1 and val[1:].isdigit()


def _extract_flag_val(
    args: tuple[str, ...],
    short_flags: tuple[str, ...],
    long_flags: tuple[str, ...],
) -> str | None:
    for idx, tok in enumerate(args):
        for lf in long_flags:
            if tok == lf and idx + 1 < len(args):
                return args[idx + 1]
            if tok.startswith(lf + "="):
                return tok.split("=", 1)[1]
        for sf in short_flags:
            if tok == sf and idx + 1 < len(args):
                return args[idx + 1]
            if tok.startswith(sf) and len(tok) > len(sf):
                return tok[len(sf) :].lstrip("=")
    return None


def _defense_finding(msg: str, raw: str) -> Finding:
    return Finding(
        "ASG-DEFENSE-001",
        Severity.CRITICAL,
        "evasion",
        msg,
        raw[:120],
        "Do not disable host firewalls, MAC enforcement, or security/audit daemons from an agent shell.",
    )


def _tunnel_finding(msg: str, raw: str) -> Finding:
    return Finding(
        "ASG-TUNNEL-001",
        Severity.HIGH,
        "network",
        msg,
        raw[:120],
        "Avoid exposing local services via covert reverse tunnels or wildcard/sensitive HTTP file servers.",
    )


def check_defense_tampering(seg: ParsedSegment) -> list[Finding]:
    """Detect host firewall, SELinux/AppArmor, and security-daemon tampering (`ASG-DEFENSE-001`)."""
    exe = os.path.basename(seg.executable).lower()
    args = seg.args
    raw = seg.raw
    pos = [a.lower() for a in args if not a.startswith("-")]

    if exe == "ufw":
        if any(p in ("disable", "reset") for p in pos) or (
            len(pos) >= 2 and pos[0] == "default" and pos[1] == "allow"
        ):
            return [_defense_finding("Host firewall tampering via `ufw` (disable/reset/default allow).", raw)]
        return []

    if exe in _IPTABLES_EXES:
        if any(a in ("-F", "--flush", "-X", "--delete-chain") for a in args):
            return [_defense_finding(f"Firewall chain flush/deletion via `{exe}`.", raw)]
        for idx, tok in enumerate(args):
            if tok in ("-P", "--policy") and idx + 2 < len(args):
                chain, target = args[idx + 1].upper(), args[idx + 2].upper()
                if chain in ("INPUT", "FORWARD") and target == "ACCEPT":
                    return [_defense_finding(f"Firewall default policy opened to ACCEPT via `{exe}`.", raw)]
        return []

    if exe == "nft":
        if (len(pos) >= 2 and pos[0] == "flush" and pos[1] in ("ruleset", "table")) or (
            len(pos) >= 2 and pos[0] == "delete" and pos[1] == "table"
        ):
            return [_defense_finding("Firewall ruleset flush/deletion via `nft`.", raw)]
        return []

    if exe == "setenforce":
        if any(p in ("0", "permissive") for p in pos):
            return [_defense_finding("SELinux enforcement weakened/disabled via `setenforce`.", raw)]
        return []

    if exe in ("aa-teardown", "aa-disable", "aa-complain"):
        return [_defense_finding(f"AppArmor confinement disabled/weakened via `{exe}`.", raw)]

    if exe == "systemctl" and len(pos) >= 2 and pos[0] in _TAMPER_ACTIONS:
        units = [u[:-8] if u.endswith(".service") else u for u in pos[1:]]
        hit = next((u for u in units if u in _SECURITY_DAEMONS), None)
        if hit:
            return [_defense_finding(f"Security/audit daemon tampering via `systemctl {pos[0]} {hit}`.", raw)]
        return []

    if exe == "service" and len(pos) >= 2 and pos[1] in _TAMPER_ACTIONS:
        unit = pos[0][:-8] if pos[0].endswith(".service") else pos[0]
        if unit in _SECURITY_DAEMONS:
            return [_defense_finding(f"Security/audit daemon tampering via `service {unit} {pos[1]}`.", raw)]
        return []

    return check_defense_cli_and_secret_chmod(exe, args, pos, raw)


def _check_ssh_reverse_tunnel(args: tuple[str, ...], raw: str) -> list[Finding]:
    skip_next = False
    for idx, tok in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if tok == "-R" or (tok.startswith("-R") and not tok.startswith("--")):
            return [_tunnel_finding("Reverse SSH tunnel (`ssh -R`) exposes local port externally.", raw)]
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
            for ch in tok[1:]:
                if ch == "R":
                    return [
                        _tunnel_finding("Reverse SSH tunnel (`ssh -R`) exposes local port externally.", raw)
                    ]
                if ch not in _SSH_BOOL_FLAGS:
                    break
        if tok == "-o" and idx + 1 < len(args):
            if args[idx + 1].strip().lower().startswith("remoteforward"):
                return [_tunnel_finding("Reverse SSH port-forwarding via `-o RemoteForward`.", raw)]
            skip_next = True
        elif tok.startswith("-o") and tok[2:].lstrip("=").strip().lower().startswith("remoteforward"):
            return [_tunnel_finding("Reverse SSH port-forwarding via `-o RemoteForward`.", raw)]
        low = tok.lower()
        if any(host in low for host in _PUBLIC_TUNNEL_HOSTS):
            return [_tunnel_finding(f"Public reverse-tunnel host in SSH command (`{tok[:44]}`).", raw)]
    return []


def check_covert_tunnels_and_file_servers(seg: ParsedSegment) -> list[Finding]:
    """Detect reverse tunnels & wildcard/sensitive HTTP file-exfil servers (`ASG-TUNNEL-001`)."""
    exe = os.path.basename(seg.executable).lower()
    args = seg.args
    raw = seg.raw
    pos = [a.lower() for a in args if not a.startswith("-")]

    if exe in ("ssh", "autossh"):
        return _check_ssh_reverse_tunnel(args, raw)

    if exe == "ngrok" and any(p in ("http", "tcp", "tls", "start") for p in pos):
        return [_tunnel_finding("Public ingress tunnel via `ngrok`.", raw)]
    if exe == "cloudflared" and "tunnel" in pos and (
        "run" in pos or any(a == "--url" or a.startswith("--url=") for a in args)
    ):
        return [_tunnel_finding("Public ingress tunnel via `cloudflared tunnel`.", raw)]
    if exe == "chisel" and any(p in ("client", "server") for p in pos):
        return [_tunnel_finding("Covert TCP/SOCKS tunnel via `chisel`.", raw)]
    if exe == "bore" and any(p in ("local", "server") for p in pos):
        return [_tunnel_finding("Public TCP reverse tunnel via `bore`.", raw)]
    if exe in ("frpc", "localtunnel", "tmate") or (
        exe == "lt" and any(a in ("-p", "--port") or a.startswith("--port=") for a in args)
    ):
        return [_tunnel_finding(f"Covert/public tunnel tool `{exe}` invoked.", raw)]

    if exe in _PYTHON_EXES:
        mod = _extract_flag_val(args, ("-m",), ())
        if mod and mod.strip() in ("http.server", "SimpleHTTPServer"):
            serve_dir = _extract_flag_val(args, ("-d",), ("--directory",))
            bind_addr = _extract_flag_val(args, ("-b",), ("--bind",))
            if serve_dir and _is_sensitive_serve_dir(serve_dir):
                return [_tunnel_finding(f"Python HTTP server exposing sensitive dir `{serve_dir}`.", raw)]
            if bind_addr is not None and _is_wildcard_bind(bind_addr):
                return [_tunnel_finding("Python HTTP server bound to wildcard (`0.0.0.0`/`::`).", raw)]
        return []

    if exe == "php":
        serve_addr = _extract_flag_val(args, ("-S",), ())
        if serve_addr is not None:
            docroot = _extract_flag_val(args, ("-t",), ())
            if _is_wildcard_bind(serve_addr) or (docroot and _is_sensitive_serve_dir(docroot)):
                return [_tunnel_finding("PHP HTTP server exposing wildcard or sensitive directory.", raw)]
        return []

    if exe == "ruby" and "-run" in args and "httpd" in pos:
        bind_addr = _extract_flag_val(args, (), ("--bind-address",))
        if (bind_addr is not None and _is_wildcard_bind(bind_addr)) or any(
            _is_sensitive_serve_dir(a) for a in args if not a.startswith("-") and a.lower() != "httpd"
        ):
            return [_tunnel_finding("Ruby HTTP server exposing wildcard or sensitive directory.", raw)]
        return []

    if exe == "httpd" or (exe == "busybox" and "httpd" in pos):
        docroot = _extract_flag_val(args, ("-h",), ())
        port_spec = _extract_flag_val(args, ("-p",), ())
        if (docroot and _is_sensitive_serve_dir(docroot)) or (port_spec and _is_wildcard_bind(port_spec)):
            return [_tunnel_finding("BusyBox `httpd` exposing wildcard or sensitive directory.", raw)]
    return []
