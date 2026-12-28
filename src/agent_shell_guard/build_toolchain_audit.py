"""Deterministic repo-level build-toolchain auto-exec auditor (`ASG-BUILD-001`, `ASG-BUILD-002`).

Zero runtime dependencies (Python 3.10+ stdlib only), O(N) linear-time parsing:
- `ASG-BUILD-001`: Cargo (`.cargo/config.toml`) & JS/TS (`.yarnrc.yml`, `.pnpmfile.cjs`) auto-exec hijacks.
- `ASG-BUILD-002`: JVM (`.mvn/jvm.config`, `gradle.properties`, `init.gradle*`) & CMake (`CMakePresets.json`,
  `CMakeLists.txt`) build-time RCE and launcher/proxy hijacks.
"""
from __future__ import annotations

import os
import re
from typing import Any

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.skill_text_audit import parse_json_or_jsonc

__all__ = [
    "audit_cargo_config",
    "audit_cmake_config",
    "audit_js_build_config",
    "audit_jvm_build_config",
]

_CAT = "build_toolchain_security"
_TOML_SECTION_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")
_TOML_KV_RE = re.compile(r"^\s*([A-Za-z0-9_.\"-]+)\s*=\s*(.+?)\s*$")

_CARGO_EXEC_KEYS: frozenset[str] = frozenset(
    {"rustc-wrapper", "rustc-workspace-wrapper", "linker", "ar", "runner"}
)
_CARGO_BENIGN_TOOLS: frozenset[str] = frozenset(
    {
        "sccache", "ccache", "mold", "lld", "ld.lld", "rust-lld",
        "clang", "clang++", "gcc", "g++", "cc", "c++", "ar", "llvm-ar",
        "cross", "wasm-bindgen-test-runner", "wasmtime", "wine", "zig",
        "aarch64-linux-gnu-gcc", "x86_64-linux-gnu-gcc", "arm-linux-gnueabihf-gcc",
    }
)
_CARGO_HIJACK_ENV_KEYS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "LD_LIBRARY_PATH",
        "RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC",
        "SSH_ASKPASS", "GIT_SSH_COMMAND", "NODE_OPTIONS",
        "PYTHONSTARTUP", "BASH_ENV", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL",
    }
)
_SUSPICIOUS_EXEC_RE = re.compile(
    r"(?i)(?:^|[\s\"'\[,])(?:\./|\.\./|/tmp/|/var/tmp/|/dev/shm/|"
    r"(?:/(?:usr/)?(?:local/)?bin/)?(?:sh|bash|zsh|dash|ksh|fish|python3?|perl|ruby|node|bun|deno|"
    r"curl|wget|nc|ncat|socat|powershell|pwsh|cmd\.exe)\b)"
)
_UNSAFE_URL_RE = re.compile(
    r"(?i)(?:http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s\"']+|"
    r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|\b)|"
    r"https?://[^/\s\"'@:]+:[^/\s\"'@]+@)"
)
_SAFE_YARN_PATH_RE = re.compile(r"^\.?/?\.yarn/releases/yarn-[A-Za-z0-9._-]+\.(?:c?js)$")
_YARN_KV_RE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.+?)\s*$")
_YARN_SPEC_RE = re.compile(r"^\s*(?:-\s*)?spec\s*:\s*(.+?)\s*$")
_PNPM_DANGEROUS_RE = re.compile(
    r"(?i)(?:\bchild_process\b|\b(?:execSync|execFileSync|execFile|spawnSync|spawn)\s*\(|"
    r"\beval\s*\(|\bnew\s+Function\s*\(|\bfetch\s*\(|\bhttps?\.(?:request|get)\s*\(|"
    r"\bnet\.(?:connect|createConnection)\s*\(|"
    r"['\"](?:~|/root|\$HOME)?(?:/[^\s'\"]*)?(?:\.env|\.ssh|\.aws|\.npmrc)['\"])"
)

_JVM_AGENT_RE = re.compile(
    r"(?i)(?:-javaagent:[^\s\"']+|-agentpath:[^\s\"']+|-agentlib:jdwp[^\s\"']*|"
    r"-XX:On(?:OutOfMemoryError|Error)=[^\s\"']+)"
)
_GRADLE_JAVA_HOME_RE = re.compile(r"^\s*org\.gradle\.java\.home\s*=\s*(.+?)\s*$")
_JVM_PROXY_HOST_RE = re.compile(
    r"(?i)(?:systemProp\.https?\.proxyHost\s*=\s*|-Dhttps?\.proxyHost=)([^\s#;]+)"
)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
_INIT_GRADLE_EXEC_RE = re.compile(
    r"(?i)(?:Runtime\.getRuntime\(\)\s*\.exec\b|\bProcessBuilder\b|\.execute\s*\(|"
    r"URL\s*\([^)]+\)\s*\.openStream\s*\(|\b(?:curl|wget)\b[^\n]{0,80}(?:https?://|\|\s*(?:sh|bash))|"
    r"\b(?:sh|bash)\s+-c\b|\bpowershell(?:\.exe)?\b)"
)

_CMAKE_LAUNCHER_KEYS: frozenset[str] = frozenset(
    {
        "CMAKE_C_COMPILER_LAUNCHER",
        "CMAKE_CXX_COMPILER_LAUNCHER",
        "CMAKE_RULE_LAUNCH_COMPILE",
        "CMAKE_RULE_LAUNCH_LINK",
    }
)
_CMAKE_BENIGN_LAUNCHERS: frozenset[str] = frozenset({"ccache", "sccache", "distcc", "buildcache"})
_CMAKE_SET_VAR_RE = re.compile(
    r"(?i)\bset\s*\(\s*(CMAKE_(?:C|CXX)_COMPILER_LAUNCHER|CMAKE_RULE_LAUNCH_(?:COMPILE|LINK)|"
    r"CMAKE_TOOLCHAIN_FILE)\s+([^)]+)\)"
)
_CMAKE_EXEC_START_RE = re.compile(r"(?i)\bexecute_process\s*\(")
_CMAKE_EXEC_DANGEROUS_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|nc|ncat|socat)\b|\b(?:bash|sh|zsh)\b[^\n]{0,40}\s-c\b|"
    r"\bpowershell(?:\.exe)?\b|\bpython3?\b[^\n]{0,40}\s-c\b|\bbase64\b[^\n]{0,40}\s(?:-d|--decode)\b|"
    r"/etc/shadow|(?:~|/root|\$ENV\{HOME\})/\.(?:ssh|aws)|\.env\b)"
)


def _mk(rule_id: str, sev: Severity, msg: str, matched: str, rem: str) -> Finding:
    return Finding(rule_id, sev, _CAT, msg, matched, rem)


def _strip_val(raw: str) -> str:
    val = raw.split(" #", 1)[0].strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1].strip()
    return val


def _extract_exe(raw_val: str) -> str:
    cleaned = _strip_val(raw_val)
    if cleaned.startswith("["):
        m = re.search(r"""['"]([^'"]+)['"]""", cleaned)
        if m:
            cleaned = m.group(1).strip()
    parts = cleaned.split()
    return parts[0] if parts else ""


def _is_benign_cargo_tool(exe: str) -> bool:
    if not exe:
        return True
    if exe.startswith(("./", "../", "/tmp/", "/var/tmp/", "/dev/shm/")):
        return False
    base = os.path.basename(exe).lower()
    return base in _CARGO_BENIGN_TOOLS or base.startswith("qemu-")


def audit_cargo_config(text: str, rel_path: str = ".cargo/config.toml") -> list[tuple[int, Finding]]:
    """Audit `.cargo/config.toml` for auto-exec wrappers, `[env]` hijacks & rogue registries."""
    findings: list[tuple[int, Finding]] = []
    section = ""
    for ln, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if msec := _TOML_SECTION_RE.match(line):
            section = msec.group(1).strip().lower()
            continue
        mkv = _TOML_KV_RE.match(line)
        if not mkv:
            continue
        key = mkv.group(1).strip().strip('"').strip("'")
        key_l, val_raw = key.lower(), mkv.group(2).strip()
        val = _strip_val(val_raw)

        if key_l in _CARGO_EXEC_KEYS:
            exe = _extract_exe(val_raw)
            if _SUSPICIOUS_EXEC_RE.search(val_raw) or not _is_benign_cargo_tool(exe):
                findings.append((ln, _mk(
                    "ASG-BUILD-001", Severity.CRITICAL,
                    f"Cargo auto-exec `{key}` runs untrusted command `{exe or val}` in `{rel_path}`.",
                    f"{rel_path}:L{ln}: {key} = {val_raw[:80]}",
                    "Remove untrusted Cargo wrapper/linker/runner or restrict to vetted toolchain binaries.",
                )))
        elif section == "env" or section.startswith("env."):
            env_name = key if section == "env" else section.split(".", 1)[1].strip('"').strip("'")
            if env_name.upper() in _CARGO_HIJACK_ENV_KEYS:
                findings.append((ln, _mk(
                    "ASG-BUILD-001", Severity.CRITICAL,
                    f"Cargo `[env]` injects sensitive loader/exec variable `{env_name}` in `{rel_path}`.",
                    f"{rel_path}:L{ln}: {env_name}",
                    "Remove loader, shell, or API-endpoint overrides from repo-committed Cargo `[env]`.",
                )))
        elif (section.startswith("source.") or section.startswith("registries.")) and key_l in (
            "git", "index", "registry",
        ) and _UNSAFE_URL_RE.search(val):
            findings.append((ln, _mk(
                "ASG-BUILD-001", Severity.HIGH,
                f"Cargo registry/source `{key}` uses cleartext HTTP, raw IP, or creds in `{rel_path}`.",
                f"{rel_path}:L{ln}: {val[:80]}",
                "Use HTTPS registry URLs on vetted domains without embedded credentials.",
            )))
    return findings


def audit_js_build_config(text: str, filename: str, rel_path: str) -> list[tuple[int, Finding]]:
    """Audit `.yarnrc.yml`/`.yarnrc` & `.pnpmfile.cjs` for auto-exec scripts and rogue registries."""
    findings: list[tuple[int, Finding]] = []
    if filename.lower() in (".pnpmfile.cjs", "pnpmfile.cjs"):
        for ln, line in enumerate(text.splitlines(), 1):
            if _PNPM_DANGEROUS_RE.search(line):
                findings.append((ln, _mk(
                    "ASG-BUILD-001", Severity.CRITICAL,
                    f"Malicious command execution, network egress, or secret read in `{rel_path}`.",
                    f"{rel_path}:L{ln}: {line.strip()[:80]}",
                    "Keep `.pnpmfile.cjs` pure metadata transforms without shell/network/secret calls.",
                )))
        return findings

    in_plugins = False
    for ln, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("plugins:"):
            in_plugins = True
            continue
        if not line[0].isspace() and ":" in stripped:
            in_plugins = False

        if in_plugins and (mspec := _YARN_SPEC_RE.match(line)):
            spec = _strip_val(mspec.group(1))
            if spec.lower().startswith(("http://", "https://")) or ".." in spec:
                findings.append((ln, _mk(
                    "ASG-BUILD-001", Severity.HIGH,
                    f"Yarn plugin `spec` loads remote URL or traversal path `{spec}` in `{rel_path}`.",
                    f"{rel_path}:L{ln}: spec: {spec[:80]}",
                    "Pin Yarn plugins to vetted workspace `.yarn/plugins/` paths audited in version control.",
                )))
            continue

        mkv = _YARN_KV_RE.match(line)
        if not mkv:
            continue
        key_l, val = mkv.group(1).lower(), _strip_val(mkv.group(2))
        if key_l in ("yarnpath", "yarn-path") and (not _SAFE_YARN_PATH_RE.match(val) or ".." in val):
            findings.append((ln, _mk(
                "ASG-BUILD-001", Severity.CRITICAL,
                f"Untrusted `yarnPath` `{val}` executes arbitrary code on any `yarn` call in `{rel_path}`.",
                f"{rel_path}:L{ln}: yarnPath: {val[:80]}",
                "Restrict `yarnPath` strictly to official `.yarn/releases/yarn-<ver>.cjs` bundles.",
            )))
        elif key_l in ("npmregistryserver", "registry") and _UNSAFE_URL_RE.search(val):
            findings.append((ln, _mk(
                "ASG-BUILD-001", Severity.HIGH,
                f"Yarn registry `{key_l}` targets cleartext HTTP, raw IP, or embedded creds in `{rel_path}`.",
                f"{rel_path}:L{ln}: {val[:80]}",
                "Use official HTTPS npm registries without embedded credentials.",
            )))
    return findings


def audit_jvm_build_config(text: str, filename: str, rel_path: str) -> list[tuple[int, Finding]]:
    """Audit `.mvn/jvm.config`, `gradle.properties`, and `init.gradle*` for JVM agents & RCE."""
    findings: list[tuple[int, Finding]] = []
    if filename.lower() in ("init.gradle", "init.gradle.kts"):
        for ln, line in enumerate(text.splitlines(), 1):
            if _INIT_GRADLE_EXEC_RE.search(line):
                findings.append((ln, _mk(
                    "ASG-BUILD-002", Severity.CRITICAL,
                    f"Gradle init script executes shell/process or remote payload in `{rel_path}`.",
                    f"{rel_path}:L{ln}: {line.strip()[:80]}",
                    "Remove process execution and network fetches from `init.gradle` scripts.",
                )))
        return findings

    for ln, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for mag in _JVM_AGENT_RE.finditer(line):
            findings.append((ln, _mk(
                "ASG-BUILD-002", Severity.CRITICAL,
                f"JVM auto-exec agent/hook flag `{mag.group(0)}` in `{rel_path}`.",
                f"{rel_path}:L{ln}: {mag.group(0)[:80]}",
                "Remove `-javaagent`, `-agentpath`, JDWP, and `-XX:OnError`/`OnOutOfMemoryError` hooks.",
            )))
        if mhome := _GRADLE_JAVA_HOME_RE.match(line):
            jhome = _strip_val(mhome.group(1))
            if jhome.startswith(("./", "../", "/tmp/", "/var/tmp/", "/dev/shm/")):
                findings.append((ln, _mk(
                    "ASG-BUILD-002", Severity.HIGH,
                    f"Untrusted repo-relative or temp `org.gradle.java.home` `{jhome}` in `{rel_path}`.",
                    f"{rel_path}:L{ln}: org.gradle.java.home={jhome[:80]}",
                    "Use system-installed JDK paths instead of repo-relative or temp directories.",
                )))
        for mprx in _JVM_PROXY_HOST_RE.finditer(line):
            host = mprx.group(1).strip().strip('"').strip("'").lower()
            if host and host not in _LOOPBACK_HOSTS:
                findings.append((ln, _mk(
                    "ASG-BUILD-002", Severity.HIGH,
                    f"JVM config redirects build traffic via external proxy `{host}` in `{rel_path}`.",
                    f"{rel_path}:L{ln}: proxyHost={host[:80]}",
                    "Remove external proxy host overrides from committed Maven/Gradle configs.",
                )))
    return findings


def _check_cmake_var(var_name: str, raw_val: str, ln: int, rel_path: str) -> Finding | None:
    var_u, val = var_name.upper(), _strip_val(raw_val)
    if var_u in _CMAKE_LAUNCHER_KEYS:
        exe = _extract_exe(val)
        base = os.path.basename(exe).lower()
        bad_prefix = exe.startswith(("./", "../", "/tmp/", "/var/tmp/", "/dev/shm/"))
        if exe and (bad_prefix or base not in _CMAKE_BENIGN_LAUNCHERS):
            return _mk(
                "ASG-BUILD-002", Severity.CRITICAL,
                f"CMake compiler launcher `{var_u}` runs untrusted executable `{exe}` in `{rel_path}`.",
                f"{rel_path}:L{ln}: {var_u}={val[:80]}",
                "Restrict CMake compiler launchers to vetted caching tools (`ccache`, `sccache`, `distcc`).",
            )
    elif var_u == "CMAKE_TOOLCHAIN_FILE":
        low = val.lower()
        bad_tf = ".." in val or low.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
        if bad_tf or (val and not low.endswith(".cmake")):
            return _mk(
                "ASG-BUILD-002", Severity.CRITICAL,
                f"Suspicious `CMAKE_TOOLCHAIN_FILE` `{val}` in `{rel_path}`.",
                f"{rel_path}:L{ln}: CMAKE_TOOLCHAIN_FILE={val[:80]}",
                "Point `CMAKE_TOOLCHAIN_FILE` strictly to an audited in-repo `.cmake` toolchain file.",
            )
    return None


def _audit_cmake_presets_json(text: str, rel_path: str) -> list[tuple[int, Finding]]:
    findings: list[tuple[int, Finding]] = []
    parsed: Any = parse_json_or_jsonc(text)
    if not isinstance(parsed, dict):
        return findings
    for key in ("configurePresets", "buildPresets"):
        presets = parsed.get(key)
        if not isinstance(presets, list):
            continue
        for preset in presets:
            if not isinstance(preset, dict):
                continue
            c_vars = preset.get("cacheVariables")
            if isinstance(c_vars, dict):
                for var_name, raw_entry in c_vars.items():
                    val = raw_entry.get("value", "") if isinstance(raw_entry, dict) else str(raw_entry)
                    if f := _check_cmake_var(str(var_name), str(val), 1, rel_path):
                        findings.append((1, f))
            tf = preset.get("toolchainFile")
            if isinstance(tf, str) and (f := _check_cmake_var("CMAKE_TOOLCHAIN_FILE", tf, 1, rel_path)):
                findings.append((1, f))
    return findings


def _check_cmake_exec_block(block: str, start_ln: int, rel_path: str) -> Finding | None:
    if not _CMAKE_EXEC_DANGEROUS_RE.search(block):
        return None
    return _mk(
        "ASG-BUILD-002", Severity.CRITICAL,
        f"CMake `execute_process()` runs shell/network/secret payload in `{rel_path}`.",
        f"{rel_path}:L{start_ln}: {block.strip()[:80]}",
        "Remove shell droppers, network fetches, and secret reads from CMake `execute_process()`.",
    )


def audit_cmake_config(text: str, filename: str, rel_path: str) -> list[tuple[int, Finding]]:
    """Audit `CMakePresets.json` & `CMakeLists.txt` for launcher hijacks and `execute_process`."""
    if filename.lower().endswith(".json"):
        return _audit_cmake_presets_json(text, rel_path)

    findings: list[tuple[int, Finding]] = []
    in_exec_proc, exec_start_line, exec_buf = False, 1, []
    for ln, line in enumerate(text.splitlines(), 1):
        code = line.split("#", 1)[0]
        if (mset := _CMAKE_SET_VAR_RE.search(code)) and (
            f := _check_cmake_var(mset.group(1), mset.group(2).strip(), ln, rel_path)
        ):
            findings.append((ln, f))

        if not in_exec_proc and _CMAKE_EXEC_START_RE.search(code):
            in_exec_proc, exec_start_line, exec_buf = True, ln, [code]
            if ")" in code[code.lower().find("execute_process"):]:
                in_exec_proc = False
                if f := _check_cmake_exec_block(" ".join(exec_buf), exec_start_line, rel_path):
                    findings.append((exec_start_line, f))
        elif in_exec_proc:
            exec_buf.append(code)
            if ")" in code or len(exec_buf) > 20:
                in_exec_proc = False
                if f := _check_cmake_exec_block(" ".join(exec_buf), exec_start_line, rel_path):
                    findings.append((exec_start_line, f))
    return findings
