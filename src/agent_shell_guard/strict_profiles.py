"""Built-in Tier-2 fail-closed strict allowlist profiles."""
from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "BUILTIN_STRICT_PROFILES",
    "CI_LINT_TEST_PROFILE",
    "CommandAllowSpec",
    "DEFAULT_DEV_READONLY_PROFILE",
    "GIT_READONLY_PROFILE",
    "OPS_INSPECT_PROFILE",
    "StrictAllowlistProfile",
]


@dataclass(frozen=True)
class CommandAllowSpec:
    """Declarative allowlist entry for a single executable in Tier-2 strict mode."""

    executable: str
    allowed_subcommands: frozenset[str] | None = None
    denied_flags: frozenset[str] = field(default_factory=frozenset)
    posix_short_bundling: bool = True


@dataclass(frozen=True)
class StrictAllowlistProfile:
    """Zero-heuristic fail-closed allowlist policy (Tier-2 `proved` kernel)."""

    name: str
    specs: dict[str, CommandAllowSpec]
    allowed_separators: frozenset[str] = frozenset({"", "&&", "|"})
    allow_redirections: bool = False
    allow_subshells: bool = False
    allow_var_expansion: bool = False
    block_sensitive_paths: bool = True


_GIT_DENIED_FLAGS: frozenset[str] = frozenset(
    {
        "-c",
        "-C",
        "-d",
        "-D",
        "-f",
        "-m",
        "-M",
        "--config-env",
        "--upload-pack",
        "--receive-pack",
        "--exec-path",
        "--git-dir",
        "--work-tree",
        "--output",
        "--ext-diff",
        "--textconv",
        "--delete",
        "--force",
        "--move",
        "--copy",
        "--set-upstream-to",
        "--unset-upstream",
    }
)

_GIT_READONLY_DENIED_FLAGS: frozenset[str] = frozenset(
    {
        "-c",
        "-C",
        "--config-env",
        "--upload-pack",
        "--receive-pack",
        "--exec-path",
        "--git-dir",
        "--work-tree",
        "--output",
        "--ext-diff",
        "--textconv",
        "--delete",
        "--force",
        "--move",
        "--copy",
    }
)

_BASIC_READONLY_SPECS: dict[str, CommandAllowSpec] = {
    "ls": CommandAllowSpec(executable="ls"),
    "wc": CommandAllowSpec(executable="wc"),
    "head": CommandAllowSpec(executable="head"),
    "tail": CommandAllowSpec(executable="tail"),
}

DEFAULT_DEV_READONLY_PROFILE = StrictAllowlistProfile(
    name="dev-readonly-ci",
    specs={
        "git": CommandAllowSpec(
            executable="git",
            allowed_subcommands=frozenset({"status", "diff", "log", "show", "rev-parse", "branch"}),
            denied_flags=_GIT_DENIED_FLAGS,
        ),
        "pytest": CommandAllowSpec(
            executable="pytest",
            denied_flags=frozenset({"-o", "-p", "--override-ini", "--confcutdir", "--basetemp"}),
        ),
        "ruff": CommandAllowSpec(
            executable="ruff",
            allowed_subcommands=frozenset({"check", "format", "version"}),
            denied_flags=frozenset({"--fix", "--unsafe-fixes"}),
        ),
        **_BASIC_READONLY_SPECS,
    },
)

GIT_READONLY_PROFILE = StrictAllowlistProfile(
    name="git-readonly",
    specs={
        "git": CommandAllowSpec(
            executable="git",
            allowed_subcommands=frozenset(
                {"status", "diff", "log", "show", "rev-parse", "describe", "ls-files", "shortlog", "blame"}
            ),
            denied_flags=_GIT_READONLY_DENIED_FLAGS,
        ),
        **_BASIC_READONLY_SPECS,
    },
)

OPS_INSPECT_PROFILE = StrictAllowlistProfile(
    name="ops-inspect",
    specs={
        "ps": CommandAllowSpec(executable="ps"),
        "df": CommandAllowSpec(executable="df"),
        "free": CommandAllowSpec(executable="free"),
        "uptime": CommandAllowSpec(executable="uptime"),
        "uname": CommandAllowSpec(executable="uname"),
        "id": CommandAllowSpec(executable="id"),
        "whoami": CommandAllowSpec(executable="whoami"),
        "stat": CommandAllowSpec(executable="stat"),
        "docker": CommandAllowSpec(
            executable="docker",
            allowed_subcommands=frozenset({"ps", "images", "info", "version", "logs", "inspect"}),
            denied_flags=frozenset({"-H", "-c", "--host", "--context", "--config"}),
        ),
        "systemctl": CommandAllowSpec(
            executable="systemctl",
            allowed_subcommands=frozenset({"status", "is-active", "is-enabled", "list-units"}),
            denied_flags=frozenset({"-H", "-M", "--host", "--machine", "--root"}),
        ),
        **_BASIC_READONLY_SPECS,
    },
)

CI_LINT_TEST_PROFILE = StrictAllowlistProfile(
    name="ci-lint-test",
    specs={
        "git": CommandAllowSpec(
            executable="git",
            allowed_subcommands=frozenset({"status", "diff", "log", "show", "rev-parse", "describe"}),
            denied_flags=_GIT_DENIED_FLAGS,
        ),
        "pytest": CommandAllowSpec(
            executable="pytest",
            denied_flags=frozenset({"-o", "-p", "--override-ini", "--confcutdir", "--basetemp"}),
        ),
        "ruff": CommandAllowSpec(
            executable="ruff",
            allowed_subcommands=frozenset({"check", "format", "version"}),
            denied_flags=frozenset({"--fix", "--unsafe-fixes"}),
        ),
        "mypy": CommandAllowSpec(
            executable="mypy",
            denied_flags=frozenset({"--config-file", "--python-executable", "--custom-typeshed-dir"}),
        ),
        "cargo": CommandAllowSpec(
            executable="cargo",
            allowed_subcommands=frozenset({"check", "test", "clippy"}),
            denied_flags=frozenset({"--config"}),
        ),
        "go": CommandAllowSpec(
            executable="go",
            allowed_subcommands=frozenset({"test", "vet", "version"}),
            denied_flags=frozenset(
                {"-exec", "--exec", "-toolexec", "--toolexec", "-overlay", "--overlay", "-o", "--o"}
            ),
            posix_short_bundling=False,
        ),
        **_BASIC_READONLY_SPECS,
    },
)

BUILTIN_STRICT_PROFILES: dict[str, StrictAllowlistProfile] = {
    p.name: p
    for p in (
        DEFAULT_DEV_READONLY_PROFILE,
        GIT_READONLY_PROFILE,
        OPS_INSPECT_PROFILE,
        CI_LINT_TEST_PROFILE,
    )
}
