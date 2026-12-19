"""Linear-time SQL lexical sanitizer and DB CLI payload extractor (zero-dep, ReDoS-safe)."""
from __future__ import annotations

import os
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agent_shell_guard.tokenizer import ParsedSegment

__all__ = [
    "SQL_CLI_EXECUTABLES",
    "clean_sql_for_analysis",
    "extract_db_cli_payloads",
    "peel_runner_prefix",
    "split_sql_statements",
]

SQL_CLI_EXECUTABLES: frozenset[str] = frozenset(
    {
        "psql",
        "mysql",
        "mariadb",
        "sqlite3",
        "duckdb",
        "clickhouse-client",
        "cockroach",
        "sqlcmd",
        "usql",
        "pgcli",
        "mycli",
        "litecli",
        "snowsql",
        "bq",
    }
)

_DB_PIPE_TARGETS: frozenset[str] = SQL_CLI_EXECUTABLES | frozenset(
    {"redis-cli", "valkey-cli", "dragonfly-cli", "mongosh", "mongo"}
)

_SQL_FLAG_MAP: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "psql": (frozenset({"-c", "--command"}), frozenset({"--command="})),
    "pgcli": (frozenset({"-c", "--command"}), frozenset({"--command="})),
    "usql": (frozenset({"-c", "--command"}), frozenset({"--command="})),
    "mysql": (frozenset({"-e", "--execute"}), frozenset({"--execute="})),
    "mariadb": (frozenset({"-e", "--execute"}), frozenset({"--execute="})),
    "mycli": (frozenset({"-e", "--execute"}), frozenset({"--execute="})),
    "clickhouse-client": (frozenset({"-q", "--query"}), frozenset({"--query="})),
    "cockroach": (frozenset({"-e", "--execute"}), frozenset({"--execute="})),
    "sqlcmd": (frozenset({"-Q", "-q"}), frozenset()),
    "snowsql": (frozenset({"-q", "--query"}), frozenset({"--query="})),
    "litecli": (frozenset({"-e", "--execute"}), frozenset({"--execute="})),
}

_SQLITE_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-cmd",
        "-init",
        "-separator",
        "-newline",
        "-nullvalue",
        "-lookaside",
        "-mmap",
        "-pagecache",
        "-scratch",
        "-vfs",
    }
)

_HEREDOC_RE = re.compile(
    r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?\s*\n(.*?)\n[ \t]*\1(?:\s|$)",
    re.DOTALL,
)


def clean_sql_for_analysis(sql: str, *, allow_hash_comment: bool = False) -> tuple[str, str]:
    """Return `(uncommented_sql, literal_masked_sql)` in strict O(N) linear time.

    - Strips nested `/* ... */` block comments and `-- ...` line comments (plus `#` for MySQL).
    - Unwraps MySQL executable versioned comments `/*!50000 ... */` so payloads cannot hide inside them.
    - In `literal_masked_sql`, replaces single-quoted `'...'` literal contents with `''` so harmless
      SQL string literals (e.g. `SELECT 'DROP TABLE x'`) never cause false positives.
    """
    n = len(sql)
    uncommented: list[str] = []
    masked: list[str] = []
    i = 0
    block_depth = 0
    in_mysql_ver_comment = False
    in_single = False

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if in_single:
            uncommented.append(ch)
            if ch == "\\" and i + 1 < n:
                uncommented.append(nxt)
                i += 2
                continue
            if ch == "'":
                if nxt == "'":
                    uncommented.append("'")
                    i += 2
                    continue
                in_single = False
                masked.append("'")
            i += 1
            continue

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                if block_depth == 0:
                    uncommented.append(" ")
                    masked.append(" ")
                i += 2
            else:
                i += 1
            continue

        if in_mysql_ver_comment and ch == "*" and nxt == "/":
            in_mysql_ver_comment = False
            uncommented.append(" ")
            masked.append(" ")
            i += 2
            continue

        if ch == "/" and nxt == "*":
            if i + 2 < n and sql[i + 2] == "!":
                in_mysql_ver_comment = True
                i += 3
                while i < n and sql[i].isdigit():
                    i += 1
                uncommented.append(" ")
                masked.append(" ")
                continue
            block_depth = 1
            i += 2
            continue

        if (ch == "-" and nxt == "-") or (allow_hash_comment and ch == "#"):
            while i < n and sql[i] != "\n":
                i += 1
            uncommented.append("\n")
            masked.append("\n")
            continue

        if ch == "'":
            in_single = True
            uncommented.append("'")
            masked.append("'")
            i += 1
            continue

        uncommented.append(ch)
        masked.append(ch)
        i += 1

    return "".join(uncommented), "".join(masked)


def split_sql_statements(masked_sql: str) -> list[str]:
    """Split comment-stripped, literal-masked SQL into normalized non-empty statements."""
    out: list[str] = []
    for chunk in masked_sql.split(";"):
        norm = " ".join(chunk.split())
        if norm:
            out.append(norm)
    return out


_CONTAINER_EXEC_VAL_FLAGS: frozenset[str] = frozenset(
    {
        "-u",
        "--user",
        "-w",
        "--workdir",
        "-e",
        "--env",
        "--env-file",
        "--index",
        "-n",
        "--namespace",
        "-c",
        "--container",
        "--context",
        "--kubeconfig",
    }
)


def _peel_container_exec(exe: str, cur: tuple[str, ...]) -> tuple[str, tuple[str, ...]] | None:
    if exe in ("docker", "podman", "nerdctl"):
        if len(cur) >= 4 and cur[0].lower() == "compose" and cur[1].lower() == "exec":
            idx = 2
        elif len(cur) >= 3 and cur[0].lower() == "exec":
            idx = 1
        else:
            return None
    elif exe in ("kubectl", "oc") and len(cur) >= 3 and cur[0].lower() == "exec":
        idx = 1
    else:
        return None

    while idx < len(cur) and cur[idx].startswith("-"):
        flag = cur[idx]
        idx += 2 if flag in _CONTAINER_EXEC_VAL_FLAGS else 1
    # Skip target container/service/pod name
    idx += 1
    if idx < len(cur) and cur[idx] == "--":
        idx += 1
    if idx < len(cur):
        return os.path.basename(cur[idx]).lower(), cur[idx + 1 :]
    return None


def peel_runner_prefix(executable: str, args: tuple[str, ...]) -> tuple[str, tuple[str, ...]]:
    """Strip common package/env/container runners (`npx`, `uv run`, `docker exec`, `kubectl exec`, etc.)."""
    exe = os.path.basename(executable).lower()
    cur = args
    for _ in range(5):
        if not cur:
            break
        peeled_ctr = _peel_container_exec(exe, cur)
        if peeled_ctr is not None:
            exe, cur = peeled_ctr
            continue
        if exe in ("npx", "bunx", "pnpx"):
            idx = 0
            while idx < len(cur) and cur[idx].startswith("-"):
                idx += 2 if cur[idx] in ("-p", "--package") else 1
            if idx < len(cur):
                exe = os.path.basename(cur[idx]).lower()
                cur = cur[idx + 1 :]
                continue
            break
        if exe in ("pnpm", "yarn") and cur:
            first = cur[0].lower()
            if first in ("exec", "dlx") and len(cur) >= 2:
                exe = os.path.basename(cur[1]).lower()
                cur = cur[2:]
                continue
            if first in ("prisma", "knex", "typeorm", "drizzle-kit", "sequelize"):
                exe = first
                cur = cur[1:]
                continue
            break
        if exe in ("uv", "poetry", "pipenv", "pdm", "hatch") and cur[0].lower() == "run" and len(cur) >= 2:
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                idx += 1
            if idx < len(cur):
                exe = os.path.basename(cur[idx]).lower()
                cur = cur[idx + 1 :]
                continue
            break
        if exe == "bundle" and cur[0].lower() == "exec" and len(cur) >= 2:
            exe = os.path.basename(cur[1]).lower()
            cur = cur[2:]
            continue
        if exe in ("python", "python3") or exe.startswith("python3."):
            if len(cur) >= 2 and cur[0] == "-m":
                exe = os.path.basename(cur[1]).lower()
                cur = cur[2:]
                continue
            break
        break
    return exe, cur


def _extract_segment_sql_args(exe: str, args: tuple[str, ...]) -> list[str]:
    payloads: list[str] = []
    # Inline here-string `<<< payload` inside segment args
    for idx, arg in enumerate(args):
        if arg == "<<<" and idx + 1 < len(args):
            payloads.append(args[idx + 1])

    if exe in _SQL_FLAG_MAP:
        val_flags, eq_prefixes = _SQL_FLAG_MAP[exe]
        skip_next = False
        for idx, arg in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            if arg in val_flags and idx + 1 < len(args):
                payloads.append(args[idx + 1])
                skip_next = True
                continue
            matched_eq = False
            for pref in eq_prefixes:
                if arg.startswith(pref):
                    payloads.append(arg[len(pref) :])
                    matched_eq = True
                    break
            if matched_eq:
                continue
            # Attached short flags like `-cSELECT...` or `-eDROP...`
            for vf in val_flags:
                if len(vf) == 2 and vf.startswith("-") and arg.startswith(vf) and len(arg) > 2:
                    payloads.append(arg[2:])
                    break
        return payloads

    if exe in ("sqlite3", "duckdb"):
        pos_args: list[str] = []
        skip_next = False
        for idx, arg in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            if arg == "<<<":
                skip_next = True
                continue
            if arg == "-cmd" and idx + 1 < len(args):
                payloads.append(args[idx + 1])
                skip_next = True
                continue
            if arg in _SQLITE_VALUE_FLAGS and idx + 1 < len(args):
                skip_next = True
                continue
            if arg.startswith("-"):
                continue
            pos_args.append(arg)
        if len(pos_args) >= 2:
            payloads.extend(pos_args[1:])
        return payloads

    if exe == "bq" and args and args[0].lower() == "query":
        pos_args = [a for a in args[1:] if not a.startswith("-") and a != "<<<"]
        if pos_args:
            payloads.append(pos_args[-1])
    return payloads


def _decode_printf_escapes(text: str) -> str:
    return text.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r")


def extract_db_cli_payloads(
    cmd: str, segments: list[ParsedSegment]
) -> list[tuple[str, str, str]]:
    """Return `(db_exe, payload_text, raw_segment)` for inline flags, pipes, here-strings, and heredocs."""
    out: list[tuple[str, str, str]] = []
    heredoc_bodies = [m.group(2) for m in _HEREDOC_RE.finditer(cmd)]

    for idx, seg in enumerate(segments):
        exe, args = peel_runner_prefix(seg.executable, seg.args)
        if exe not in _DB_PIPE_TARGETS:
            continue

        if exe in SQL_CLI_EXECUTABLES:
            for p in _extract_segment_sql_args(exe, args):
                out.append((exe, p, seg.raw))
        else:
            for a_idx, arg in enumerate(args):
                if arg == "<<<" and a_idx + 1 < len(args):
                    out.append((exe, args[a_idx + 1], seg.raw))

        # Piped producer (`echo "..." | psql`, `printf "FLUSHALL\n" | redis-cli`)
        if seg.prev_sep == "|" and idx > 0:
            prev = segments[idx - 1]
            prev_exe = os.path.basename(prev.executable).lower()
            if prev_exe in ("echo", "printf"):
                chunks = [a for a in prev.args if not (prev_exe == "echo" and a in ("-n", "-e", "-E"))]
                if chunks:
                    joined = " ".join(chunks)
                    if prev_exe == "printf" or "-e" in prev.args:
                        joined = _decode_printf_escapes(joined)
                    out.append((exe, joined, f"{prev.raw} | {seg.raw}"))

        if heredoc_bodies and ("<<" in seg.raw or seg.prev_sep == "|"):
            for body in heredoc_bodies:
                out.append((exe, body, seg.raw))

    return out
