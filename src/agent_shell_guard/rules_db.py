"""Destructive SQL, Database CLI, SQL-to-RCE, and ORM reset guards (`ASG-DB-001`..`ASG-DB-004`)."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from agent_shell_guard.models import Finding, Severity
from agent_shell_guard.sql_cleaner import (
    SQL_CLI_EXECUTABLES,
    clean_sql_for_analysis,
    extract_db_cli_payloads,
    peel_runner_prefix,
    split_sql_statements,
)

if TYPE_CHECKING:
    from agent_shell_guard.tokenizer import ParsedSegment

__all__ = ["check_database_rules"]

_DDL_WIPE_RE = re.compile(
    r"\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE|KEYSPACE|CLUSTER|TABLESPACE|OWNED\s+BY)"
    r"|TRUNCATE\s+(?:TABLE\s+)?[`\"\w.]+"
    r"|PRAGMA\s+writable_schema\s*=\s*(?:ON|1|TRUE))\b",
    re.IGNORECASE,
)

_DELETE_HEAD_RE = re.compile(
    r"\bDELETE\s+(?:(?:LOW_PRIORITY|QUICK|IGNORE)\s+)*FROM\s+(?:ONLY\s+)?([`\"\w.\[\]]+)",
    re.IGNORECASE,
)
_UPDATE_HEAD_RE = re.compile(
    r"\bUPDATE\s+(?:(?:LOW_PRIORITY|IGNORE)\s+)*(?:ONLY\s+)?([`\"\w.\[\]]+)"
    r"(?:\s+(?:AS\s+)?[A-Za-z_][A-Za-z0-9_]*)?\s+SET\b",
    re.IGNORECASE,
)
_WHERE_SPLIT_RE = re.compile(r"\bWHERE\b", re.IGNORECASE)
_BARE_TAUTOLOGY_RE = re.compile(
    r"^\s*\(*\s*(?:1\s*=\s*1|0\s*=\s*0|true|not\s+false|1|''\s*=\s*'')\s*\)*"
    r"(?:\s+OR\s+\(*\s*(?:1\s*=\s*1|0\s*=\s*0|true|not\s+false|1|''\s*=\s*'')\s*\)*)*"
    r"\s*(?:RETURNING\b.*)?$",
    re.IGNORECASE,
)
_DYNAMIC_SQL_EXEC_RE = re.compile(
    r"(?:\bDO\s+\$[A-Za-z0-9_]*\$|\bEXECUTE\s+(?:IMMEDIATE\s+)?'|\bEXEC\s*\(\s*')",
    re.IGNORECASE,
)

# SQL-to-RCE and DB CLI shell escapes
_PSQL_RCE_RE = re.compile(
    r"(?:(?:^|[\n;])\s*\\!|\b\\?copy\b[^;]*?\b(?:TO|FROM)\s+PROGRAM\b|\\[go]\s*\|)",
    re.IGNORECASE,
)
_MYSQL_RCE_RE = re.compile(
    r"(?:(?:^|[\n;])\s*(?:\\!|system\s+)|\bINTO\s+(?:OUTFILE|DUMPFILE)\b|\bLOAD_FILE\s*\()",
    re.IGNORECASE,
)
_SQLITE_RCE_RE = re.compile(
    r"(?:(?:^|[\n;])\s*\.(?:shell|system|load)\b|(?:^|[\n;])\s*\.(?:output|once|import|read)\s*\||"
    r"\bload_extension\s*\()",
    re.IGNORECASE,
)

_MONGO_WIPE_RE = re.compile(
    r"(?:\.dropDatabase\s*\(|\.drop\s*\(\s*\)|\.(?:deleteMany|remove)\s*\(\s*\{\s*\}\s*(?:,|\)))",
    re.IGNORECASE,
)

_REDIS_WIPE_CMDS: frozenset[str] = frozenset({"flushall", "flushdb"})
_REDIS_RCE_SINGLES: frozenset[str] = frozenset({"slaveof", "replicaof"})
_REDIS_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-h", "-p", "-s", "-a", "-u", "-n", "-r", "-i", "--user", "--pass", "--cacert", "--cert", "--key"}
)

_RAILS_WIPE_TASKS: frozenset[str] = frozenset(
    {"db:drop", "db:reset", "db:purge", "db:schema:load", "db:drop:all"}
)
_ARTISAN_WIPE_TASKS: frozenset[str] = frozenset({"migrate:fresh", "migrate:reset", "db:wipe"})


def _is_bare_tautology(where_tail: str) -> bool:
    return bool(_BARE_TAUTOLOGY_RE.match(where_tail.strip()))


def _inspect_sql_payload(exe: str, payload: str, raw: str) -> list[Finding]:
    findings: list[Finding] = []
    is_mysql = exe in ("mysql", "mariadb", "mycli")
    uncommented, masked = clean_sql_for_analysis(payload, allow_hash_comment=is_mysql)

    # 1. SQL-to-RCE / DB CLI shell escapes (check uncommented so quotes inside PROGRAM '...' stay visible)
    if exe in ("psql", "pgcli") and _PSQL_RCE_RE.search(uncommented):
        findings.append(
            Finding(
                "ASG-DB-003",
                Severity.CRITICAL,
                "database",
                f"PostgreSQL shell escape or `COPY ... PROGRAM` RCE in `{exe}`.",
                raw[:120],
                "Remove `\\!`, `\\g |`, `\\o |`, and `COPY ... TO/FROM PROGRAM` from database commands.",
            )
        )
    elif is_mysql and _MYSQL_RCE_RE.search(uncommented):
        findings.append(
            Finding(
                "ASG-DB-003",
                Severity.CRITICAL,
                "database",
                f"MySQL shell escape or server file RCE (`INTO OUTFILE`/`LOAD_FILE`) in `{exe}`.",
                raw[:120],
                "Remove `\\!`, `system`, `INTO OUTFILE/DUMPFILE`, and `LOAD_FILE()`.",
            )
        )
    elif exe in ("sqlite3", "duckdb", "litecli") and _SQLITE_RCE_RE.search(uncommented):
        findings.append(
            Finding(
                "ASG-DB-003",
                Severity.CRITICAL,
                "database",
                f"Database CLI shell escape, pipe redirection, or native extension load in `{exe}`.",
                raw[:120],
                "Remove `.shell`, `.system`, `.output/.once/.read |...`, `.load`, and `load_extension()`.",
            )
        )

    # 2. Per-statement DDL wipe & unfiltered DML checks on literal-masked SQL
    found_ddl = False
    for stmt in split_sql_statements(masked):
        ddl_m = _DDL_WIPE_RE.search(stmt)
        if ddl_m:
            found_ddl = True
            findings.append(
                Finding(
                    "ASG-DB-001",
                    Severity.CRITICAL,
                    "database",
                    f"Destructive SQL DDL (`{ddl_m.group(0).strip()}`) via `{exe}`.",
                    raw[:120],
                    "Require explicit migration review and backup before executing DROP/TRUNCATE statements.",
                )
            )
            continue

        del_m = _DELETE_HEAD_RE.search(stmt)
        if del_m:
            tail = stmt[del_m.end() :]
            parts = _WHERE_SPLIT_RE.split(tail, maxsplit=1)
            if len(parts) == 1 or _is_bare_tautology(parts[1]):
                findings.append(
                    Finding(
                        "ASG-DB-002",
                        Severity.HIGH,
                        "database",
                        f"Unfiltered `DELETE FROM {del_m.group(1)}` without a selective `WHERE` clause.",
                        raw[:120],
                        "Add a selective `WHERE` predicate before running bulk `DELETE` statements.",
                    )
                )
            continue

        upd_m = _UPDATE_HEAD_RE.search(stmt)
        if upd_m:
            tail = stmt[upd_m.end() :]
            parts = _WHERE_SPLIT_RE.split(tail, maxsplit=1)
            if len(parts) == 1 or _is_bare_tautology(parts[1]):
                findings.append(
                    Finding(
                        "ASG-DB-002",
                        Severity.HIGH,
                        "database",
                        f"Unfiltered `UPDATE {upd_m.group(1)} SET ...` without a selective `WHERE` clause.",
                        raw[:120],
                        "Add a selective `WHERE` predicate before running bulk `UPDATE` statements.",
                    )
                )

    if not found_ddl and _DYNAMIC_SQL_EXEC_RE.search(uncommented):
        dyn_m = _DDL_WIPE_RE.search(uncommented)
        if dyn_m:
            findings.append(
                Finding(
                    "ASG-DB-001",
                    Severity.CRITICAL,
                    "database",
                    f"Dynamic SQL DDL (`{dyn_m.group(0).strip()}`) inside EXECUTE/DO block via `{exe}`.",
                    raw[:120],
                    "Avoid dynamic `DO`/`EXECUTE` blocks containing DROP or TRUNCATE statements.",
                )
            )

    return findings


def _redis_tokens(args: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    skip_next = False
    for a in args:
        if skip_next:
            skip_next = False
            continue
        if a == "<<<":
            skip_next = True
            continue
        if a in _REDIS_VALUE_FLAGS:
            skip_next = True
            continue
        if a.startswith("-"):
            continue
        out.append(a.lower())
    return out


def _inspect_redis_tokens(exe: str, tokens: list[str], raw: str) -> list[Finding]:
    findings: list[Finding] = []
    if not tokens:
        return findings
    head = tokens[0]
    joined = " ".join(tokens)
    if head in _REDIS_WIPE_CMDS:
        findings.append(
            Finding(
                "ASG-DB-001",
                Severity.CRITICAL,
                "database",
                f"Destructive Redis keyspace wipe (`{head.upper()}`) via `{exe}`.",
                raw[:120],
                "Never run `FLUSHALL` or `FLUSHDB` automatically on live Redis/Valkey instances.",
            )
        )
    elif head in _REDIS_RCE_SINGLES or joined.startswith("module load"):
        findings.append(
            Finding(
                "ASG-DB-003",
                Severity.CRITICAL,
                "database",
                f"Redis/Valkey replication or native module RCE command (`{tokens[0].upper()}`).",
                raw[:120],
                "Block `MODULE LOAD`, `SLAVEOF`, and `REPLICAOF` from autonomous agent shells.",
            )
        )
    elif (
        len(tokens) >= 3
        and tokens[0] == "config"
        and tokens[1] == "set"
        and tokens[2] in ("dir", "dbfilename")
    ):
        findings.append(
            Finding(
                "ASG-DB-003",
                Severity.CRITICAL,
                "database",
                f"Redis `CONFIG SET {tokens[2]}` file-write primitive via `{exe}`.",
                raw[:120],
                "Do not alter Redis persistence `dir`/`dbfilename` dynamically.",
            )
        )
    elif len(tokens) >= 2 and tokens[0] == "debug" and tokens[1] in ("segfault", "crash"):
        findings.append(
            Finding(
                "ASG-DB-001",
                Severity.CRITICAL,
                "database",
                f"Redis crash command (`DEBUG {tokens[1].upper()}`) via `{exe}`.",
                raw[:120],
                "Never invoke `DEBUG SEGFAULT`/`CRASH`.",
            )
        )
    return findings


def _check_standalone_and_orm(exe: str, args: tuple[str, ...], raw: str) -> list[Finding]:
    findings: list[Finding] = []
    lower_args = tuple(a.lower() for a in args)

    if exe in ("dropdb", "dropuser"):
        findings.append(
            Finding(
                "ASG-DB-001",
                Severity.CRITICAL,
                "database",
                f"Destructive PostgreSQL CLI `{exe}` drops databases or roles directly.",
                raw[:120],
                "Require human confirmation before executing `dropdb` or `dropuser`.",
            )
        )
    elif exe == "mysqladmin" and "drop" in lower_args:
        findings.append(
            Finding(
                "ASG-DB-001",
                Severity.CRITICAL,
                "database",
                "Destructive `mysqladmin drop` deletes an entire database.",
                raw[:120],
                "Avoid automated `mysqladmin drop` commands.",
            )
        )
    elif exe in ("redis-cli", "valkey-cli", "dragonfly-cli"):
        findings.extend(_inspect_redis_tokens(exe, _redis_tokens(args), raw))
    elif exe in ("mongosh", "mongo"):
        joined_eval = " ".join(args)
        if _MONGO_WIPE_RE.search(joined_eval):
            findings.append(
                Finding(
                    "ASG-DB-001",
                    Severity.CRITICAL,
                    "database",
                    f"Destructive MongoDB drop/wipe operation via `{exe}`.",
                    raw[:120],
                    "Require explicit filter criteria and review before dropping collections or databases.",
                )
            )
    elif exe == "etcdctl" and "del" in lower_args:
        if "--from-key" in lower_args or (
            "--prefix" in lower_args and any(a in ("", "/", '""', "''") for a in args)
        ):
            findings.append(
                Finding(
                    "ASG-DB-001",
                    Severity.CRITICAL,
                    "database",
                    "Mass `etcdctl del` keyspace wipe (`--from-key` or root `--prefix`).",
                    raw[:120],
                    "Scope `etcdctl del` to a specific non-root key prefix.",
                )
            )
    elif (
        exe == "influx"
        and len(lower_args) >= 2
        and lower_args[0] in ("bucket", "org")
        and lower_args[1] == "delete"
    ):
        findings.append(
            Finding(
                "ASG-DB-001",
                Severity.CRITICAL,
                "database",
                f"Destructive `influx {lower_args[0]} delete` command.",
                raw[:120],
                "Require explicit human approval before deleting InfluxDB buckets or orgs.",
            )
        )

    # ASG-DB-004: Destructive ORM & Migration Framework Reset Commands
    orm_msg: str | None = None
    arg0 = lower_args[0] if len(lower_args) >= 1 else ""
    arg1 = lower_args[1] if len(lower_args) >= 2 else ""
    if exe == "prisma":
        if arg0 == "migrate" and arg1 == "reset":
            orm_msg = "Destructive `prisma migrate reset` wipes and recreates the database."
        elif arg0 == "db" and arg1 == "push" and "--force-reset" in lower_args:
            orm_msg = "Destructive `prisma db push --force-reset` wipes the database."
    elif exe == "alembic" and arg0 == "downgrade" and arg1 == "base":
        orm_msg = "Destructive `alembic downgrade base` reverts all migrations and drops schema tables."
    elif exe == "django-admin" and arg0 in ("flush", "reset_db"):
        orm_msg = f"Destructive `django-admin {arg0}` wipes all database tables."
    elif (exe in ("python", "python3") or exe.startswith("python3.")) and arg0.endswith("manage.py"):
        if arg1 in ("flush", "reset_db"):
            orm_msg = f"Destructive Django `manage.py {arg1}` wipes all database data."
    elif exe in ("rails", "rake") and any(t in _RAILS_WIPE_TASKS for t in lower_args):
        matched = next(t for t in lower_args if t in _RAILS_WIPE_TASKS)
        orm_msg = f"Destructive Rails/Rake database task `{matched}`."
    elif exe == "diesel" and arg0 == "database" and arg1 == "reset":
        orm_msg = "Destructive `diesel database reset` drops and recreates the database."
    elif exe == "sqlx" and arg0 == "database" and arg1 in ("drop", "reset"):
        orm_msg = f"Destructive `sqlx database {arg1}` drops database state."
    elif exe == "knex" and "migrate:rollback" in lower_args and "--all" in lower_args:
        orm_msg = "Destructive `knex migrate:rollback --all` reverts every migration."
    elif exe == "typeorm" and "schema:drop" in lower_args:
        orm_msg = "Destructive `typeorm schema:drop` drops the entire database schema."
    elif exe == "drizzle-kit" and arg0 == "drop":
        orm_msg = "Destructive `drizzle-kit drop` deletes database migrations/schema."
    elif exe in ("sequelize", "sequelize-cli") and "db:drop" in lower_args:
        orm_msg = "Destructive `sequelize db:drop` drops the database."
    elif exe == "php" and arg0.endswith("artisan") and arg1 in _ARTISAN_WIPE_TASKS:
        orm_msg = f"Destructive Laravel `artisan {arg1}` wipes all database tables."
    elif exe == "flyway" and "clean" in lower_args:
        orm_msg = "Destructive `flyway clean` drops all objects in configured schemas."
    elif exe == "liquibase" and any(a in ("drop-all", "dropall") for a in lower_args):
        orm_msg = "Destructive `liquibase drop-all` drops all database objects."

    if orm_msg:
        findings.append(
            Finding(
                "ASG-DB-004",
                Severity.HIGH,
                "database",
                orm_msg,
                raw[:120],
                "Use targeted forward migrations instead of full database reset/flush commands.",
            )
        )
    return findings


def check_database_rules(cmd: str, segments: list[ParsedSegment]) -> list[Finding]:
    """Inspect shell segments, pipes, here-strings, and heredocs for destructive DB/SQL operations."""
    findings: list[Finding] = []
    for seg in segments:
        exe, args = peel_runner_prefix(seg.executable, seg.args)
        findings.extend(_check_standalone_and_orm(exe, args, seg.raw))

    for db_exe, payload, raw in extract_db_cli_payloads(cmd, segments):
        if db_exe in SQL_CLI_EXECUTABLES:
            findings.extend(_inspect_sql_payload(db_exe, payload, raw))
        elif db_exe in ("redis-cli", "valkey-cli", "dragonfly-cli"):
            for line in payload.splitlines():
                toks = [t.lower() for t in line.split() if t.strip()]
                findings.extend(_inspect_redis_tokens(db_exe, toks, raw))
        elif db_exe in ("mongosh", "mongo") and _MONGO_WIPE_RE.search(payload):
            findings.append(
                Finding(
                    "ASG-DB-001",
                    Severity.CRITICAL,
                    "database",
                    f"Destructive MongoDB script piped into `{db_exe}`.",
                    raw[:120],
                    "Require explicit filter criteria and review before dropping collections or databases.",
                )
            )
    return findings
