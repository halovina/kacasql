"""Strict read-only SQL AST validation powered by sqlglot."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from kacasql.core.access_control import AccessPolicy, validate_sql_access
from kacasql.core.errors import SQLGuardError

# Root AST node types permitted for read-only queries.
_ALLOWED_ROOT_TYPES: tuple[type[exp.Expression], ...] = (
    exp.Select,
    exp.Union,
    exp.Intersect,
    exp.Except,
    exp.Values,
    exp.Subquery,
)

# AST node type names forbidden anywhere in the query tree (including CTEs/subqueries).
_FORBIDDEN_NODE_NAMES: tuple[str, ...] = (
    "Insert",
    "Update",
    "Delete",
    "Drop",
    "Alter",
    "Create",
    "TruncateTable",
    "Truncate",
    "Command",
    "Copy",
    "Grant",
    "Revoke",
    "Merge",
    "Into",
    "Transaction",
    "Commit",
    "Rollback",
    "Set",
    "SetItem",
    "Pragma",
    "Lock",
    "Execute",
    "Call",
    "Analyze",
    "Vacuum",
    "Refresh",
    "LoadData",
    "Use",
    "Attach",
    "Detach",
    "Reindex",
)

_FORBIDDEN_NODE_TYPES: tuple[type[exp.Expression], ...] = tuple(
    cls for name in _FORBIDDEN_NODE_NAMES if (cls := getattr(exp, name, None)) is not None
)

# Database functions that can read server files, mutate session/server state,
# terminate connections, acquire locks, or execute dynamic SQL.
FORBIDDEN_FUNCTIONS: frozenset[str] = frozenset(
    {
        # Filesystem & Large Objects (PostgreSQL)
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_ls_logdir",
        "pg_ls_waldir",
        "pg_ls_tmpdir",
        "pg_stat_file",
        "lo_import",
        "lo_export",
        "lo_unlink",
        "lo_create",
        "lo_from_bytea",
        "lo_put",
        # Server control & session mutation
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_switch_wal",
        "pg_create_restore_point",
        "set_config",
        # Advisory locks
        "pg_advisory_lock",
        "pg_advisory_lock_shared",
        "pg_advisory_xact_lock",
        "pg_advisory_xact_lock_shared",
        "pg_try_advisory_lock",
        "pg_try_advisory_lock_shared",
        "pg_try_advisory_xact_lock",
        "pg_try_advisory_xact_lock_shared",
        # External connections & dynamic SQL execution
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "dblink_connect_u",
        "dblink_send_query",
        "query_to_xml",
        "query_to_xml_and_xmlschema",
        "table_to_xml",
        "cursor_to_xml",
        "pg_execute_server_program",
        # Sequence mutation
        "setval",
        "nextval",
        # MySQL filesystem / lock / DoS / UDF functions
        "load_file",
        "get_lock",
        "release_lock",
        "release_all_locks",
        "is_free_lock",
        "is_used_lock",
        "benchmark",
        "sys_exec",
        "sys_eval",
        # SQLite extension / unsafe functions
        "load_extension",
        "sqlite_load_extension",
        "fts3_tokenizer",
        # DuckDB secret / extension / env / external-scan functions
        "duckdb_secrets",
        "which_secret",
        "getenv",
        "install_extension",
        "sqlite_scan",
        "sqlite_attach",
        "postgres_scan",
        "postgres_attach",
        "mysql_scan",
        "mysql_attach",
        "iceberg_scan",
        "delta_scan",
    }
)

# DuckDB table functions that read local files; permitted ONLY when all path literals
# resolve inside `allowed_paths`.
DUCKDB_FILE_READ_FUNCTIONS: frozenset[str] = frozenset(
    {
        "read_parquet",
        "parquet_scan",
        "parquet_metadata",
        "parquet_schema",
        "parquet_file_metadata",
        "parquet_kv_metadata",
        "read_csv",
        "read_csv_auto",
        "sniff_csv",
        "read_json",
        "read_json_auto",
        "read_json_objects",
        "read_ndjson",
        "read_ndjson_auto",
        "read_ndjson_objects",
        "read_text",
        "read_blob",
        "glob",
    }
)

_REMOTE_URL_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_GLOB_CHARS = frozenset({"*", "?", "["})


def _validate_duckdb_file_path(raw_path: str, allowed_dirs: Sequence[Path]) -> None:
    """Ensure a DuckDB file/glob argument is local and strictly within `allowed_dirs`."""
    cleaned = raw_path.strip()
    if not cleaned:
        raise SQLGuardError(
            "Empty file path is not allowed in DuckDB file-reading functions.",
            hint="Provide a local path inside one of the configured `allowed_paths`.",
        )
    if _REMOTE_URL_RE.match(cleaned):
        raise SQLGuardError(
            f"Remote URL '{cleaned}' is blocked in DuckDB read-only sandbox.",
            hint="Only local files inside configured `allowed_paths` are permitted.",
        )
    if not allowed_dirs:
        raise SQLGuardError(
            "Direct file access is disabled for this DuckDB connection (no `allowed_paths` configured).",
            hint="Configure `allowed_paths` for this connection in connections.yaml to query local Parquet/CSV files.",
        )

    # Reject explicit parent-directory traversal before glob stripping
    path_obj = Path(cleaned).expanduser()
    if ".." in path_obj.parts:
        raise SQLGuardError(
            f"Path traversal ('..') is blocked in DuckDB file path '{cleaned}'.",
            hint="Use a clean path inside one of the configured `allowed_paths`.",
        )

    # For glob patterns (e.g. ./data/parquet/*.parquet), resolve the longest non-glob prefix.
    if any(ch in cleaned for ch in _GLOB_CHARS):
        prefix_parts: list[str] = []
        for part in path_obj.parts:
            if any(ch in part for ch in _GLOB_CHARS):
                break
            prefix_parts.append(part)
        target_to_check = Path(*prefix_parts).resolve() if prefix_parts else Path(".").resolve()
    else:
        target_to_check = path_obj.resolve()

    if not any(target_to_check.is_relative_to(allowed_dir) for allowed_dir in allowed_dirs):
        raise SQLGuardError(
            f"File path '{cleaned}' is outside the configured `allowed_paths` sandbox.",
            hint="Query only files located inside the connection's `allowed_paths` directories.",
        )


def _extract_duckdb_path_literals(arg_node: exp.Expression) -> list[str]:
    """Extract static string literal paths from a DuckDB file-reader first argument (string or list)."""
    if isinstance(arg_node, exp.Literal) and arg_node.is_string:
        return [str(arg_node.this)]
    if isinstance(arg_node, exp.Array):
        paths: list[str] = []
        for elem in arg_node.expressions:
            if isinstance(elem, exp.Literal) and elem.is_string:
                paths.append(str(elem.this))
            else:
                raise SQLGuardError(
                    "Dynamic path expressions are not allowed in DuckDB file-reading functions.",
                    hint="Use static string literals inside `allowed_paths`.",
                )
        if not paths:
            raise SQLGuardError("Empty path list is not allowed in DuckDB file-reading functions.")
        return paths
    raise SQLGuardError(
        "Dynamic path expressions are not allowed in DuckDB file-reading functions.",
        hint="Pass a static string literal (or list of string literals) inside `allowed_paths`.",
    )


_DUCKDB_FILE_EXTS: tuple[str, ...] = (
    ".parquet",
    ".csv",
    ".tsv",
    ".json",
    ".ndjson",
    ".jsonl",
    ".txt",
    ".gz",
    ".zst",
    ".duckdb",
    ".db",
    ".sqlite",
)


def _looks_like_file_path(identifier: str) -> bool:
    """Return True if a quoted table identifier in DuckDB looks like a file path or URL."""
    lower = identifier.strip().lower()
    if not lower:
        return False
    if "/" in lower or "\\" in lower or "://" in lower or any(ch in lower for ch in _GLOB_CHARS):
        return True
    return lower.endswith(_DUCKDB_FILE_EXTS)


def _validate_duckdb_file_access(root: exp.Expression, allowed_paths: Sequence[str] | None) -> None:
    """Enforce `allowed_paths` sandboxing on all DuckDB file-reader functions and literal FROM paths."""
    allowed_dirs = [Path(p).expanduser().resolve() for p in (allowed_paths or ())]

    for node in root.walk():
        func_name = _extract_function_name(node)
        if func_name and func_name in DUCKDB_FILE_READ_FUNCTIONS:
            # First positional argument holds the path (or list of paths)
            args = list(node.expressions) if isinstance(node, exp.Anonymous) else [
                v for v in (node.this, *node.expressions) if v is not None
            ]
            if not args:
                raise SQLGuardError(
                    f"DuckDB file function '{func_name}()' requires a static path literal.",
                )
            for path_str in _extract_duckdb_path_literals(args[0]):
                _validate_duckdb_file_path(path_str, allowed_dirs)

        # DuckDB also allows `SELECT * FROM 'path/to/file.parquet'`.
        # sqlglot parses this either as Table(Literal) or Table(quoted Identifier).
        if isinstance(node, exp.Table):
            if isinstance(node.this, exp.Literal) and node.this.is_string:
                _validate_duckdb_file_path(str(node.this.this), allowed_dirs)
            elif isinstance(node.this, exp.Identifier) and node.this.quoted:
                ident_text = str(node.this.this)
                if _looks_like_file_path(ident_text):
                    _validate_duckdb_file_path(ident_text, allowed_dirs)


def _extract_function_name(node: exp.Expression) -> str | None:
    """Return normalized lowercase function name for a function AST node."""
    if isinstance(node, exp.Anonymous):
        return (node.name or "").strip().lower()
    if isinstance(node, exp.Func):
        return (node.sql_name() or "").strip().lower()
    return None


def validate_read_only_sql(
    sql: str,
    *,
    dialect: str = "postgres",
    access_policy: AccessPolicy | None = None,
    allowed_paths: Sequence[str] | None = None,
) -> str:
    """Validate that `sql` is a single, strictly read-only query and obeys access control.

    Returns the stripped SQL statement if valid, or raises `SQLGuardError` / `AccessControlError`.
    """
    if not sql or not sql.strip():
        raise SQLGuardError(
            "SQL query cannot be empty.",
            hint="Provide a single read-only SELECT query.",
        )

    cleaned_sql = sql.strip()

    try:
        parsed = sqlglot.parse(cleaned_sql, read=dialect)
    except ParseError as exc:
        raise SQLGuardError(
            f"SQL syntax could not be parsed for dialect '{dialect}': {exc}",
            hint="Fix the SQL syntax and ensure it is a valid single SELECT statement.",
        ) from exc

    expressions = [node for node in parsed if node is not None]

    if len(expressions) == 0:
        raise SQLGuardError(
            "SQL query contains no executable statement (e.g., comments or semicolons only).",
            hint="Provide a valid SELECT statement.",
        )

    if len(expressions) > 1:
        raise SQLGuardError(
            f"Multiple SQL statements are not allowed (found {len(expressions)} statements).",
            hint="Execute one SELECT query at a time without chained statements.",
        )

    root = expressions[0]

    if not isinstance(root, _ALLOWED_ROOT_TYPES):
        raise SQLGuardError(
            f"Only read-only SELECT queries are allowed; '{root.__class__.__name__}' statements are blocked.",
            hint="KacaSQL v1 operates in strict read-only mode. Rewrite your request as a SELECT query.",
        )

    # Walk the entire AST recursively (including CTEs, subqueries, expressions).
    for node in root.walk():
        if isinstance(node, _FORBIDDEN_NODE_TYPES):
            raise SQLGuardError(
                f"Forbidden SQL operation detected: '{node.__class__.__name__}'.",
                hint="Write, DDL, locking, and session-mutating clauses (including inside CTEs) are blocked.",
            )

        if isinstance(node, exp.Select):
            if node.args.get("into") is not None:
                raise SQLGuardError(
                    "SELECT INTO is not allowed in strict read-only mode.",
                    hint="Remove the INTO clause and run a plain SELECT query.",
                )
            if node.args.get("locks"):
                raise SQLGuardError(
                    "Row-level locking clauses (FOR UPDATE / FOR SHARE) are not allowed.",
                    hint="Remove FOR UPDATE / FOR SHARE from your SELECT query.",
                )

        func_name = _extract_function_name(node)
        if func_name and (func_name in FORBIDDEN_FUNCTIONS or func_name.startswith("dblink")):
            raise SQLGuardError(
                f"Forbidden database function call detected: '{func_name}()'.",
                hint="Functions that access server files, mutate state, or open external links are blocked.",
            )

    if dialect == "duckdb":
        _validate_duckdb_file_access(root, allowed_paths)

    if access_policy is not None:
        validate_sql_access(root, access_policy)

    return cleaned_sql
