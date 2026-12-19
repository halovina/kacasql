"""Strict read-only SQL AST validation powered by sqlglot."""

from __future__ import annotations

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
    }
)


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

    if access_policy is not None:
        validate_sql_access(root, access_policy)

    return cleaned_sql
