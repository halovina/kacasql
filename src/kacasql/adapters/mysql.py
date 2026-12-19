"""MySQL adapter implementation for KacaSQL (Phase 2) using aiomysql."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import ssl
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from urllib.parse import parse_qs, unquote, urlparse

import aiomysql
import pymysql

from kacasql.adapters.base import (
    BaseDatabaseAdapter,
    ColumnInfo,
    ConstraintInfo,
    DatabaseOverview,
    ExplainResult,
    ForeignKeyInfo,
    FreshnessResult,
    InboundForeignKeyInfo,
    IndexInfo,
    RawQueryResult,
    RelationshipInfo,
    SchemaInfo,
    SampleResult,
    SchemaSearchMatch,
    TableDetail,
    TableInfo,
    detect_timestamp_columns,
)
from kacasql.adapters.base import resolve_requested_columns as _resolve_requested_columns
from kacasql.core.config import EffectiveConnectionConfig
from kacasql.core.errors import (
    ConfigError,
    DatabaseExecutionError,
    KacaSQLError,
    QueryTimeoutError,
    SQLGuardError,
    sanitize_message,
)
from kacasql.core.logging_utils import configure_driver_logging
from kacasql.tunnels import SSHTunnelManager, build_ssl_context

logger = logging.getLogger("kacasql.adapters.mysql")

_MYSQL_SYSTEM_SCHEMAS = ("mysql", "information_schema", "performance_schema", "sys")
_INVALID_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")


def _quote_ident(name: str) -> str:
    """Safely quote a MySQL identifier using backticks."""
    return "`" + name.replace("`", "``") + "`"


_MYSQL_ENUM_TYPE_RE = re.compile(r"^\s*(?:enum|set)\s*\((.*)\)\s*$", re.IGNORECASE | re.DOTALL)
_MYSQL_ENUM_LABEL_RE = re.compile(r"'((?:[^'\\]|''|\\.)*)'")


def _parse_mysql_enum_values(column_type: str) -> list[str] | None:
    """Extract labels from a MySQL `enum('a','b')` / `set('x','y')` COLUMN_TYPE string."""
    match = _MYSQL_ENUM_TYPE_RE.match(column_type or "")
    if not match:
        return None
    labels = [
        m.group(1).replace("''", "'").replace("\\'", "'")
        for m in _MYSQL_ENUM_LABEL_RE.finditer(match.group(1))
    ]
    return labels or None


def _format_bytes(size: int | None) -> str | None:
    if size is None:
        return None
    val = float(size)
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{int(val)} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{int(size)} B"


def _parse_mysql_dsn(dsn: str, connection_id: str, dsn_env: str = "") -> dict[str, Any]:
    """Validate and parse a mysql:// DSN string into aiomysql keyword arguments."""
    env_label = f" in '{dsn_env}'" if dsn_env else ""

    if "://" not in dsn:
        raise ConfigError(
            f"Invalid MySQL DSN{env_label} for connection '{connection_id}': missing URI scheme.",
            hint="Use a DSN formatted as mysql://user:password@host:3306/database.",
        )

    scheme = dsn.split("://", 1)[0].lower()
    if scheme not in ("mysql", "mysql+aiomysql", "mysql+pymysql"):
        raise ConfigError(
            f"Invalid MySQL DSN scheme '{scheme}'{env_label} for connection '{connection_id}'.",
            hint="Use a DSN formatted as mysql://user:password@host:3306/database.",
        )

    if _INVALID_PERCENT_RE.search(dsn):
        raise ConfigError(
            f"Invalid MySQL DSN{env_label} for connection '{connection_id}': "
            "contains an unencoded '%' character (invalid URL percent-encoding).",
            hint=(
                "URL-encode literal '%' characters in the DSN username/password as '%25' "
                "(and other reserved URI characters such as '@' -> '%40', '#' -> '%23', ':' -> '%3A')."
            ),
        )

    parsed = urlparse(dsn)
    if parsed.fragment:
        raise ConfigError(
            f"Invalid MySQL DSN{env_label} for connection '{connection_id}': "
            "contains an unexpected '#' character (URL fragment).",
            hint="If the password contains '#', URL-encode it as '%23'.",
        )

    if parsed.netloc.count("@") > 1:
        raise ConfigError(
            f"Invalid MySQL DSN{env_label} for connection '{connection_id}': "
            "contains an unencoded '@' character in credentials.",
            hint="If the username or password contains '@', URL-encode it as '%40'.",
        )

    try:
        port = parsed.port or 3306
    except ValueError as exc:
        raise ConfigError(
            f"Invalid MySQL DSN{env_label} for connection '{connection_id}': "
            "malformed authority or invalid port number.",
            hint=(
                "Verify the port is a valid integer and URL-encode special characters "
                "(':', '@', '#', '%') in the username/password."
            ),
        ) from exc

    if not parsed.hostname:
        raise ConfigError(
            f"MySQL DSN{env_label} for connection '{connection_id}' is missing a hostname.",
            hint="Use a DSN formatted as mysql://user:password@host:3306/database.",
        )

    db_name = unquote(parsed.path.lstrip("/")) if parsed.path else None
    query = parse_qs(parsed.query)

    kwargs: dict[str, Any] = {
        "host": parsed.hostname,
        "port": port,
        "user": unquote(parsed.username) if parsed.username else "",
        "password": unquote(parsed.password) if parsed.password else "",
        "db": db_name or None,
        "charset": query.get("charset", ["utf8mb4"])[0],
        "autocommit": False,
    }

    ssl_param = (query.get("ssl", [""])[0] or query.get("ssl_mode", [""])[0]).lower()
    if ssl_param in ("1", "true", "required", "verify_ca", "verify_identity"):
        kwargs["ssl"] = ssl.create_default_context()

    return kwargs


def _classify_mysql_connection_error(
    exc: Exception, *, connection_id: str, dsn_env: str
) -> tuple[str, str]:
    """Return a clear, credential-free (reason, hint) pair for a MySQL connection error."""
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return (
            "connection timed out while reaching the MySQL server.",
            f"Verify network/firewall/VPN connectivity and that the server in '{dsn_env}' is reachable.",
        )

    err_code: int | None = None
    raw = str(exc).strip()
    if isinstance(exc, pymysql.MySQLError) and exc.args:
        if isinstance(exc.args[0], int):
            err_code = exc.args[0]
        if len(exc.args) > 1:
            raw = str(exc.args[1]).strip()

    lower = raw.lower()

    if err_code == 1045 or "access denied for user" in lower:
        return (
            "authentication failed (access denied for configured user/password).",
            f"Verify the username and password in '{dsn_env}' (ensure special characters are URL-encoded).",
        )
    if err_code == 1049 or "unknown database" in lower:
        return (
            "target database does not exist.",
            f"Verify the database name in '{dsn_env}'.",
        )
    if "connection refused" in lower:
        return (
            "connection refused by MySQL server.",
            f"Verify MySQL is running, reachable, and listening on the host/port configured in '{dsn_env}'.",
        )
    if any(
        needle in lower
        for needle in (
            "nodename nor servname",
            "name or service not known",
            "getaddrinfo failed",
            "temporary failure in name resolution",
        )
    ):
        return (
            "DNS resolution failed for MySQL host.",
            f"Verify the hostname in '{dsn_env}' and your network/VPN connectivity.",
        )
    if "cryptography" in lower and ("sha256_password" in lower or "caching_sha2_password" in lower):
        return (
            "MySQL 8 authentication requires the 'cryptography' package for caching_sha2_password/sha256_password.",
            "Install 'cryptography' in the KacaSQL environment or enable TLS/SSL in the DSN.",
        )
    if any(needle in lower for needle in ("ssl", "tls", "certificate", "secure transport")):
        return (
            "SSL/TLS handshake or server transport policy rejected the connection.",
            f"Check SSL parameters (e.g. '?ssl=true') in '{dsn_env}'.",
        )
    if "timeout" in lower or "timed out" in lower:
        return (
            "connection timed out while reaching the MySQL server.",
            f"Verify network/firewall/VPN connectivity and that the server in '{dsn_env}' is reachable.",
        )
    return (
        sanitize_message(raw) or exc.__class__.__name__,
        f"Verify the MySQL server is reachable and '{dsn_env}' is valid.",
    )


def _extract_mysql_explain_warnings(plan_node: Any, warnings: list[str]) -> None:
    """Recursively inspect a MySQL EXPLAIN FORMAT=JSON tree for common performance warnings."""
    if isinstance(plan_node, list):
        for item in plan_node:
            _extract_mysql_explain_warnings(item, warnings)
        return
    if not isinstance(plan_node, dict):
        return

    table_name = plan_node.get("table_name")
    access_type = plan_node.get("access_type")
    rows_examined = plan_node.get("rows_examined_per_scan") or 0

    if access_type == "ALL" and rows_examined >= 1000:
        warnings.append(
            f"Full table scan (access_type=ALL) on '{table_name or 'table'}' "
            f"(rows_examined_per_scan={rows_examined}). Consider adding an index."
        )

    if plan_node.get("using_filesort"):
        warnings.append("Query requires filesort (using_filesort=true). Consider an index matching ORDER BY.")

    if plan_node.get("using_temporary_table"):
        warnings.append("Query creates a temporary table (using_temporary_table=true).")

    for value in plan_node.values():
        if isinstance(value, (dict, list)):
            _extract_mysql_explain_warnings(value, warnings)


class MySQLAdapter(BaseDatabaseAdapter):
    """Strict read-only MySQL adapter backed by a lazy aiomysql connection pool."""

    def __init__(self, config: EffectiveConnectionConfig) -> None:
        super().__init__(config)
        self._pool: aiomysql.Pool | None = None
        self._tunnel: SSHTunnelManager | None = None
        self._pool_lock = asyncio.Lock()
        self._default_db: str | None = None

    @property
    def dialect(self) -> str:
        return "mysql"

    async def _ensure_pool(self) -> aiomysql.Pool:
        if self._pool is not None:
            return self._pool

        async with self._pool_lock:
            if self._pool is not None:
                return self._pool

            configure_driver_logging()
            dsn = self.config.resolve_dsn()
            dsn_env = self.config.dsn_env or ""
            conn_kwargs = _parse_mysql_dsn(dsn, self.config.connection_id, dsn_env)
            self._default_db = conn_kwargs.get("db")

            if self.config.tls is not None:
                ssl_ctx = build_ssl_context(
                    self.config.tls,
                    connection_id=self.config.connection_id,
                )
                if ssl_ctx is None:
                    conn_kwargs.pop("ssl", None)
                else:
                    conn_kwargs["ssl"] = ssl_ctx

            tunnel: SSHTunnelManager | None = None
            if self.config.ssh_tunnel is not None:
                tunnel = SSHTunnelManager(
                    self.config.ssh_tunnel,
                    connection_id=self.config.connection_id,
                    remote_host=str(conn_kwargs["host"]),
                    remote_port=int(conn_kwargs["port"]),
                )
                local_host, local_port = await tunnel.start()
                conn_kwargs["host"] = local_host
                conn_kwargs["port"] = local_port

            try:
                pool = await asyncio.wait_for(
                    aiomysql.create_pool(
                        minsize=self.config.pool_min_size,
                        maxsize=self.config.pool_max_size,
                        connect_timeout=float(self.config.query_timeout_sec),
                        **conn_kwargs,
                    ),
                    timeout=float(self.config.query_timeout_sec),
                )
            except Exception as exc:
                if tunnel is not None:
                    await tunnel.close()
                reason, hint = _classify_mysql_connection_error(
                    exc,
                    connection_id=self.config.connection_id,
                    dsn_env=dsn_env,
                )
                logger.error(
                    "MySQL connection failed for '%s': %s",
                    self.config.connection_id,
                    reason,
                )
                raise DatabaseExecutionError(
                    f"Failed to connect to MySQL for '{self.config.connection_id}': {reason}",
                    hint=hint,
                ) from exc

            self._tunnel = tunnel
            self._pool = pool
            return pool

    def _map_mysql_error(self, exc: Exception) -> KacaSQLError:
        if isinstance(exc, KacaSQLError):
            return exc

        err_code: int | None = None
        err_msg = str(exc)
        if isinstance(exc, pymysql.MySQLError) and exc.args:
            if isinstance(exc.args[0], int):
                err_code = exc.args[0]
            if len(exc.args) > 1:
                err_msg = str(exc.args[1])

        if err_code in (3024, 1969):
            return QueryTimeoutError(
                f"Query exceeded max_execution_time of {self.config.query_timeout_sec}s on '{self.config.connection_id}'.",
                hint="Add stricter WHERE filters, reduce JOIN scope, or add a smaller LIMIT.",
            )
        if err_code in (1792, 1290):
            return SQLGuardError(
                "Database session rejected a write operation (READ ONLY transaction enforced).",
                hint="KacaSQL only permits read-only SELECT queries.",
            )
        if err_code == 1146:
            return DatabaseExecutionError(
                f"Table or view not found: {err_msg}",
                hint="Call `list_tables` or `search_schema` to verify the exact database/schema and table name.",
            )
        if err_code == 1054:
            return DatabaseExecutionError(
                f"Column not found: {err_msg}",
                hint="Call `describe_table` to inspect exact column names and types.",
            )
        if err_code == 1064:
            return DatabaseExecutionError(
                f"MySQL syntax error: {err_msg}",
                hint="Check MySQL syntax, backtick quoting, and aliases.",
            )
        if err_code in (1044, 1045, 1142, 1143):
            return DatabaseExecutionError(
                f"Insufficient MySQL privileges: {err_msg}",
                hint="Ensure the configured read-only DB user has SELECT privilege on the target schema/table.",
            )
        return DatabaseExecutionError(err_msg)

    @asynccontextmanager
    async def _read_only_cursor(self) -> AsyncIterator[aiomysql.Cursor]:
        """Acquire a pooled connection and open a strict READ ONLY transaction with timeout."""
        pool = await self._ensure_pool()
        timeout_ms = int(self.config.timeout_ms)

        async with pool.acquire() as conn:
            try:
                async with conn.cursor() as cur:
                    await cur.execute("SET SESSION TRANSACTION READ ONLY")
                    await cur.execute(f"SET SESSION max_execution_time = {timeout_ms}")
                    await cur.execute("START TRANSACTION READ ONLY")
                    yield cur
            except Exception as exc:
                raise self._map_mysql_error(exc) from exc
            finally:
                try:
                    await conn.rollback()
                except Exception:
                    pass

    async def _resolve_schema(self, cur: aiomysql.Cursor, schema: str | None) -> str:
        """Resolve schema name in MySQL (falling back from Postgres default 'public' to active DB)."""
        if schema and schema != "public":
            return schema

        if schema == "public":
            await cur.execute(
                "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'public'"
            )
            if await cur.fetchone():
                return "public"

        if self._default_db:
            return self._default_db

        await cur.execute("SELECT DATABASE()")
        row = await cur.fetchone()
        if row and row[0]:
            return str(row[0])

        raise DatabaseExecutionError(
            "No active MySQL database/schema selected.",
            hint="Call `list_schemas` and pass an explicit `schema` parameter.",
        )

    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        query = """
            SELECT
                s.SCHEMA_NAME AS schema_name,
                SUM(CASE WHEN t.TABLE_TYPE = 'BASE TABLE' THEN 1 ELSE 0 END) AS table_count,
                SUM(CASE WHEN t.TABLE_TYPE = 'VIEW' THEN 1 ELSE 0 END) AS view_count
            FROM information_schema.SCHEMATA s
            LEFT JOIN information_schema.TABLES t
                ON t.TABLE_SCHEMA = s.SCHEMA_NAME
            WHERE (%s OR s.SCHEMA_NAME NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys'))
            GROUP BY s.SCHEMA_NAME
            ORDER BY s.SCHEMA_NAME
        """
        async with self._read_only_cursor() as cur:
            await cur.execute(query, (1 if include_system else 0,))
            rows = await cur.fetchall()
        return [
            SchemaInfo(
                name=str(row[0]),
                table_count=int(row[1] or 0),
                view_count=int(row[2] or 0),
            )
            for row in rows
        ]

    async def list_tables(
        self,
        *,
        schema: str = "public",
        include_views: bool = True,
    ) -> list[TableInfo]:
        table_types = ("BASE TABLE", "VIEW") if include_views else ("BASE TABLE",)
        placeholders = ", ".join(["%s"] * len(table_types))
        query = f"""
            SELECT
                TABLE_SCHEMA,
                TABLE_NAME,
                CASE TABLE_TYPE
                    WHEN 'BASE TABLE' THEN 'table'
                    WHEN 'VIEW' THEN 'view'
                    ELSE LOWER(TABLE_TYPE)
                END AS table_type,
                TABLE_ROWS,
                COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS total_bytes,
                NULLIF(TABLE_COMMENT, '') AS table_comment
            FROM information_schema.TABLES
            WHERE TABLE_SCHEMA = %s
              AND TABLE_TYPE IN ({placeholders})
            ORDER BY TABLE_NAME
        """
        async with self._read_only_cursor() as cur:
            target_schema = await self._resolve_schema(cur, schema)
            await cur.execute(query, (target_schema, *table_types))
            rows = await cur.fetchall()

        results: list[TableInfo] = []
        for row in rows:
            t_type = str(row[2])
            comment = row[5]
            # MySQL sets TABLE_COMMENT = 'VIEW' automatically for views; treat as None
            if t_type == "view" and comment == "VIEW":
                comment = None
            results.append(
                TableInfo(
                    schema_name=str(row[0]),
                    name=str(row[1]),
                    table_type=t_type,
                    estimated_rows=int(row[3]) if (t_type == "table" and row[3] is not None) else None,
                    total_size=_format_bytes(int(row[4])) if (t_type == "table" and row[4] is not None) else None,
                    comment=comment,
                )
            )
        return results

    async def search_schema(
        self,
        *,
        query: str,
        schema: str | None = None,
        limit: int = 30,
    ) -> list[SchemaSearchMatch]:
        pattern = f"%{query.lower()}%"
        sql_stmt = """
            SELECT schema_name, table_name, column_name, data_type, match_type, comment
            FROM (
                SELECT
                    t.TABLE_SCHEMA AS schema_name,
                    t.TABLE_NAME AS table_name,
                    NULL AS column_name,
                    NULL AS data_type,
                    'table' AS match_type,
                    NULLIF(t.TABLE_COMMENT, '') AS comment
                FROM information_schema.TABLES t
                WHERE t.TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')
                  AND (%s IS NULL OR t.TABLE_SCHEMA = %s)
                  AND LOWER(t.TABLE_NAME) LIKE %s

                UNION ALL

                SELECT
                    c.TABLE_SCHEMA AS schema_name,
                    c.TABLE_NAME AS table_name,
                    c.COLUMN_NAME AS column_name,
                    c.COLUMN_TYPE AS data_type,
                    'column' AS match_type,
                    NULLIF(c.COLUMN_COMMENT, '') AS comment
                FROM information_schema.COLUMNS c
                WHERE c.TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')
                  AND (%s IS NULL OR c.TABLE_SCHEMA = %s)
                  AND LOWER(c.COLUMN_NAME) LIKE %s
            ) AS matches
            ORDER BY match_type DESC, schema_name, table_name, column_name
            LIMIT %s
        """
        async with self._read_only_cursor() as cur:
            target_schema = await self._resolve_schema(cur, schema) if schema is not None else None
            await cur.execute(
                sql_stmt,
                (target_schema, target_schema, pattern, target_schema, target_schema, pattern, limit),
            )
            rows = await cur.fetchall()

        return [
            SchemaSearchMatch(
                schema_name=str(row[0]),
                table=str(row[1]),
                column=str(row[2]) if row[2] is not None else None,
                data_type=str(row[3]) if row[3] is not None else None,
                match_type=str(row[4]),
                comment=str(row[5]) if row[5] is not None else None,
            )
            for row in rows
        ]

    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        async with self._read_only_cursor() as cur:
            target_schema = await self._resolve_schema(cur, schema)

            # 1. Table metadata
            await cur.execute(
                """
                SELECT
                    CASE TABLE_TYPE
                        WHEN 'BASE TABLE' THEN 'table'
                        WHEN 'VIEW' THEN 'view'
                        ELSE LOWER(TABLE_TYPE)
                    END AS table_type,
                    TABLE_ROWS,
                    COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS total_bytes,
                    NULLIF(TABLE_COMMENT, '') AS table_comment
                FROM information_schema.TABLES
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                """,
                (target_schema, table),
            )
            meta = await cur.fetchone()
            if meta is None:
                raise DatabaseExecutionError(
                    f"Table or view '{target_schema}.{table}' does not exist.",
                    hint=f"Call `list_tables(schema='{target_schema}')` or `search_schema(query='{table}')` to find the exact name.",
                )

            table_type = str(meta[0])
            estimated_rows = int(meta[1]) if (table_type == "table" and meta[1] is not None) else None
            total_size = _format_bytes(int(meta[2])) if (table_type == "table" and meta[2] is not None) else None
            table_comment = None if (table_type == "view" and meta[3] == "VIEW") else meta[3]

            # 2. Columns
            await cur.execute(
                """
                SELECT
                    COLUMN_NAME,
                    COLUMN_TYPE,
                    IS_NULLABLE,
                    COLUMN_DEFAULT,
                    COLUMN_KEY,
                    EXTRA,
                    NULLIF(COLUMN_COMMENT, '')
                FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                ORDER BY ORDINAL_POSITION
                """,
                (target_schema, table),
            )
            columns: list[ColumnInfo] = []
            for r in await cur.fetchall():
                default_val = r[3]
                extra = str(r[5] or "")
                if default_val is None and "auto_increment" in extra.lower():
                    default_val = "AUTO_INCREMENT"
                columns.append(
                    ColumnInfo(
                        name=str(r[0]),
                        data_type=str(r[1]),
                        is_nullable=str(r[2]).upper() == "YES",
                        default=str(default_val) if default_val is not None else None,
                        is_primary_key=str(r[4]).upper() == "PRI",
                        comment=str(r[6]) if r[6] is not None else None,
                        enum_values=_parse_mysql_enum_values(str(r[1])),
                    )
                )

            # 3. Indexes (grouped by INDEX_NAME)
            await cur.execute(
                """
                SELECT
                    INDEX_NAME,
                    NON_UNIQUE,
                    INDEX_TYPE,
                    COLUMN_NAME,
                    SEQ_IN_INDEX
                FROM information_schema.STATISTICS
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                ORDER BY (INDEX_NAME = 'PRIMARY') DESC, INDEX_NAME, SEQ_IN_INDEX
                """,
                (target_schema, table),
            )
            idx_groups: dict[str, dict[str, Any]] = {}
            for r in await cur.fetchall():
                idx_name = str(r[0])
                if idx_name not in idx_groups:
                    idx_groups[idx_name] = {
                        "is_unique": int(r[1]) == 0,
                        "is_primary": idx_name == "PRIMARY",
                        "index_type": str(r[2]),
                        "columns": [],
                    }
                if r[3] is not None:
                    idx_groups[idx_name]["columns"].append(str(r[3]))

            indexes: list[IndexInfo] = []
            for idx_name, info in idx_groups.items():
                cols_str = ", ".join(info["columns"])
                prefix = "PRIMARY KEY" if info["is_primary"] else ("UNIQUE INDEX" if info["is_unique"] else "INDEX")
                indexes.append(
                    IndexInfo(
                        name=idx_name,
                        is_unique=info["is_unique"],
                        is_primary=info["is_primary"],
                        columns=info["columns"],
                        definition=f"{prefix} {idx_name} ({cols_str}) USING {info['index_type']}",
                    )
                )

            # 4. Constraints
            await cur.execute(
                """
                SELECT
                    tc.CONSTRAINT_NAME,
                    tc.CONSTRAINT_TYPE
                FROM information_schema.TABLE_CONSTRAINTS tc
                WHERE tc.TABLE_SCHEMA = %s AND tc.TABLE_NAME = %s
                ORDER BY tc.CONSTRAINT_TYPE, tc.CONSTRAINT_NAME
                """,
                (target_schema, table),
            )
            constraints = [
                ConstraintInfo(
                    name=str(r[0]),
                    constraint_type=str(r[1]),
                    definition=f"{r[1]} ({r[0]})",
                )
                for r in await cur.fetchall()
            ]

            # 5. Foreign keys (outbound)
            await cur.execute(
                """
                SELECT
                    CONSTRAINT_NAME,
                    COLUMN_NAME,
                    REFERENCED_TABLE_SCHEMA,
                    REFERENCED_TABLE_NAME,
                    REFERENCED_COLUMN_NAME
                FROM information_schema.KEY_COLUMN_USAGE
                WHERE TABLE_SCHEMA = %s
                  AND TABLE_NAME = %s
                  AND REFERENCED_TABLE_NAME IS NOT NULL
                ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION
                """,
                (target_schema, table),
            )
            foreign_keys = [
                ForeignKeyInfo(
                    constraint_name=str(r[0]),
                    column=str(r[1]),
                    ref_schema=str(r[2]),
                    ref_table=str(r[3]),
                    ref_column=str(r[4]),
                )
                for r in await cur.fetchall()
            ]

        return TableDetail(
            schema_name=target_schema,
            table=table,
            table_type=table_type,
            estimated_rows=estimated_rows,
            total_size=total_size,
            comment=table_comment,
            columns=columns,
            indexes=indexes,
            constraints=constraints,
            foreign_keys=foreign_keys,
        )

    async def get_table_relationships(
        self,
        *,
        table: str,
        schema: str = "public",
    ) -> RelationshipInfo:
        async with self._read_only_cursor() as cur:
            target_schema = await self._resolve_schema(cur, schema)

            await cur.execute(
                """
                SELECT 1
                FROM information_schema.TABLES
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                """,
                (target_schema, table),
            )
            if await cur.fetchone() is None:
                raise DatabaseExecutionError(
                    f"Table '{target_schema}.{table}' does not exist.",
                    hint=f"Call `list_tables(schema='{target_schema}')` to check available tables.",
                )

            # Outbound FKs
            await cur.execute(
                """
                SELECT
                    CONSTRAINT_NAME,
                    COLUMN_NAME,
                    REFERENCED_TABLE_SCHEMA,
                    REFERENCED_TABLE_NAME,
                    REFERENCED_COLUMN_NAME
                FROM information_schema.KEY_COLUMN_USAGE
                WHERE TABLE_SCHEMA = %s
                  AND TABLE_NAME = %s
                  AND REFERENCED_TABLE_NAME IS NOT NULL
                ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION
                """,
                (target_schema, table),
            )
            outbound = [
                ForeignKeyInfo(
                    constraint_name=str(r[0]),
                    column=str(r[1]),
                    ref_schema=str(r[2]),
                    ref_table=str(r[3]),
                    ref_column=str(r[4]),
                )
                for r in await cur.fetchall()
            ]

            # Inbound FKs
            await cur.execute(
                """
                SELECT
                    CONSTRAINT_NAME,
                    TABLE_SCHEMA,
                    TABLE_NAME,
                    COLUMN_NAME,
                    REFERENCED_COLUMN_NAME
                FROM information_schema.KEY_COLUMN_USAGE
                WHERE REFERENCED_TABLE_SCHEMA = %s
                  AND REFERENCED_TABLE_NAME = %s
                ORDER BY TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION
                """,
                (target_schema, table),
            )
            inbound = [
                InboundForeignKeyInfo(
                    constraint_name=str(r[0]),
                    from_schema=str(r[1]),
                    from_table=str(r[2]),
                    from_column=str(r[3]),
                    to_column=str(r[4]),
                )
                for r in await cur.fetchall()
            ]

        return RelationshipInfo(
            schema_name=target_schema,
            table=table,
            outbound=outbound,
            inbound=inbound,
        )

    async def get_table_sample(
        self,
        *,
        table: str,
        schema: str = "public",
        limit: int = 5,
    ) -> RawQueryResult:
        safe_limit = max(1, min(int(limit), 20))
        start = time.perf_counter()
        async with self._read_only_cursor() as cur:
            target_schema = await self._resolve_schema(cur, schema)
            stmt = f"SELECT * FROM {_quote_ident(target_schema)}.{_quote_ident(table)} LIMIT %s"
            await cur.execute(stmt, (safe_limit,))
            columns = [desc[0] for desc in (cur.description or [])]
            fetched = await cur.fetchall()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return RawQueryResult(
            columns=columns,
            rows=[list(r) for r in fetched],
            truncated=False,
            execution_time_ms=round(elapsed_ms, 2),
        )

    async def sample_rows(
        self,
        *,
        table: str,
        schema: str = "public",
        columns: list[str] | None = None,
        limit: int = 5,
    ) -> SampleResult:
        safe_limit = max(1, min(int(limit), 20))
        start = time.perf_counter()
        async with self._read_only_cursor() as cur:
            target_schema = await self._resolve_schema(cur, schema)
            await cur.execute(
                """
                SELECT COLUMN_NAME
                FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                ORDER BY ORDINAL_POSITION
                """,
                (target_schema, table),
            )
            available = [str(r[0]) for r in await cur.fetchall()]
            if not available:
                raise DatabaseExecutionError(
                    f"Table or view '{target_schema}.{table}' does not exist.",
                    hint=f"Call `list_tables(schema='{target_schema}')` or `search_schema(query='{table}')` to find the exact name.",
                )
            if columns:
                resolved = _resolve_requested_columns(columns, available, f"{target_schema}.{table}")
                projection = ", ".join(_quote_ident(c) for c in resolved)
            else:
                projection = "*"
            stmt = f"SELECT {projection} FROM {_quote_ident(target_schema)}.{_quote_ident(table)} LIMIT %s"
            await cur.execute(stmt, (safe_limit,))
            col_names = [desc[0] for desc in (cur.description or [])]
            fetched = await cur.fetchall()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return SampleResult(
            schema_name=target_schema,
            table=table,
            sampling_method="limit",
            columns=col_names,
            rows=[list(r) for r in fetched],
            truncated=False,
            execution_time_ms=round(elapsed_ms, 2),
        )

    async def execute_read_query(self, *, sql: str, max_rows: int = 50) -> RawQueryResult:
        effective_max = max(1, min(int(max_rows), self.config.hard_max_rows))
        start = time.perf_counter()
        async with self._read_only_cursor() as cur:
            await cur.execute(sql)
            columns = [desc[0] for desc in (cur.description or [])]
            if not columns:
                return RawQueryResult(
                    columns=[],
                    rows=[],
                    truncated=False,
                    execution_time_ms=round((time.perf_counter() - start) * 1000.0, 2),
                )
            fetched = await cur.fetchmany(effective_max + 1)

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        truncated = len(fetched) > effective_max
        rows = [list(r) for r in fetched[:effective_max]]

        return RawQueryResult(
            columns=columns,
            rows=rows,
            truncated=truncated,
            execution_time_ms=round(elapsed_ms, 2),
        )

    async def explain_query(
        self,
        *,
        sql: str,
        analyze: bool = False,
        buffers: bool = False,
    ) -> ExplainResult:
        _ = buffers  # MySQL EXPLAIN does not have a BUFFERS option
        start = time.perf_counter()
        warnings: list[str] = []

        async with self._read_only_cursor() as cur:
            if analyze:
                await cur.execute(f"EXPLAIN ANALYZE {sql}")
                rows = await cur.fetchall()
                plan: Any = "\n".join(str(r[0]) for r in rows) if rows else None
            else:
                await cur.execute(f"EXPLAIN FORMAT=JSON {sql}")
                row = await cur.fetchone()
                raw_json = row[0] if row else None
                try:
                    plan = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
                except json.JSONDecodeError:
                    plan = raw_json
                _extract_mysql_explain_warnings(plan, warnings)

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ExplainResult(
            plan=plan,
            execution_time_ms=round(elapsed_ms, 2),
            warnings=warnings,
        )

    async def get_overview(self) -> DatabaseOverview:
        async with self._read_only_cursor() as cur:
            await cur.execute("SELECT VERSION(), DATABASE(), @@session.time_zone")
            info_row = await cur.fetchone()
            version_str = f"MySQL {info_row[0]}" if info_row and info_row[0] else "MySQL (unknown)"
            db_name = str(info_row[1]) if info_row and info_row[1] else (self._default_db or "none")
            tz_str = str(info_row[2]) if info_row and info_row[2] else "unknown"

            await cur.execute(
                "SELECT ENGINE FROM information_schema.ENGINES WHERE SUPPORT IN ('YES', 'DEFAULT') ORDER BY ENGINE"
            )
            engines = [str(r[0]) for r in await cur.fetchall()]

        schemas = await self.list_schemas(include_system=False)
        return DatabaseOverview(
            connection_id=self.config.connection_id,
            engine=self.config.engine,
            version=version_str,
            database_name=db_name,
            timezone=tz_str,
            extensions=engines,
            schemas=schemas,
        )

    async def check_freshness(
        self,
        *,
        table: str,
        schema: str = "public",
        timestamp_column: str | None = None,
    ) -> FreshnessResult:
        """Return MAX(timestamp_column) using backtick-quoted catalog-validated identifiers."""
        detail = await self.describe_table(table=table, schema=schema)
        candidates = detect_timestamp_columns(detail.columns)
        chosen: str | None = None
        if timestamp_column:
            chosen = _resolve_requested_columns(
                [timestamp_column],
                [c.name for c in detail.columns],
                f"{detail.schema_name}.{detail.table}",
            )[0]
        elif candidates:
            chosen = candidates[0]

        latest_str: str | None = None
        if chosen is not None:
            stmt = (
                f"SELECT MAX({_quote_ident(chosen)}) "
                f"FROM {_quote_ident(detail.schema_name)}.{_quote_ident(detail.table)}"
            )
            async with self._read_only_cursor() as cur:
                await cur.execute(stmt)
                row = await cur.fetchone()
            if row and row[0] is not None:
                latest_str = row[0].isoformat() if hasattr(row[0], "isoformat") else str(row[0])

        return FreshnessResult(
            schema_name=detail.schema_name,
            table=detail.table,
            timestamp_column=chosen,
            latest_value=latest_str,
            stats_last_analyzed=detail.stats_last_analyzed,
            estimated_rows=detail.estimated_rows,
            candidate_columns=candidates,
        )

    async def close(self) -> None:
        if self._pool is not None:
            self._pool.close()
            await self._pool.wait_closed()
            self._pool = None
        if self._tunnel is not None:
            await self._tunnel.close()
            self._tunnel = None
