"""PostgreSQL adapter implementation for KacaSQL (Phase 1) using psycopg v3 async."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from urllib.parse import urlparse

import psycopg
from psycopg import conninfo as pg_conninfo
from psycopg import errors as pg_errors
from psycopg import sql as pg_sql
from psycopg_pool import AsyncConnectionPool

from kacasql.adapters.base import (
    BaseDatabaseAdapter,
    ColumnInfo,
    ColumnProfile,
    ConstraintInfo,
    DatabaseOverview,
    ExplainResult,
    ForeignKeyInfo,
    FreshnessResult,
    InboundForeignKeyInfo,
    IndexInfo,
    RawQueryResult,
    RelationshipInfo,
    SampleResult,
    SchemaInfo,
    SchemaSearchMatch,
    TableDetail,
    TableInfo,
    TableProfile,
    detect_timestamp_columns,
)
from kacasql.adapters.base import resolve_requested_columns as _resolve_requested_columns
from kacasql.core.config import EffectiveConnectionConfig, has_valid_uri_host_ports
from kacasql.core.errors import (
    ConfigError,
    DatabaseExecutionError,
    KacaSQLError,
    QueryTimeoutError,
    SQLGuardError,
    sanitize_message,
)
from kacasql.core.logging_utils import configure_driver_logging
from kacasql.tunnels import (
    SSHTunnelManager,
    apply_postgres_tls_kwargs,
    extract_dsn_target,
    rewrite_dsn_host_port,
)

logger = logging.getLogger("kacasql.adapters.postgres")

_INVALID_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
# Below this estimated row count, TABLESAMPLE SYSTEM (1) frequently returns 0 rows; use LIMIT.
_TABLESAMPLE_MIN_ROWS = 10_000


def _validate_postgres_dsn(dsn: str, *, connection_id: str, dsn_env: str) -> None:
    """Validate a PostgreSQL DSN before creating AsyncConnectionPool.

    Raises a fail-fast, credential-free ConfigError with a clear explanation of what is
    wrong so libpq never logs plaintext password tokens or retries for 15s on syntax errors.
    """
    if "://" in dsn:
        scheme = dsn.split("://", 1)[0].lower()
        if scheme not in ("postgres", "postgresql"):
            raise ConfigError(
                f"Invalid PostgreSQL DSN scheme '{scheme}' in '{dsn_env}' for connection '{connection_id}'.",
                hint="Use a PostgreSQL URI starting with 'postgresql://' or 'postgres://', or a libpq key=value string.",
            )

        if _INVALID_PERCENT_RE.search(dsn):
            raise ConfigError(
                f"Invalid PostgreSQL DSN in '{dsn_env}' for connection '{connection_id}': "
                "contains an unencoded '%' character (invalid URL percent-encoding).",
                hint=(
                    "URL-encode literal '%' characters in the DSN username/password as '%25' "
                    "(and other reserved URI characters such as '@' -> '%40', '#' -> '%23', ':' -> '%3A')."
                ),
            )

        parsed = urlparse(dsn)
        if parsed.fragment:
            raise ConfigError(
                f"Invalid PostgreSQL DSN in '{dsn_env}' for connection '{connection_id}': "
                "contains an unexpected '#' character (URL fragment).",
                hint="If the password contains '#', URL-encode it as '%23'.",
            )

        if parsed.netloc.count("@") > 1:
            raise ConfigError(
                f"Invalid PostgreSQL DSN in '{dsn_env}' for connection '{connection_id}': "
                "contains an unencoded '@' character in credentials.",
                hint="If the username or password contains '@', URL-encode it as '%40'.",
            )

        if not has_valid_uri_host_ports(parsed.netloc):
            raise ConfigError(
                f"Invalid PostgreSQL DSN in '{dsn_env}' for connection '{connection_id}': "
                "malformed authority or invalid port number.",
                hint=(
                    "Verify the port is a valid integer and URL-encode special characters "
                    "(':', '@', '#', '%') in the username/password."
                ),
            )

        if not parsed.hostname and "host=" not in parsed.query:
            raise ConfigError(
                f"Invalid PostgreSQL DSN in '{dsn_env}' for connection '{connection_id}': missing hostname.",
                hint="Use a DSN formatted as postgresql://user:password@host:5432/database.",
            )

    try:
        pg_conninfo.conninfo_to_dict(dsn)
    except Exception as exc:
        raw_lower = str(exc).lower()
        if "percent-encoded" in raw_lower:
            raise ConfigError(
                f"Invalid PostgreSQL DSN in '{dsn_env}' for connection '{connection_id}': "
                "invalid URL percent-encoding.",
                hint="URL-encode literal '%' in the DSN username/password as '%25'.",
            ) from exc
        if 'missing "="' in raw_lower:
            raise ConfigError(
                f"Invalid PostgreSQL DSN in '{dsn_env}' for connection '{connection_id}': "
                "malformed key=value connection string (missing '=').",
                hint="Use a valid 'postgresql://user:password@host:5432/db' URI or 'host=... dbname=...' key=value string.",
            ) from exc
        raise ConfigError(
            f"Invalid PostgreSQL DSN in '{dsn_env}' for connection '{connection_id}': "
            f"{sanitize_message(str(exc).strip())}",
            hint="Verify the DSN format and URL-encode any special characters in credentials.",
        ) from exc


def _classify_pg_connection_error(
    exc: Exception, *, connection_id: str, dsn_env: str
) -> tuple[str, str]:
    """Return a clear, credential-free (reason, hint) pair for a PostgreSQL connection error."""
    raw = str(exc).strip()
    lower = raw.lower()

    if "percent-encoded" in lower:
        return (
            "invalid URL percent-encoding in DSN (likely an unencoded '%' in password).",
            f"URL-encode literal '%' as '%25' in '{dsn_env}'.",
        )
    if "password authentication failed" in lower or "authentication failed" in lower:
        return (
            "authentication failed (invalid username or password).",
            f"Verify the username and password in '{dsn_env}' (ensure special characters are URL-encoded).",
        )
    if "database" in lower and "does not exist" in lower:
        return (
            "target database does not exist.",
            f"Verify the database name in '{dsn_env}'.",
        )
    if "role" in lower and "does not exist" in lower:
        return (
            "database role/user does not exist.",
            f"Verify the username in '{dsn_env}'.",
        )
    if "connection refused" in lower:
        return (
            "connection refused by database server.",
            f"Verify PostgreSQL is running, reachable, and listening on the host/port configured in '{dsn_env}'.",
        )
    if any(
        needle in lower
        for needle in (
            "nodename nor servname",
            "name or service not known",
            "could not translate host name",
            "temporary failure in name resolution",
        )
    ):
        return (
            "DNS resolution failed for database host.",
            f"Verify the hostname in '{dsn_env}' and your network/VPN connectivity.",
        )
    if any(needle in lower for needle in ("ssl", "pg_hba.conf", "no encryption", "certificate")):
        return (
            "SSL/TLS handshake or pg_hba.conf policy rejected the connection.",
            f"Check SSL parameters (e.g. '?sslmode=require') in '{dsn_env}' or server access rules.",
        )
    if "timeout" in lower or "timed out" in lower:
        return (
            "connection timed out while reaching the database server.",
            f"Verify network/firewall/VPN connectivity and that the server in '{dsn_env}' is reachable.",
        )
    return (
        sanitize_message(raw) or exc.__class__.__name__,
        f"Verify the database is reachable and '{dsn_env}' is valid.",
    )


def _extract_explain_warnings(plan_node: Any, warnings: list[str]) -> None:
    """Recursively inspect a PostgreSQL JSON EXPLAIN plan for common performance warnings."""
    if isinstance(plan_node, list):
        for item in plan_node:
            _extract_explain_warnings(item, warnings)
        return
    if not isinstance(plan_node, dict):
        return

    node_type = plan_node.get("Node Type")
    relation = plan_node.get("Relation Name")
    plan_rows = plan_node.get("Plan Rows") or 0
    actual_rows = plan_node.get("Actual Rows")

    if node_type == "Seq Scan" and (plan_rows >= 1000 or (actual_rows is not None and actual_rows >= 1000)):
        warnings.append(
            f"Sequential Scan on '{relation or 'table'}' (estimated_rows={plan_rows}"
            + (f", actual_rows={actual_rows}" if actual_rows is not None else "")
            + "). Consider adding an index on filter/join columns."
        )

    if node_type == "Sort" and plan_node.get("Sort Space Type") == "Disk":
        warnings.append(
            f"Sort spilled to disk ({plan_node.get('Sort Space Used')} kB). "
            "Consider an index matching ORDER BY or reducing result set."
        )

    if "Plan" in plan_node:
        _extract_explain_warnings(plan_node["Plan"], warnings)
    if "Plans" in plan_node:
        _extract_explain_warnings(plan_node["Plans"], warnings)


class PostgresAdapter(BaseDatabaseAdapter):
    """Strict read-only PostgreSQL adapter backed by a lazy psycopg v3 AsyncConnectionPool."""

    def __init__(self, config: EffectiveConnectionConfig) -> None:
        super().__init__(config)
        self._pool: AsyncConnectionPool[Any] | None = None
        self._tunnel: SSHTunnelManager | None = None
        self._pool_lock = asyncio.Lock()

    @property
    def dialect(self) -> str:
        return "postgres"

    async def _ensure_pool(self) -> AsyncConnectionPool[Any]:
        if self._pool is not None:
            return self._pool

        async with self._pool_lock:
            if self._pool is not None:
                return self._pool

            configure_driver_logging()
            dsn = self.config.resolve_dsn()
            dsn_env = self.config.dsn_env or ""
            _validate_postgres_dsn(
                dsn,
                connection_id=self.config.connection_id,
                dsn_env=dsn_env,
            )

            connect_kwargs: dict[str, Any] = {"autocommit": False}
            if self.config.tls is not None:
                connect_kwargs.update(
                    apply_postgres_tls_kwargs(
                        self.config.tls,
                        connection_id=self.config.connection_id,
                    )
                )

            effective_dsn = dsn
            tunnel: SSHTunnelManager | None = None
            if self.config.ssh_tunnel is not None:
                remote_host, remote_port = extract_dsn_target(
                    dsn,
                    engine="postgres",
                    connection_id=self.config.connection_id,
                )
                tunnel = SSHTunnelManager(
                    self.config.ssh_tunnel,
                    connection_id=self.config.connection_id,
                    remote_host=remote_host,
                    remote_port=remote_port,
                )
                local_host, local_port = await tunnel.start()
                if self.config.tls is not None and self.config.tls.mode == "verify-full":
                    # libpq verifies certificate hostname against `host` while connecting to `hostaddr`.
                    connect_kwargs["host"] = self.config.tls.server_hostname or tunnel.remote_host
                    connect_kwargs["hostaddr"] = local_host
                    connect_kwargs["port"] = local_port
                else:
                    effective_dsn = rewrite_dsn_host_port(
                        dsn,
                        engine="postgres",
                        local_host=local_host,
                        local_port=local_port,
                    )

            last_connect_error: list[Exception] = []

            class _TrackingAsyncConnection(psycopg.AsyncConnection[Any]):
                @classmethod
                async def connect(cls, conninfo: str = "", **kwargs: Any) -> Any:
                    try:
                        return await super().connect(conninfo, **kwargs)
                    except Exception as conn_exc:
                        last_connect_error[:] = [conn_exc]
                        raise

            pool = AsyncConnectionPool(
                conninfo=effective_dsn,
                connection_class=_TrackingAsyncConnection,
                min_size=self.config.pool_min_size,
                max_size=self.config.pool_max_size,
                open=False,
                kwargs=connect_kwargs,
            )
            try:
                await pool.open(wait=True, timeout=float(self.config.query_timeout_sec))
            except Exception as exc:
                await pool.close()
                if tunnel is not None:
                    await tunnel.close()
                root_exc = last_connect_error[0] if last_connect_error else exc
                reason, hint = _classify_pg_connection_error(
                    root_exc,
                    connection_id=self.config.connection_id,
                    dsn_env=dsn_env,
                )
                logger.error(
                    "PostgreSQL connection failed for '%s': %s",
                    self.config.connection_id,
                    reason,
                )
                raise DatabaseExecutionError(
                    f"Failed to connect to PostgreSQL for '{self.config.connection_id}': {reason}",
                    hint=hint,
                ) from exc
            self._tunnel = tunnel
            self._pool = pool
            return pool

    def _map_pg_error(self, exc: Exception) -> KacaSQLError:
        if isinstance(exc, KacaSQLError):
            return exc
        if isinstance(exc, pg_errors.QueryCanceled):
            return QueryTimeoutError(
                f"Query exceeded statement timeout of {self.config.query_timeout_sec}s on '{self.config.connection_id}'.",
                hint="Add stricter WHERE filters, reduce JOIN scope, or add a smaller LIMIT.",
            )
        if isinstance(exc, pg_errors.ReadOnlySqlTransaction):
            return SQLGuardError(
                "Database session rejected a write operation (READ ONLY transaction enforced).",
                hint="KacaSQL v1 only permits read-only SELECT queries.",
            )
        if isinstance(exc, pg_errors.UndefinedTable):
            return DatabaseExecutionError(
                f"Table or relation not found: {exc.diag.message_primary or exc}",
                hint="Call `list_tables` or `search_schema` to verify the exact schema and table name.",
            )
        if isinstance(exc, pg_errors.UndefinedColumn):
            return DatabaseExecutionError(
                f"Column not found: {exc.diag.message_primary or exc}",
                hint="Call `describe_table` to inspect exact column names and types.",
            )
        if isinstance(exc, pg_errors.SyntaxError):
            return DatabaseExecutionError(
                f"PostgreSQL syntax error: {exc.diag.message_primary or exc}",
                hint="Check PostgreSQL syntax, identifier quoting, and aliases.",
            )
        if isinstance(exc, pg_errors.InsufficientPrivilege):
            return DatabaseExecutionError(
                f"Insufficient database privileges: {exc.diag.message_primary or exc}",
                hint="Ensure the configured read-only DB role has USAGE on the schema and SELECT on the target table.",
            )
        if isinstance(exc, psycopg.Error):
            primary = getattr(getattr(exc, "diag", None), "message_primary", None)
            detail = getattr(getattr(exc, "diag", None), "message_detail", None)
            msg = primary or str(exc)
            if detail:
                msg = f"{msg} ({detail})"
            return DatabaseExecutionError(msg)
        return DatabaseExecutionError(str(exc))

    @asynccontextmanager
    async def _read_only_cursor(self) -> AsyncIterator[psycopg.AsyncCursor[Any]]:
        """Acquire a pooled connection and open a strict READ ONLY transaction with timeout."""
        pool = await self._ensure_pool()
        timeout_ms = int(self.config.timeout_ms)

        async with pool.connection() as conn:
            try:
                async with conn.cursor() as cur:
                    await cur.execute("BEGIN TRANSACTION READ ONLY")
                    await cur.execute(
                        pg_sql.SQL("SET LOCAL statement_timeout = {}").format(
                            pg_sql.Literal(timeout_ms)
                        )
                    )
                    yield cur
            except Exception as exc:
                raise self._map_pg_error(exc) from exc
            finally:
                try:
                    await conn.rollback()
                except Exception:
                    pass

    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        query = """
            SELECT
                n.nspname AS schema_name,
                COUNT(*) FILTER (WHERE c.relkind IN ('r', 'p')) AS table_count,
                COUNT(*) FILTER (WHERE c.relkind IN ('v', 'm')) AS view_count
            FROM pg_catalog.pg_namespace n
            LEFT JOIN pg_catalog.pg_class c
                ON c.relnamespace = n.oid
                AND c.relkind IN ('r', 'p', 'v', 'm')
            WHERE (%s OR (n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%%' AND n.nspname NOT LIKE 'pg_temp_%%'))
            GROUP BY n.nspname
            ORDER BY n.nspname
        """
        async with self._read_only_cursor() as cur:
            await cur.execute(query, (include_system,))
            rows = await cur.fetchall()
        return [
            SchemaInfo(name=row[0], table_count=int(row[1]), view_count=int(row[2]))
            for row in rows
        ]

    async def list_tables(
        self,
        *,
        schema: str = "public",
        include_views: bool = True,
    ) -> list[TableInfo]:
        relkinds = ("r", "p", "v", "m") if include_views else ("r", "p")
        query = """
            SELECT
                n.nspname AS schema_name,
                c.relname AS table_name,
                CASE c.relkind
                    WHEN 'r' THEN 'table'
                    WHEN 'p' THEN 'table'
                    WHEN 'v' THEN 'view'
                    WHEN 'm' THEN 'materialized_view'
                    ELSE 'other'
                END AS table_type,
                CASE
                    WHEN c.relkind = 'p' THEN (
                        SELECT CASE
                            WHEN BOOL_OR(pc.reltuples >= 0) THEN SUM(GREATEST(pc.reltuples, 0))::bigint
                            ELSE NULL
                        END
                        FROM pg_catalog.pg_partition_tree(c.oid) pt
                        JOIN pg_catalog.pg_class pc ON pc.oid = pt.relid
                        WHERE pt.isleaf
                    )
                    WHEN c.relkind IN ('r', 'm') AND c.reltuples >= 0 THEN c.reltuples::bigint
                    ELSE NULL
                END AS estimated_rows,
                CASE
                    WHEN c.relkind = 'p' THEN (
                        SELECT pg_size_pretty(COALESCE(SUM(pg_total_relation_size(pt.relid)), 0)::bigint)
                        FROM pg_catalog.pg_partition_tree(c.oid) pt
                        WHERE pt.isleaf
                    )
                    WHEN c.relkind IN ('r', 'm') THEN pg_size_pretty(pg_total_relation_size(c.oid))
                    ELSE NULL
                END AS total_size,
                CASE
                    WHEN c.relkind = 'p' THEN (
                        SELECT MAX(GREATEST(pst.last_analyze, pst.last_autoanalyze))
                        FROM pg_catalog.pg_partition_tree(c.oid) pt
                        JOIN pg_catalog.pg_stat_all_tables pst ON pst.relid = pt.relid
                        WHERE pt.isleaf
                    )
                    WHEN c.relkind IN ('r', 'm') THEN GREATEST(st.last_analyze, st.last_autoanalyze)
                    ELSE NULL
                END AS stats_last_analyzed,
                obj_description(c.oid, 'pg_class') AS comment
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            LEFT JOIN pg_catalog.pg_stat_all_tables st ON st.relid = c.oid
            WHERE n.nspname = %s
              AND c.relkind = ANY(%s)
            ORDER BY c.relname
        """
        async with self._read_only_cursor() as cur:
            await cur.execute(query, (schema, list(relkinds)))
            rows = await cur.fetchall()
        return [
            TableInfo(
                schema_name=row[0],
                name=row[1],
                table_type=row[2],
                estimated_rows=int(row[3]) if row[3] is not None else None,
                total_size=row[4],
                stats_last_analyzed=(
                    row[5].isoformat() if hasattr(row[5], "isoformat") else row[5]
                ),
                comment=row[6],
            )
            for row in rows
        ]

    async def search_schema(
        self,
        *,
        query: str,
        schema: str | None = None,
        limit: int = 30,
    ) -> list[SchemaSearchMatch]:
        pattern = f"%{query}%"
        sql_stmt = """
            WITH matches AS (
                SELECT
                    n.nspname AS schema_name,
                    c.relname AS table_name,
                    NULL::text AS column_name,
                    NULL::text AS data_type,
                    'table'::text AS match_type,
                    obj_description(c.oid, 'pg_class') AS comment
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE c.relkind IN ('r', 'p', 'v', 'm')
                  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                  AND n.nspname NOT LIKE 'pg_toast%%'
                  AND (%s::text IS NULL OR n.nspname = %s)
                  AND c.relname ILIKE %s

                UNION ALL

                SELECT
                    n.nspname AS schema_name,
                    c.relname AS table_name,
                    a.attname AS column_name,
                    pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
                    'column'::text AS match_type,
                    col_description(c.oid, a.attnum) AS comment
                FROM pg_catalog.pg_attribute a
                JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE c.relkind IN ('r', 'p', 'v', 'm')
                  AND a.attnum > 0
                  AND NOT a.attisdropped
                  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                  AND n.nspname NOT LIKE 'pg_toast%%'
                  AND (%s::text IS NULL OR n.nspname = %s)
                  AND a.attname ILIKE %s
            )
            SELECT schema_name, table_name, column_name, data_type, match_type, comment
            FROM matches
            ORDER BY match_type DESC, schema_name, table_name, column_name NULLS FIRST
            LIMIT %s
        """
        async with self._read_only_cursor() as cur:
            await cur.execute(sql_stmt, (schema, schema, pattern, schema, schema, pattern, limit))
            rows = await cur.fetchall()

        return [
            SchemaSearchMatch(
                schema_name=row[0],
                table=row[1],
                column=row[2],
                data_type=row[3],
                match_type=row[4],
                comment=row[5],
            )
            for row in rows
        ]

    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        async with self._read_only_cursor() as cur:
            # 1. Basic table metadata (aggregates size, rows & analyze time across leaf partitions)
            await cur.execute(
                """
                SELECT
                    c.oid,
                    CASE c.relkind
                        WHEN 'r' THEN 'table'
                        WHEN 'p' THEN 'table'
                        WHEN 'v' THEN 'view'
                        WHEN 'm' THEN 'materialized_view'
                        ELSE 'other'
                    END AS table_type,
                    CASE
                        WHEN c.relkind = 'p' THEN (
                            SELECT CASE
                                WHEN BOOL_OR(pc.reltuples >= 0) THEN SUM(GREATEST(pc.reltuples, 0))::bigint
                                ELSE NULL
                            END
                            FROM pg_catalog.pg_partition_tree(c.oid) pt
                            JOIN pg_catalog.pg_class pc ON pc.oid = pt.relid
                            WHERE pt.isleaf
                        )
                        WHEN c.relkind IN ('r', 'm') AND c.reltuples >= 0 THEN c.reltuples::bigint
                        ELSE NULL
                    END AS estimated_rows,
                    CASE
                        WHEN c.relkind = 'p' THEN (
                            SELECT pg_size_pretty(COALESCE(SUM(pg_total_relation_size(pt.relid)), 0)::bigint)
                            FROM pg_catalog.pg_partition_tree(c.oid) pt
                            WHERE pt.isleaf
                        )
                        WHEN c.relkind IN ('r', 'm') THEN pg_size_pretty(pg_total_relation_size(c.oid))
                        ELSE NULL
                    END AS total_size,
                    CASE
                        WHEN c.relkind = 'p' THEN (
                            SELECT MAX(GREATEST(pst.last_analyze, pst.last_autoanalyze))
                            FROM pg_catalog.pg_partition_tree(c.oid) pt
                            JOIN pg_catalog.pg_stat_all_tables pst ON pst.relid = pt.relid
                            WHERE pt.isleaf
                        )
                        WHEN c.relkind IN ('r', 'm') THEN GREATEST(st.last_analyze, st.last_autoanalyze)
                        ELSE NULL
                    END AS stats_last_analyzed,
                    obj_description(c.oid, 'pg_class') AS comment
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                LEFT JOIN pg_catalog.pg_stat_all_tables st ON st.relid = c.oid
                WHERE n.nspname = %s AND c.relname = %s AND c.relkind IN ('r', 'p', 'v', 'm')
                """,
                (schema, table),
            )
            meta = await cur.fetchone()
            if meta is None:
                raise DatabaseExecutionError(
                    f"Table or view '{schema}.{table}' does not exist.",
                    hint=f"Call `list_tables(schema='{schema}')` or `search_schema(query='{table}')` to find the exact name.",
                )

            table_oid, table_type, estimated_rows, total_size, stats_last_analyzed, table_comment = meta

            # 2. Columns
            await cur.execute(
                """
                SELECT
                    a.attname AS column_name,
                    pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
                    NOT a.attnotnull AS is_nullable,
                    pg_catalog.pg_get_expr(ad.adbin, ad.adrelid) AS column_default,
                    COALESCE(
                        EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_index i
                            WHERE i.indrelid = a.attrelid
                              AND i.indisprimary
                              AND a.attnum = ANY(i.indkey)
                        ),
                        FALSE
                    ) AS is_primary_key,
                    col_description(a.attrelid, a.attnum) AS comment,
                    CASE
                        WHEN t.typtype = 'e' THEN ARRAY(
                            SELECT e.enumlabel::text
                            FROM pg_catalog.pg_enum e
                            WHERE e.enumtypid = t.oid
                            ORDER BY e.enumsortorder
                        )
                        ELSE NULL
                    END AS enum_values
                FROM pg_catalog.pg_attribute a
                LEFT JOIN pg_catalog.pg_attrdef ad
                    ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
                LEFT JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
                WHERE a.attrelid = %s
                  AND a.attnum > 0
                  AND NOT a.attisdropped
                ORDER BY a.attnum
                """,
                (table_oid,),
            )
            col_rows = await cur.fetchall()
            columns = [
                ColumnInfo(
                    name=r[0],
                    data_type=r[1],
                    is_nullable=bool(r[2]),
                    default=r[3],
                    is_primary_key=bool(r[4]),
                    comment=r[5],
                    enum_values=list(r[6]) if r[6] is not None else None,
                )
                for r in col_rows
            ]

            # 3. Indexes
            await cur.execute(
                """
                SELECT
                    ic.relname AS index_name,
                    i.indisunique AS is_unique,
                    i.indisprimary AS is_primary,
                    ARRAY(
                        SELECT pg_get_indexdef(i.indexrelid, k + 1, TRUE)
                        FROM generate_subscripts(i.indkey, 1) AS k
                        ORDER BY k
                    ) AS index_columns,
                    pg_get_indexdef(i.indexrelid) AS index_def
                FROM pg_catalog.pg_index i
                JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
                WHERE i.indrelid = %s
                ORDER BY i.indisprimary DESC, ic.relname
                """,
                (table_oid,),
            )
            idx_rows = await cur.fetchall()
            indexes = [
                IndexInfo(
                    name=r[0],
                    is_unique=bool(r[1]),
                    is_primary=bool(r[2]),
                    columns=list(r[3] or []),
                    definition=r[4],
                )
                for r in idx_rows
            ]

            # 4. Constraints
            await cur.execute(
                """
                SELECT
                    con.conname AS constraint_name,
                    CASE con.contype
                        WHEN 'p' THEN 'PRIMARY KEY'
                        WHEN 'u' THEN 'UNIQUE'
                        WHEN 'c' THEN 'CHECK'
                        WHEN 'f' THEN 'FOREIGN KEY'
                        WHEN 'x' THEN 'EXCLUDE'
                        ELSE con.contype::text
                    END AS constraint_type,
                    pg_get_constraintdef(con.oid) AS definition
                FROM pg_catalog.pg_constraint con
                WHERE con.conrelid = %s
                ORDER BY con.contype, con.conname
                """,
                (table_oid,),
            )
            con_rows = await cur.fetchall()
            constraints = [
                ConstraintInfo(name=r[0], constraint_type=r[1], definition=r[2])
                for r in con_rows
            ]

            # 5. Foreign Keys (outbound)
            await cur.execute(
                """
                SELECT
                    con.conname AS constraint_name,
                    att.attname AS column_name,
                    rn.nspname AS ref_schema,
                    rc.relname AS ref_table,
                    ratt.attname AS ref_column
                FROM pg_catalog.pg_constraint con
                JOIN UNNEST(con.conkey, con.confkey) WITH ORDINALITY AS cols(attnum, confattnum, ord) ON TRUE
                JOIN pg_catalog.pg_attribute att
                    ON att.attrelid = con.conrelid AND att.attnum = cols.attnum
                JOIN pg_catalog.pg_class rc ON rc.oid = con.confrelid
                JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
                JOIN pg_catalog.pg_attribute ratt
                    ON ratt.attrelid = con.confrelid AND ratt.attnum = cols.confattnum
                WHERE con.contype = 'f' AND con.conrelid = %s
                ORDER BY con.conname, cols.ord
                """,
                (table_oid,),
            )
            fk_rows = await cur.fetchall()
            foreign_keys = [
                ForeignKeyInfo(
                    constraint_name=r[0],
                    column=r[1],
                    ref_schema=r[2],
                    ref_table=r[3],
                    ref_column=r[4],
                )
                for r in fk_rows
            ]

        return TableDetail(
            schema_name=schema,
            table=table,
            table_type=table_type,
            estimated_rows=int(estimated_rows) if estimated_rows is not None else None,
            total_size=total_size,
            stats_last_analyzed=(
                stats_last_analyzed.isoformat()
                if hasattr(stats_last_analyzed, "isoformat")
                else stats_last_analyzed
            ),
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
            await cur.execute(
                """
                SELECT c.oid
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = %s AND c.relname = %s AND c.relkind IN ('r', 'p', 'v', 'm')
                """,
                (schema, table),
            )
            row = await cur.fetchone()
            if row is None:
                raise DatabaseExecutionError(
                    f"Table '{schema}.{table}' does not exist.",
                    hint=f"Call `list_tables(schema='{schema}')` to check available tables.",
                )
            table_oid = row[0]

            # Outbound FKs
            await cur.execute(
                """
                SELECT
                    con.conname,
                    att.attname,
                    rn.nspname,
                    rc.relname,
                    ratt.attname
                FROM pg_catalog.pg_constraint con
                JOIN UNNEST(con.conkey, con.confkey) WITH ORDINALITY AS cols(attnum, confattnum, ord) ON TRUE
                JOIN pg_catalog.pg_attribute att
                    ON att.attrelid = con.conrelid AND att.attnum = cols.attnum
                JOIN pg_catalog.pg_class rc ON rc.oid = con.confrelid
                JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
                JOIN pg_catalog.pg_attribute ratt
                    ON ratt.attrelid = con.confrelid AND ratt.attnum = cols.confattnum
                WHERE con.contype = 'f' AND con.conrelid = %s
                ORDER BY con.conname, cols.ord
                """,
                (table_oid,),
            )
            outbound = [
                ForeignKeyInfo(
                    constraint_name=r[0],
                    column=r[1],
                    ref_schema=r[2],
                    ref_table=r[3],
                    ref_column=r[4],
                )
                for r in await cur.fetchall()
            ]

            # Inbound FKs
            await cur.execute(
                """
                SELECT
                    con.conname,
                    fn.nspname,
                    fc.relname,
                    fatt.attname,
                    tatt.attname
                FROM pg_catalog.pg_constraint con
                JOIN UNNEST(con.conkey, con.confkey) WITH ORDINALITY AS cols(attnum, confattnum, ord) ON TRUE
                JOIN pg_catalog.pg_class fc ON fc.oid = con.conrelid
                JOIN pg_catalog.pg_namespace fn ON fn.oid = fc.relnamespace
                JOIN pg_catalog.pg_attribute fatt
                    ON fatt.attrelid = con.conrelid AND fatt.attnum = cols.attnum
                JOIN pg_catalog.pg_attribute tatt
                    ON tatt.attrelid = con.confrelid AND tatt.attnum = cols.confattnum
                WHERE con.contype = 'f' AND con.confrelid = %s
                ORDER BY fn.nspname, fc.relname, con.conname, cols.ord
                """,
                (table_oid,),
            )
            inbound = [
                InboundForeignKeyInfo(
                    constraint_name=r[0],
                    from_schema=r[1],
                    from_table=r[2],
                    from_column=r[3],
                    to_column=r[4],
                )
                for r in await cur.fetchall()
            ]

        return RelationshipInfo(
            schema_name=schema,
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
        query = pg_sql.SQL("SELECT * FROM {}.{} LIMIT {}").format(
            pg_sql.Identifier(schema),
            pg_sql.Identifier(table),
            pg_sql.Literal(safe_limit),
        )
        start = time.perf_counter()
        async with self._read_only_cursor() as cur:
            await cur.execute(query)
            columns = [desc.name for desc in (cur.description or [])]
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
            await cur.execute(
                """
                SELECT c.oid, c.relkind, c.reltuples::bigint
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = %s AND c.relname = %s AND c.relkind IN ('r', 'p', 'v', 'm')
                """,
                (schema, table),
            )
            meta = await cur.fetchone()
            if meta is None:
                raise DatabaseExecutionError(
                    f"Table or view '{schema}.{table}' does not exist.",
                    hint=f"Call `list_tables(schema='{schema}')` or `search_schema(query='{table}')` to find the exact name.",
                )
            table_oid, relkind, reltuples = meta

            projection: pg_sql.Composable = pg_sql.SQL("*")
            if columns:
                await cur.execute(
                    """
                    SELECT a.attname
                    FROM pg_catalog.pg_attribute a
                    WHERE a.attrelid = %s AND a.attnum > 0 AND NOT a.attisdropped
                    ORDER BY a.attnum
                    """,
                    (table_oid,),
                )
                available = [str(r[0]) for r in await cur.fetchall()]
                resolved = _resolve_requested_columns(columns, available, f"{schema}.{table}")
                projection = pg_sql.SQL(", ").join(pg_sql.Identifier(c) for c in resolved)

            target = pg_sql.SQL("{}.{}").format(pg_sql.Identifier(schema), pg_sql.Identifier(table))
            fetched: list[Any] = []
            method = "limit"
            # TABLESAMPLE SYSTEM is page-level (fast, random-ish) but only valid on physical
            # relations and pointless on tiny tables where 1% of pages may yield zero rows.
            if relkind in ("r", "p", "m") and reltuples is not None and int(reltuples) >= _TABLESAMPLE_MIN_ROWS:
                await cur.execute(
                    pg_sql.SQL("SELECT {} FROM {} TABLESAMPLE SYSTEM (1) LIMIT {}").format(
                        projection, target, pg_sql.Literal(safe_limit)
                    )
                )
                col_names = [desc.name for desc in (cur.description or [])]
                fetched = list(await cur.fetchall())
                method = "tablesample_system"
            if len(fetched) < safe_limit:
                await cur.execute(
                    pg_sql.SQL("SELECT {} FROM {} LIMIT {}").format(
                        projection, target, pg_sql.Literal(safe_limit)
                    )
                )
                col_names = [desc.name for desc in (cur.description or [])]
                fetched = list(await cur.fetchall())
                method = "limit"

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return SampleResult(
            schema_name=schema,
            table=table,
            sampling_method=method,
            columns=col_names,
            rows=[list(r) for r in fetched],
            truncated=False,
            execution_time_ms=round(elapsed_ms, 2),
        )

    async def get_relation_row_estimates(
        self,
        relations: list[str],
        *,
        schemas: list[str] | None = None,
    ) -> dict[str, int]:
        names = sorted({r for r in relations if r})
        if not names:
            return {}
        async with self._read_only_cursor() as cur:
            # Only relations the query can actually resolve: visible on the search path or living in
            # a schema the SQL references explicitly. Same-named tables elsewhere are ignored.
            # reltuples is -1 for never-analyzed tables (PG14+): treated as unknown.
            await cur.execute(
                """
                SELECT c.relname, MAX(c.reltuples)::bigint
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE c.relname = ANY(%s)
                  AND c.relkind IN ('r', 'p', 'm')
                  AND (pg_catalog.pg_table_is_visible(c.oid) OR n.nspname = ANY(%s))
                  AND c.reltuples >= 0
                GROUP BY c.relname
                """,
                (names, list(schemas or [])),
            )
            rows = await cur.fetchall()
        return {str(r[0]).lower(): int(r[1]) for r in rows if r[1] is not None}

    async def execute_read_query(self, *, sql: str, max_rows: int = 50) -> RawQueryResult:
        effective_max = max(1, min(int(max_rows), self.config.hard_max_rows))
        start = time.perf_counter()
        async with self._read_only_cursor() as cur:
            await cur.execute(sql)
            columns = [desc.name for desc in (cur.description or [])]
            if not columns:
                return RawQueryResult(
                    columns=[],
                    rows=[],
                    truncated=False,
                    execution_time_ms=round((time.perf_counter() - start) * 1000.0, 2),
                )
            # Fetch one extra row to detect truncation without loading the entire result set.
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
        options = ["FORMAT JSON"]
        if analyze:
            options.append("ANALYZE TRUE")
        if buffers:
            options.append("BUFFERS TRUE")

        explain_sql = f"EXPLAIN ({', '.join(options)}) {sql}"
        start = time.perf_counter()
        async with self._read_only_cursor() as cur:
            await cur.execute(explain_sql)
            row = await cur.fetchone()
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        plan = row[0] if row else None
        warnings: list[str] = []
        _extract_explain_warnings(plan, warnings)

        return ExplainResult(
            plan=plan,
            execution_time_ms=round(elapsed_ms, 2),
            warnings=warnings,
        )

    async def get_overview(self) -> DatabaseOverview:
        async with self._read_only_cursor() as cur:
            await cur.execute(
                "SELECT version(), current_database(), current_setting('TIMEZONE')"
            )
            info_row = await cur.fetchone()
            version_str = info_row[0] if info_row else "unknown"
            db_name = info_row[1] if info_row else "unknown"
            tz_str = info_row[2] if info_row else "unknown"

            await cur.execute(
                "SELECT extname || ' (' || extversion || ')' FROM pg_catalog.pg_extension ORDER BY extname"
            )
            extensions = [r[0] for r in await cur.fetchall()]

        schemas = await self.list_schemas(include_system=False)
        return DatabaseOverview(
            connection_id=self.config.connection_id,
            engine=self.config.engine,
            version=version_str,
            database_name=db_name,
            timezone=tz_str,
            extensions=extensions,
            schemas=schemas,
        )

    async def profile_table(
        self,
        *,
        table: str,
        schema: str = "public",
        columns: list[str] | None = None,
        top_n: int = 5,
        sample_limit: int = 200,
    ) -> TableProfile:
        """Profile a PostgreSQL table cheaply via `pg_catalog.pg_stats` (zero full-table scan).

        Falls back to bounded sampling when `pg_stats` has no rows (e.g. table never ANALYZEd).
        """
        detail = await self.describe_table(table=table, schema=schema)
        all_col_names = [c.name for c in detail.columns]
        target_names = (
            _resolve_requested_columns(columns, all_col_names, f"{detail.schema_name}.{detail.table}")
            if columns
            else all_col_names
        )
        col_types = {c.name: c.data_type for c in detail.columns}

        async with self._read_only_cursor() as cur:
            await cur.execute(
                """
                SELECT
                    attname,
                    null_frac,
                    n_distinct,
                    most_common_vals::text::text[],
                    most_common_freqs,
                    histogram_bounds::text::text[]
                FROM pg_catalog.pg_stats
                WHERE schemaname = %s
                  AND tablename = %s
                  AND attname = ANY(%s)
                """,
                (detail.schema_name, detail.table, target_names),
            )
            stat_rows = await cur.fetchall()

        if not stat_rows:
            return await super().profile_table(
                table=detail.table,
                schema=detail.schema_name,
                columns=target_names,
                top_n=top_n,
                sample_limit=sample_limit,
            )

        stats_by_col = {r[0]: r for r in stat_rows}
        est_rows = detail.estimated_rows or 0
        profiles: list[ColumnProfile] = []
        safe_top_n = max(1, min(top_n, 20))

        for col_name in target_names:
            row = stats_by_col.get(col_name)
            if row is None:
                profiles.append(
                    ColumnProfile(
                        column=col_name,
                        data_type=col_types.get(col_name, "unknown"),
                        source="pg_stats",
                    )
                )
                continue

            _, null_frac_raw, n_distinct_raw, mcv_vals, mcv_freqs, hist_bounds = row
            null_frac = round(float(null_frac_raw), 4) if null_frac_raw is not None else None
            null_pct = round(null_frac * 100.0, 2) if null_frac is not None else None

            distinct_est: int | None = None
            if n_distinct_raw is not None:
                nd = float(n_distinct_raw)
                if nd >= 0:
                    distinct_est = int(round(nd))
                elif est_rows > 0:
                    distinct_est = max(1, int(round(-nd * est_rows)))

            top_items: list[dict[str, Any]] = []
            if mcv_vals and mcv_freqs:
                for val, freq in list(zip(mcv_vals, mcv_freqs))[:safe_top_n]:
                    top_items.append({"value": val, "frequency": round(float(freq), 4)})

            min_val = hist_bounds[0] if hist_bounds else None
            max_val = hist_bounds[-1] if hist_bounds else None
            profiles.append(
                ColumnProfile(
                    column=col_name,
                    data_type=col_types.get(col_name, "unknown"),
                    null_fraction=null_frac,
                    null_percent=null_pct,
                    distinct_count=distinct_est,
                    min_value=min_val,
                    max_value=max_val,
                    top_values=top_items,
                    source="pg_stats",
                )
            )

        return TableProfile(
            schema_name=detail.schema_name,
            table=detail.table,
            estimated_rows=detail.estimated_rows,
            stats_last_analyzed=detail.stats_last_analyzed,
            source="pg_stats",
            profiled_columns=profiles,
        )

    async def check_freshness(
        self,
        *,
        table: str,
        schema: str = "public",
        timestamp_column: str | None = None,
    ) -> FreshnessResult:
        """Return MAX(timestamp_column) and stats_last_analyzed using safe identifier quoting."""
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
            stmt = pg_sql.SQL("SELECT MAX({col}) FROM {schema}.{table}").format(
                col=pg_sql.Identifier(chosen),
                schema=pg_sql.Identifier(detail.schema_name),
                table=pg_sql.Identifier(detail.table),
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
            await self._pool.close()
            self._pool = None
        if self._tunnel is not None:
            await self._tunnel.close()
            self._tunnel = None
