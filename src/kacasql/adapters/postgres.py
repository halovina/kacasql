"""PostgreSQL adapter implementation for KacaSQL (Phase 1) using psycopg v3 async."""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import psycopg
from psycopg import errors as pg_errors
from psycopg import sql as pg_sql
from psycopg_pool import AsyncConnectionPool

from kacasql.adapters.base import (
    BaseDatabaseAdapter,
    ColumnInfo,
    ConstraintInfo,
    DatabaseOverview,
    ExplainResult,
    ForeignKeyInfo,
    InboundForeignKeyInfo,
    IndexInfo,
    RawQueryResult,
    RelationshipInfo,
    SchemaInfo,
    SchemaSearchMatch,
    TableDetail,
    TableInfo,
)
from kacasql.core.config import EffectiveConnectionConfig
from kacasql.core.errors import (
    DatabaseExecutionError,
    KacaSQLError,
    QueryTimeoutError,
    SQLGuardError,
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

            dsn = self.config.resolve_dsn()
            pool = AsyncConnectionPool(
                conninfo=dsn,
                min_size=self.config.pool_min_size,
                max_size=self.config.pool_max_size,
                open=False,
                kwargs={"autocommit": False},
            )
            try:
                await pool.open(wait=True, timeout=float(self.config.query_timeout_sec))
            except Exception as exc:
                await pool.close()
                raise DatabaseExecutionError(
                    f"Failed to connect to PostgreSQL for '{self.config.connection_id}': {exc}",
                    hint="Verify the database is reachable and the DSN environment variable is valid.",
                ) from exc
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
        timeout_ms = int(self.config.query_timeout_sec * 1000)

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
                    WHEN c.relkind IN ('r', 'p', 'm') AND c.reltuples >= 0 THEN c.reltuples::bigint
                    ELSE NULL
                END AS estimated_rows,
                CASE
                    WHEN c.relkind IN ('r', 'p', 'm') THEN pg_size_pretty(pg_total_relation_size(c.oid))
                    ELSE NULL
                END AS total_size,
                obj_description(c.oid, 'pg_class') AS comment
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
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
                comment=row[5],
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
            # 1. Basic table metadata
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
                        WHEN c.relkind IN ('r', 'p', 'm') AND c.reltuples >= 0 THEN c.reltuples::bigint
                        ELSE NULL
                    END AS estimated_rows,
                    CASE
                        WHEN c.relkind IN ('r', 'p', 'm') THEN pg_size_pretty(pg_total_relation_size(c.oid))
                        ELSE NULL
                    END AS total_size,
                    obj_description(c.oid, 'pg_class') AS comment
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

            table_oid, table_type, estimated_rows, total_size, table_comment = meta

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
                    col_description(a.attrelid, a.attnum) AS comment
                FROM pg_catalog.pg_attribute a
                LEFT JOIN pg_catalog.pg_attrdef ad
                    ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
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

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None
