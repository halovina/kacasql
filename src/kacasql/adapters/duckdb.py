"""Strict read-only DuckDB adapter for KacaSQL (v2.0)."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from pathlib import Path
from typing import Any, Callable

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
from kacasql.core.config import EffectiveConnectionConfig
from kacasql.core.errors import (
    ConfigError,
    DatabaseExecutionError,
    KacaSQLError,
    QueryTimeoutError,
    sanitize_message,
)

logger = logging.getLogger("kacasql.adapters.duckdb")

_SYSTEM_SCHEMAS = frozenset({"information_schema", "pg_catalog", "temp"})


def _quote_ident(name: str) -> str:
    """Safely double-quote a DuckDB identifier."""
    return '"' + name.replace('"', '""') + '"'


def _default_duckdb_connector(database: str, *, read_only: bool) -> Any:
    """Lazily import `duckdb` and open a connection."""
    try:
        import duckdb
    except ImportError as exc:
        raise ConfigError(
            "DuckDB Python package is not installed.",
            hint="Install the optional DuckDB extra via `uv add 'kacasql[duckdb]'` or `uvx 'kacasql[duckdb]'`.",
        ) from exc
    if database == ":memory:":
        return duckdb.connect(":memory:")
    return duckdb.connect(database, read_only=read_only)


def _map_duckdb_error(exc: Exception, *, connection_id: str) -> KacaSQLError:
    """Translate DuckDB driver exceptions into LLM-friendly KacaSQLError subclasses."""
    if isinstance(exc, KacaSQLError):
        return exc
    raw = str(exc)
    lower = raw.lower()
    if "interrupt" in lower or "timeout" in lower:
        return QueryTimeoutError(
            f"DuckDB query exceeded timeout on connection '{connection_id}'.",
            hint="Add stricter WHERE filters, reduce LIMIT, or project fewer columns.",
        )
    if "read-only" in lower or "read only" in lower or "cannot execute" in lower:
        return DatabaseExecutionError(
            "Write or state-mutating operation rejected by DuckDB read-only session.",
            hint="KacaSQL operates in strict read-only mode. Use SELECT queries only.",
        )
    if "external access" in lower or "permission" in lower:
        return DatabaseExecutionError(
            "External file or network access is blocked by DuckDB sandbox settings.",
            hint="Only local files inside configured `allowed_paths` may be queried.",
        )
    if "does not exist" in lower or "catalog error" in lower:
        return DatabaseExecutionError(
            sanitize_message(raw),
            hint="Call `list_tables` or `describe_table` to verify exact schema, table, and column names.",
        )
    return DatabaseExecutionError(
        sanitize_message(raw) or exc.__class__.__name__,
        hint="Check your DuckDB SQL syntax and referenced tables/files.",
    )


class DuckDBAdapter(BaseDatabaseAdapter):
    """Strict read-only DuckDB adapter with session lock_configuration and interrupt timeouts."""

    def __init__(
        self,
        config: EffectiveConnectionConfig,
        *,
        connector: Callable[..., Any] | None = None,
    ) -> None:
        super().__init__(config)
        self._connector = connector or _default_duckdb_connector
        self._conn: Any | None = None
        self._db_label: str = ":memory:"
        self._lock = asyncio.Lock()

    @property
    def dialect(self) -> str:
        return "duckdb"

    def _resolve_database_target(self) -> tuple[str, bool, str]:
        """Return `(target_arg, read_only, safe_label)` without leaking full filesystem paths."""
        raw = self.config.resolve_dsn().strip()
        if raw == ":memory:":
            return ":memory:", False, ":memory:"
        path = Path(raw).expanduser().resolve()
        if not path.exists():
            raise ConfigError(
                f"DuckDB database file does not exist for connection '{self.config.connection_id}'.",
                hint="Verify the configured `path` or `dsn_env` points to an existing .duckdb file, or use ':memory:'.",
            )
        if path.is_dir():
            raise ConfigError(
                f"DuckDB path for connection '{self.config.connection_id}' is a directory, not a database file.",
                hint="Point `path` to a .duckdb file (or ':memory:' with `allowed_paths` for Parquet/CSV).",
            )
        return str(path), True, path.name

    async def _ensure_connection(self) -> Any:
        if self._conn is not None:
            return self._conn

        target, read_only, safe_label = self._resolve_database_target()
        self._db_label = safe_label

        def _open_and_harden() -> Any:
            conn = self._connector(target, read_only=read_only)
            # Defense-in-depth session hardening: disable extension auto-install/load,
            # disable external access when no allowed_paths are configured, then lock config.
            conn.execute("SET autoinstall_known_extensions = false")
            conn.execute("SET autoload_known_extensions = false")
            if not self.config.allowed_paths:
                conn.execute("SET enable_external_access = false")
            conn.execute("SET lock_configuration = true")
            return conn

        try:
            self._conn = await asyncio.to_thread(_open_and_harden)
            return self._conn
        except Exception as exc:
            raise _map_duckdb_error(exc, connection_id=self.config.connection_id) from exc

    async def _run_with_timeout(
        self,
        fn: Callable[[Any], Any],
    ) -> Any:
        """Execute a synchronous DuckDB operation under lock with an async interrupt deadline."""
        timeout_sec = max(0.1, (self.config.timeout_ms or 15000) / 1000.0)
        async with self._lock:
            conn = await self._ensure_connection()
            loop = asyncio.get_running_loop()
            timed_out = False

            def _trigger_interrupt() -> None:
                nonlocal timed_out
                timed_out = True
                try:
                    conn.interrupt()
                except Exception:
                    pass

            timer = loop.call_later(timeout_sec, _trigger_interrupt)
            try:
                return await asyncio.to_thread(fn, conn)
            except Exception as exc:
                if timed_out:
                    raise QueryTimeoutError(
                        f"DuckDB query timed out after {self.config.timeout_ms} ms.",
                        hint="Add stricter WHERE filters, reduce LIMIT, or project fewer columns.",
                    ) from exc
                raise _map_duckdb_error(exc, connection_id=self.config.connection_id) from exc
            finally:
                timer.cancel()

    def _effective_schema(self, schema: str) -> str:
        # Map KacaSQL's default 'public' schema placeholder seamlessly to DuckDB's 'main'
        if not schema or schema.strip().lower() == "public":
            return "main"
        return schema.strip()

    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        def _op(conn: Any) -> list[SchemaInfo]:
            rows = conn.execute(
                """
                SELECT
                    s.schema_name,
                    COALESCE(SUM(CASE WHEN t.table_type = 'BASE TABLE' THEN 1 ELSE 0 END), 0) AS table_count,
                    COALESCE(SUM(CASE WHEN t.table_type = 'VIEW' THEN 1 ELSE 0 END), 0) AS view_count
                FROM information_schema.schemata s
                LEFT JOIN information_schema.tables t
                    ON t.table_schema = s.schema_name
                GROUP BY s.schema_name
                ORDER BY s.schema_name
                """
            ).fetchall()
            out: list[SchemaInfo] = []
            for name, t_cnt, v_cnt in rows:
                sname = str(name)
                if not include_system and sname.lower() in _SYSTEM_SCHEMAS:
                    continue
                out.append(SchemaInfo(name=sname, table_count=int(t_cnt), view_count=int(v_cnt)))
            return out

        return await self._run_with_timeout(_op)

    async def list_tables(
        self,
        *,
        schema: str = "public",
        include_views: bool = True,
    ) -> list[TableInfo]:
        target_schema = self._effective_schema(schema)

        def _op(conn: Any) -> list[TableInfo]:
            tables: list[TableInfo] = []
            tbl_rows = conn.execute(
                """
                SELECT schema_name, table_name, estimated_size, comment
                FROM duckdb_tables()
                WHERE schema_name = ?
                ORDER BY table_name
                """,
                [target_schema],
            ).fetchall()
            for sname, tname, est_rows, comment in tbl_rows:
                tables.append(
                    TableInfo(
                        schema_name=str(sname),
                        name=str(tname),
                        table_type="table",
                        estimated_rows=int(est_rows) if est_rows is not None else None,
                        comment=str(comment) if comment else None,
                    )
                )
            if include_views:
                view_rows = conn.execute(
                    """
                    SELECT schema_name, view_name, comment
                    FROM duckdb_views()
                    WHERE schema_name = ? AND NOT internal
                    ORDER BY view_name
                    """,
                    [target_schema],
                ).fetchall()
                for sname, vname, comment in view_rows:
                    tables.append(
                        TableInfo(
                            schema_name=str(sname),
                            name=str(vname),
                            table_type="view",
                            comment=str(comment) if comment else None,
                        )
                    )
            return tables

        return await self._run_with_timeout(_op)

    async def search_schema(
        self,
        *,
        query: str,
        schema: str | None = None,
        limit: int = 30,
    ) -> list[SchemaSearchMatch]:
        pattern = f"%{query}%"
        target_schema = self._effective_schema(schema) if schema is not None else None

        def _op(conn: Any) -> list[SchemaSearchMatch]:
            rows = conn.execute(
                """
                WITH matches AS (
                    SELECT
                        table_schema AS schema_name,
                        table_name,
                        NULL AS column_name,
                        NULL AS data_type,
                        'table' AS match_type
                    FROM information_schema.tables
                    WHERE table_schema NOT IN ('information_schema', 'pg_catalog')
                      AND (? IS NULL OR table_schema = ?)
                      AND table_name ILIKE ?

                    UNION ALL

                    SELECT
                        table_schema AS schema_name,
                        table_name,
                        column_name,
                        data_type,
                        'column' AS match_type
                    FROM information_schema.columns
                    WHERE table_schema NOT IN ('information_schema', 'pg_catalog')
                      AND (? IS NULL OR table_schema = ?)
                      AND column_name ILIKE ?
                )
                SELECT schema_name, table_name, column_name, data_type, match_type
                FROM matches
                ORDER BY match_type DESC, schema_name, table_name, column_name
                LIMIT ?
                """,
                [target_schema, target_schema, pattern, target_schema, target_schema, pattern, limit],
            ).fetchall()
            return [
                SchemaSearchMatch(
                    schema_name=str(r[0]),
                    table=str(r[1]),
                    column=str(r[2]) if r[2] is not None else None,
                    data_type=str(r[3]) if r[3] is not None else None,
                    match_type=str(r[4]),
                )
                for r in rows
            ]

        return await self._run_with_timeout(_op)

    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        target_schema = self._effective_schema(schema)

        def _op(conn: Any) -> TableDetail:
            tbl_row = conn.execute(
                """
                SELECT table_name, estimated_size, comment
                FROM duckdb_tables()
                WHERE schema_name = ? AND table_name = ?
                """,
                [target_schema, table],
            ).fetchone()
            table_type = "table"
            est_rows: int | None = None
            comment: str | None = None
            if tbl_row is not None:
                est_rows = int(tbl_row[1]) if tbl_row[1] is not None else None
                comment = str(tbl_row[2]) if tbl_row[2] else None
            else:
                view_row = conn.execute(
                    """
                    SELECT view_name, comment
                    FROM duckdb_views()
                    WHERE schema_name = ? AND view_name = ? AND NOT internal
                    """,
                    [target_schema, table],
                ).fetchone()
                if view_row is None:
                    raise DatabaseExecutionError(
                        f"Table or view '{target_schema}.{table}' does not exist.",
                        hint=f"Call `list_tables(schema='{target_schema}')` or `search_schema(query='{table}')` to find the exact name.",
                    )
                table_type = "view"
                comment = str(view_row[1]) if view_row[1] else None

            col_rows = conn.execute(
                """
                SELECT column_name, data_type, is_nullable, column_default
                FROM information_schema.columns
                WHERE table_schema = ? AND table_name = ?
                ORDER BY ordinal_position
                """,
                [target_schema, table],
            ).fetchall()

            con_rows = conn.execute(
                """
                SELECT constraint_type, constraint_text, constraint_column_names
                FROM duckdb_constraints()
                WHERE schema_name = ? AND table_name = ?
                """,
                [target_schema, table],
            ).fetchall()

            pk_cols: set[str] = set()
            constraints: list[ConstraintInfo] = []
            for idx_num, (ctype, ctext, ccols) in enumerate(con_rows):
                ctype_str = str(ctype)
                if ctype_str == "PRIMARY KEY" and ccols:
                    pk_cols.update(str(c) for c in ccols)
                constraints.append(
                    ConstraintInfo(
                        name=f"{table}_{ctype_str.lower().replace(' ', '_')}_{idx_num}",
                        constraint_type=ctype_str,
                        definition=str(ctext or ""),
                    )
                )

            columns = [
                ColumnInfo(
                    name=str(r[0]),
                    data_type=str(r[1]),
                    is_nullable=str(r[2]).upper() == "YES",
                    default=str(r[3]) if r[3] is not None else None,
                    is_primary_key=str(r[0]) in pk_cols,
                )
                for r in col_rows
            ]

            idx_rows = conn.execute(
                """
                SELECT index_name, is_unique, is_primary, sql
                FROM duckdb_indexes()
                WHERE schema_name = ? AND table_name = ?
                ORDER BY index_name
                """,
                [target_schema, table],
            ).fetchall()
            indexes = [
                IndexInfo(
                    name=str(r[0]),
                    is_unique=bool(r[1]),
                    is_primary=bool(r[2]),
                    columns=[],
                    definition=str(r[3] or ""),
                )
                for r in idx_rows
            ]

            return TableDetail(
                schema_name=target_schema,
                table=table,
                table_type=table_type,
                estimated_rows=est_rows,
                comment=comment,
                columns=columns,
                indexes=indexes,
                constraints=constraints,
                foreign_keys=[],
            )

        return await self._run_with_timeout(_op)

    async def get_table_relationships(
        self,
        *,
        table: str,
        schema: str = "public",
    ) -> RelationshipInfo:
        target_schema = self._effective_schema(schema)
        await self.describe_table(table=table, schema=target_schema)
        return RelationshipInfo(
            schema_name=target_schema,
            table=table,
            outbound=[],
            inbound=[],
        )

    async def get_table_sample(
        self,
        *,
        table: str,
        schema: str = "public",
        limit: int = 5,
    ) -> RawQueryResult:
        res = await self.sample_rows(table=table, schema=schema, limit=limit)
        return RawQueryResult(
            columns=res.columns,
            rows=res.rows,
            truncated=res.truncated,
            execution_time_ms=res.execution_time_ms,
        )

    async def sample_rows(
        self,
        *,
        table: str,
        schema: str = "public",
        columns: list[str] | None = None,
        limit: int = 5,
    ) -> SampleResult:
        safe_limit = max(1, min(int(limit), 200))
        detail = await self.describe_table(table=table, schema=schema)
        all_cols = [c.name for c in detail.columns]
        if columns:
            resolved = _resolve_requested_columns(columns, all_cols, f"{detail.schema_name}.{detail.table}")
            projection = ", ".join(_quote_ident(c) for c in resolved)
        else:
            projection = "*"

        stmt = (
            f"SELECT {projection} FROM {_quote_ident(detail.schema_name)}.{_quote_ident(detail.table)} "
            f"LIMIT ?"
        )
        start = time.perf_counter()

        def _op(conn: Any) -> tuple[list[str], list[list[Any]]]:
            cur = conn.execute(stmt, [safe_limit])
            col_names = [desc[0] for desc in (cur.description or [])]
            fetched = cur.fetchall()
            return col_names, [list(r) for r in fetched]

        col_names, rows = await self._run_with_timeout(_op)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return SampleResult(
            schema_name=detail.schema_name,
            table=detail.table,
            sampling_method="limit",
            columns=col_names,
            rows=rows,
            truncated=False,
            execution_time_ms=round(elapsed_ms, 2),
        )

    async def execute_read_query(self, *, sql: str, max_rows: int = 50) -> RawQueryResult:
        effective_max = max(1, min(int(max_rows), self.config.hard_max_rows))
        start = time.perf_counter()

        def _op(conn: Any) -> tuple[list[str], list[list[Any]], bool]:
            cur = conn.execute(sql)
            col_names = [desc[0] for desc in (cur.description or [])]
            fetched = cur.fetchmany(effective_max + 1)
            truncated = len(fetched) > effective_max
            rows = [list(r) for r in fetched[:effective_max]]
            return col_names, rows, truncated

        col_names, rows, truncated = await self._run_with_timeout(_op)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return RawQueryResult(
            columns=col_names,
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
        _ = buffers
        prefix = "EXPLAIN ANALYZE (FORMAT JSON)" if analyze else "EXPLAIN (FORMAT JSON)"
        explain_sql = f"{prefix} {sql}"
        start = time.perf_counter()

        def _op(conn: Any) -> Any:
            rows = conn.execute(explain_sql).fetchall()
            if not rows:
                return None
            # DuckDB EXPLAIN (FORMAT JSON) returns (explain_key, explain_value) rows
            raw_val = rows[-1][-1]
            if isinstance(raw_val, str):
                try:
                    return json.loads(raw_val)
                except json.JSONDecodeError:
                    return raw_val
            return raw_val

        plan = await self._run_with_timeout(_op)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ExplainResult(
            plan=plan,
            execution_time_ms=round(elapsed_ms, 2),
            warnings=[],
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
        """Profile a DuckDB table using native `SUMMARIZE`."""
        detail = await self.describe_table(table=table, schema=schema)
        all_cols = [c.name for c in detail.columns]
        target_names = (
            _resolve_requested_columns(columns, all_cols, f"{detail.schema_name}.{detail.table}")
            if columns
            else all_cols
        )
        projection = ", ".join(_quote_ident(c) for c in target_names)
        stmt = (
            f"SUMMARIZE SELECT {projection} "
            f"FROM {_quote_ident(detail.schema_name)}.{_quote_ident(detail.table)}"
        )

        def _op(conn: Any) -> tuple[list[str], list[tuple[Any, ...]]]:
            cur = conn.execute(stmt)
            cols = [desc[0].lower() for desc in (cur.description or [])]
            return cols, cur.fetchall()

        try:
            col_names, rows = await self._run_with_timeout(_op)
        except Exception:
            return await super().profile_table(
                table=detail.table,
                schema=detail.schema_name,
                columns=target_names,
                top_n=top_n,
                sample_limit=sample_limit,
            )

        idx = {name: i for i, name in enumerate(col_names)}
        profiles: list[ColumnProfile] = []
        for row in rows:
            cname = str(row[idx["column_name"]]) if "column_name" in idx else ""
            ctype = str(row[idx["column_type"]]) if "column_type" in idx else "unknown"
            min_v = row[idx["min"]] if "min" in idx else None
            max_v = row[idx["max"]] if "max" in idx else None
            approx_unique = row[idx["approx_unique"]] if "approx_unique" in idx else None
            null_pct_raw = row[idx["null_percentage"]] if "null_percentage" in idx else None

            null_pct: float | None = None
            null_frac: float | None = None
            if null_pct_raw is not None:
                cleaned_pct = str(null_pct_raw).rstrip("%").strip()
                try:
                    null_pct = round(float(cleaned_pct), 2)
                    null_frac = round(null_pct / 100.0, 4)
                except ValueError:
                    pass

            distinct_est: int | None = None
            if approx_unique is not None:
                try:
                    distinct_est = int(approx_unique)
                except (ValueError, TypeError):
                    pass

            profiles.append(
                ColumnProfile(
                    column=cname,
                    data_type=ctype,
                    null_fraction=null_frac,
                    null_percent=null_pct,
                    distinct_count=distinct_est,
                    min_value=min_v,
                    max_value=max_v,
                    source="summarize",
                )
            )

        return TableProfile(
            schema_name=detail.schema_name,
            table=detail.table,
            estimated_rows=detail.estimated_rows,
            source="summarize",
            profiled_columns=profiles,
        )

    async def check_freshness(
        self,
        *,
        table: str,
        schema: str = "public",
        timestamp_column: str | None = None,
    ) -> FreshnessResult:
        """Return MAX(timestamp_column) on DuckDB using double-quoted catalog-validated identifiers."""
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

            def _op(conn: Any) -> Any:
                row = conn.execute(stmt).fetchone()
                return row[0] if row else None

            val = await self._run_with_timeout(_op)
            if val is not None:
                latest_str = val.isoformat() if hasattr(val, "isoformat") else str(val)

        return FreshnessResult(
            schema_name=detail.schema_name,
            table=detail.table,
            timestamp_column=chosen,
            latest_value=latest_str,
            estimated_rows=detail.estimated_rows,
            candidate_columns=candidates,
        )

    async def get_overview(self) -> DatabaseOverview:
        def _op(conn: Any) -> str:
            row = conn.execute("SELECT version()").fetchone()
            return f"DuckDB {row[0]}" if row and row[0] else "DuckDB"

        version_str = await self._run_with_timeout(_op)
        schemas = await self.list_schemas(include_system=False)
        return DatabaseOverview(
            connection_id=self.config.connection_id,
            engine=self.config.engine,
            version=version_str,
            database_name=self._db_label,
            timezone="UTC",
            extensions=[],
            schemas=schemas,
        )

    async def close(self) -> None:
        async with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None
