"""Strict read-only SQLite adapter implementation for KacaSQL (v1.3) using aiosqlite."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import quote, unquote, urlparse

import aiosqlite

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
    SampleResult,
    SchemaInfo,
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

logger = logging.getLogger("kacasql.adapters.sqlite")

# Detect `SCAN <table>` without `USING INDEX` / `USING COVERING INDEX` / `USING INTEGER PRIMARY KEY`.
_SQLITE_FULL_SCAN_RE = re.compile(
    r"^\s*SCAN\s+(?:TABLE\s+)?(?:\"([^\"]+)\"|`([^`]+)`|([A-Za-z0-9_$]+))(?:\s+AS\s+\S+)?(.*)$",
    re.IGNORECASE,
)


def _quote_ident(name: str) -> str:
    """Safely quote a SQLite identifier using double quotes."""
    return '"' + name.replace('"', '""') + '"'


def _resolve_sqlite_path_and_uri(raw_source: str, *, connection_id: str) -> tuple[Path, str]:
    """Parse a SQLite DSN/path and return `(resolved_path, strict_ro_uri)`.

    Always enforces `mode=ro` regardless of query parameters in the input string.
    """
    src = raw_source.strip()
    if not src:
        raise ConfigError(
            f"SQLite path/DSN is empty for connection '{connection_id}'.",
            hint="Provide a path to an existing SQLite database file.",
        )

    lower = src.lower()
    if lower == ":memory:" or "mode=memory" in lower or lower.startswith("sqlite:///:memory:"):
        raise ConfigError(
            f"In-memory SQLite databases are not supported for read-only connection '{connection_id}'.",
            hint="Point to an existing SQLite database file on disk.",
        )

    if lower.startswith("sqlite:///"):
        raw_path = unquote(src[len("sqlite:///") :])
        # `sqlite:////abs/path` -> `/abs/path`; `sqlite:///./rel` -> `./rel`
        if not raw_path.startswith("/") and not raw_path.startswith(".") and not re.match(r"^[A-Za-z]:[\\/]", raw_path):
            # On POSIX, sqlite:///abs/path is commonly used with 3 slashes for absolute paths when starting with a root dir,
            # or relative paths. Keep as-is unless it doesn't exist and /raw_path exists.
            candidate = Path(os.path.expanduser(raw_path))
            abs_candidate = Path("/" + raw_path)
            if not candidate.exists() and abs_candidate.exists():
                raw_path = "/" + raw_path
    elif lower.startswith("sqlite://"):
        parsed = urlparse(src)
        raw_path = unquote(parsed.path or "")
    elif lower.startswith("file:"):
        parsed = urlparse(src)
        raw_path = unquote(parsed.path or "")
    else:
        raw_path = src

    if not raw_path or raw_path == ":memory:":
        raise ConfigError(
            f"Invalid SQLite file path for connection '{connection_id}'.",
            hint="Provide a valid file path or 'sqlite:///path/to/database.sqlite' URI.",
        )

    resolved = Path(os.path.expanduser(raw_path)).resolve()
    if not resolved.exists():
        raise ConfigError(
            f"SQLite database file not found for connection '{connection_id}'.",
            hint="Verify the configured SQLite file path exists and is readable.",
        )
    if not resolved.is_file():
        raise ConfigError(
            f"SQLite target for connection '{connection_id}' is not a regular file.",
            hint="Provide the path to a SQLite database file, not a directory.",
        )

    # Build strict RFC 3986 SQLite read-only URI (`file:<posix_path>?mode=ro`).
    posix_path = resolved.as_posix()
    encoded_path = quote(posix_path, safe="/:")
    uri = f"file:{encoded_path}?mode=ro"
    return resolved, uri


def _resolve_schema_name(schema: str) -> str:
    """Map default MCP tool schema ('public' or empty) to SQLite's 'main' schema."""
    cleaned = (schema or "").strip()
    if not cleaned or cleaned.lower() in ("public", "main"):
        return "main"
    return cleaned


def _extract_sqlite_explain_warnings(plan_rows: list[dict[str, Any]], warnings: list[str]) -> None:
    """Inspect SQLite EXPLAIN QUERY PLAN rows for full table scans and temp B-trees."""
    for item in plan_rows:
        detail = str(item.get("detail") or "")
        upper = detail.upper()
        match = _SQLITE_FULL_SCAN_RE.match(detail)
        if match:
            table_name = match.group(1) or match.group(2) or match.group(3) or "table"
            rest = (match.group(4) or "").upper()
            if "USING INDEX" not in rest and "USING COVERING INDEX" not in rest and "USING INTEGER PRIMARY KEY" not in rest:
                warnings.append(
                    f"Full table scan (SCAN {table_name}) detected in SQLite query plan. "
                    "Consider adding an index on filter/join columns."
                )
        if "USE TEMP B-TREE" in upper:
            warnings.append(
                f"Temporary B-tree required ({detail}). Consider an index matching ORDER BY / GROUP BY."
            )


class SQLiteAdapter(BaseDatabaseAdapter):
    """Strict read-only SQLite adapter using `mode=ro` URI and `PRAGMA query_only = ON`."""

    def __init__(self, config: EffectiveConnectionConfig) -> None:
        super().__init__(config)
        self._conn: aiosqlite.Connection | None = None
        self._db_path: Path | None = None
        self._conn_lock = asyncio.Lock()
        self._exec_lock = asyncio.Lock()

    @property
    def dialect(self) -> str:
        return "sqlite"

    async def _ensure_connection(self) -> aiosqlite.Connection:
        if self._conn is not None:
            return self._conn

        async with self._conn_lock:
            if self._conn is not None:
                return self._conn

            raw_source = self.config.resolve_dsn()
            db_path, uri = _resolve_sqlite_path_and_uri(
                raw_source,
                connection_id=self.config.connection_id,
            )

            try:
                conn = await aiosqlite.connect(
                    uri,
                    uri=True,
                    isolation_level=None,
                    timeout=float(self.config.query_timeout_sec),
                )
                await conn.execute("PRAGMA query_only = ON")
                await conn.execute(f"PRAGMA busy_timeout = {int(self.config.timeout_ms or 5000)}")
            except Exception as exc:
                logger.error("SQLite open failed for '%s': %s", self.config.connection_id, exc)
                raise DatabaseExecutionError(
                    f"Failed to open SQLite database for '{self.config.connection_id}' in read-only mode: "
                    f"{sanitize_message(str(exc))}",
                    hint="Verify the file is a valid SQLite database and has read permissions.",
                ) from exc

            self._db_path = db_path
            self._conn = conn
            return conn

    def _map_sqlite_error(self, exc: Exception) -> KacaSQLError:
        if isinstance(exc, KacaSQLError):
            return exc
        if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
            return QueryTimeoutError(
                f"Query exceeded statement timeout of {self.config.query_timeout_sec}s on '{self.config.connection_id}'.",
                hint="Add stricter WHERE filters, reduce JOIN scope, or add a smaller LIMIT.",
            )
        raw = str(exc).strip()
        lower = raw.lower()
        if "interrupted" in lower:
            return QueryTimeoutError(
                f"Query exceeded statement timeout of {self.config.query_timeout_sec}s on '{self.config.connection_id}'.",
                hint="Add stricter WHERE filters, reduce JOIN scope, or add a smaller LIMIT.",
            )
        if "readonly" in lower or "read-only" in lower or "attempt to write a readonly database" in lower:
            return SQLGuardError(
                "SQLite session rejected a write operation (mode=ro & PRAGMA query_only=ON enforced).",
                hint="KacaSQL v1 only permits read-only SELECT queries.",
            )
        if "no such table" in lower:
            return DatabaseExecutionError(
                f"Table or view does not exist: {sanitize_message(raw)}",
                hint="Call `list_tables` or `search_schema` to verify the table name.",
            )
        if "no such column" in lower:
            return DatabaseExecutionError(
                f"Column does not exist: {sanitize_message(raw)}",
                hint="Call `describe_table` to inspect exact column names.",
            )
        if "syntax error" in lower:
            return DatabaseExecutionError(
                f"SQLite syntax error: {sanitize_message(raw)}",
                hint="Verify SQLite SQL syntax and quoting.",
            )
        return DatabaseExecutionError(
            f"SQLite execution error: {sanitize_message(raw) or exc.__class__.__name__}",
            hint="Check the query syntax, table names, and column types.",
        )

    @asynccontextmanager
    async def _read_only_connection(self) -> AsyncIterator[aiosqlite.Connection]:
        """Serialize access to the SQLite connection with a deadline progress handler and ROLLBACK."""
        conn = await self._ensure_connection()
        timeout_sec = max(0.1, (self.config.timeout_ms or self.config.query_timeout_sec * 1000) / 1000.0)
        deadline = time.monotonic() + timeout_sec

        def _progress_handler() -> int:
            return 1 if time.monotonic() > deadline else 0

        async with self._exec_lock:
            await conn.set_progress_handler(_progress_handler, 1000)
            in_tx = False
            try:
                await conn.execute("BEGIN")
                in_tx = True
                yield conn
            except Exception as exc:
                raise self._map_sqlite_error(exc) from exc
            finally:
                try:
                    await conn.set_progress_handler(None, 0)
                except Exception:
                    pass
                if in_tx:
                    try:
                        await conn.execute("ROLLBACK")
                    except Exception:
                        pass

    async def _load_stat1_estimates(self, conn: aiosqlite.Connection) -> dict[str, int]:
        """Read approximate table row counts from `sqlite_stat1` if ANALYZE stats exist."""
        cur = await conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_stat1' LIMIT 1"
        )
        if await cur.fetchone() is None:
            return {}
        cur = await conn.execute("SELECT tbl, stat FROM sqlite_stat1")
        rows = await cur.fetchall()
        estimates: dict[str, int] = {}
        for tbl, stat in rows:
            if not tbl or not stat:
                continue
            first_token = str(stat).split()[0]
            try:
                count = int(first_token)
            except ValueError:
                continue
            key = str(tbl).lower()
            estimates[key] = max(estimates.get(key, 0), count)
        return estimates

    async def _get_existing_relation(
        self, conn: aiosqlite.Connection, table: str
    ) -> tuple[str, str, str | None] | None:
        """Return `(exact_name, table_type, create_sql)` from `sqlite_master` (case-insensitive)."""
        cur = await conn.execute(
            """
            SELECT name, type, sql
            FROM sqlite_master
            WHERE type IN ('table', 'view')
              AND lower(name) = lower(?)
              AND name NOT LIKE 'sqlite_%'
            LIMIT 1
            """,
            (table,),
        )
        row = await cur.fetchone()
        if row is None:
            return None
        return str(row[0]), str(row[1]), (str(row[2]) if row[2] is not None else None)

    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        async with self._read_only_connection() as conn:
            where_clause = "" if include_system else "AND name NOT LIKE 'sqlite_%'"
            cur = await conn.execute(
                f"""
                SELECT
                    SUM(CASE WHEN type = 'table' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN type = 'view' THEN 1 ELSE 0 END)
                FROM sqlite_master
                WHERE type IN ('table', 'view') {where_clause}
                """
            )
            row = await cur.fetchone()
            table_count = int(row[0] or 0) if row else 0
            view_count = int(row[1] or 0) if row else 0
            return [
                SchemaInfo(
                    name="main",
                    table_count=table_count,
                    view_count=view_count,
                )
            ]

    async def list_tables(
        self,
        *,
        schema: str = "public",
        include_views: bool = True,
    ) -> list[TableInfo]:
        resolved_schema = _resolve_schema_name(schema)
        if resolved_schema.lower() != "main":
            return []

        async with self._read_only_connection() as conn:
            types_filter = "('table', 'view')" if include_views else "('table')"
            cur = await conn.execute(
                f"""
                SELECT name, type
                FROM sqlite_master
                WHERE type IN {types_filter}
                  AND name NOT LIKE 'sqlite_%'
                ORDER BY name
                """
            )
            rows = await cur.fetchall()
            stat1 = await self._load_stat1_estimates(conn)

            return [
                TableInfo(
                    schema_name="main",
                    name=str(name),
                    table_type=str(obj_type),
                    estimated_rows=stat1.get(str(name).lower()),
                )
                for name, obj_type in rows
            ]

    async def search_schema(
        self,
        *,
        query: str,
        schema: str | None = None,
        limit: int = 30,
    ) -> list[SchemaSearchMatch]:
        if schema is not None:
            resolved_schema = _resolve_schema_name(schema)
            if resolved_schema.lower() != "main":
                return []

        needle = query.strip().lower()
        if not needle:
            return []

        matches: list[SchemaSearchMatch] = []
        async with self._read_only_connection() as conn:
            cur = await conn.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type IN ('table', 'view')
                  AND name NOT LIKE 'sqlite_%'
                ORDER BY name
                """
            )
            table_names = [str(r[0]) for r in await cur.fetchall()]

            for tname in table_names:
                if len(matches) >= limit:
                    break
                if needle in tname.lower():
                    matches.append(
                        SchemaSearchMatch(
                            schema_name="main",
                            table=tname,
                            match_type="table",
                        )
                    )

            for tname in table_names:
                if len(matches) >= limit:
                    break
                cur = await conn.execute(f"PRAGMA table_info({_quote_ident(tname)})")
                for col in await cur.fetchall():
                    if len(matches) >= limit:
                        break
                    col_name = str(col[1])
                    col_type = str(col[2] or "ANY")
                    if needle in col_name.lower():
                        matches.append(
                            SchemaSearchMatch(
                                schema_name="main",
                                table=tname,
                                column=col_name,
                                data_type=col_type,
                                match_type="column",
                            )
                        )

        return matches

    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        resolved_schema = _resolve_schema_name(schema)
        if resolved_schema.lower() != "main":
            raise DatabaseExecutionError(
                f"Schema '{schema}' does not exist in SQLite connection '{self.config.connection_id}'.",
                hint="SQLite uses schema 'main'. Omit `schema` or pass `schema='main'`.",
            )

        async with self._read_only_connection() as conn:
            rel = await self._get_existing_relation(conn, table)
            if rel is None:
                raise DatabaseExecutionError(
                    f"Table or view '{table}' was not found in schema 'main'.",
                    hint="Call `list_tables` or `search_schema` to check available tables.",
                )
            exact_name, obj_type, create_sql = rel
            quoted = _quote_ident(exact_name)

            # Columns (PRAGMA table_xinfo includes generated columns too)
            cur = await conn.execute(f"PRAGMA table_xinfo({quoted})")
            col_rows = await cur.fetchall()
            columns: list[ColumnInfo] = []
            pk_cols: list[tuple[int, str]] = []
            for row in col_rows:
                # cid, name, type, notnull, dflt_value, pk, hidden
                hidden = int(row[6]) if len(row) > 6 and row[6] is not None else 0
                if hidden == 1:
                    # Internal hidden column (e.g. virtual table hidden column)
                    continue
                col_name = str(row[1])
                col_type = str(row[2] or "ANY")
                is_nullable = not bool(row[3])
                default_val = str(row[4]) if row[4] is not None else None
                pk_pos = int(row[5] or 0)
                if pk_pos > 0:
                    pk_cols.append((pk_pos, col_name))
                columns.append(
                    ColumnInfo(
                        name=col_name,
                        data_type=col_type,
                        is_nullable=is_nullable,
                        default=default_val,
                        is_primary_key=pk_pos > 0,
                    )
                )

            # Indexes
            indexes: list[IndexInfo] = []
            constraints: list[ConstraintInfo] = []
            if pk_cols:
                ordered_pk = [c for _, c in sorted(pk_cols, key=lambda x: x[0])]
                constraints.append(
                    ConstraintInfo(
                        name=f"{exact_name}_pkey",
                        constraint_type="PRIMARY KEY",
                        definition=f"PRIMARY KEY ({', '.join(ordered_pk)})",
                    )
                )

            cur = await conn.execute(f"PRAGMA index_list({quoted})")
            idx_rows = await cur.fetchall()
            for idx in idx_rows:
                # seq, name, unique, origin, partial
                idx_name = str(idx[1])
                is_unique = bool(idx[2])
                origin = str(idx[3] or "")
                is_primary = origin == "pk"

                info_cur = await conn.execute(f"PRAGMA index_info({_quote_ident(idx_name)})")
                idx_col_rows = await info_cur.fetchall()
                idx_cols = [str(c[2]) for c in idx_col_rows if c[2] is not None]

                sql_cur = await conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ? LIMIT 1",
                    (idx_name,),
                )
                sql_row = await sql_cur.fetchone()
                idx_def = (
                    str(sql_row[0])
                    if sql_row and sql_row[0]
                    else f"{'UNIQUE ' if is_unique else ''}INDEX {idx_name} ON {exact_name} ({', '.join(idx_cols)})"
                )

                indexes.append(
                    IndexInfo(
                        name=idx_name,
                        is_unique=is_unique,
                        is_primary=is_primary,
                        columns=idx_cols,
                        definition=idx_def,
                    )
                )
                if origin == "u":
                    constraints.append(
                        ConstraintInfo(
                            name=idx_name,
                            constraint_type="UNIQUE",
                            definition=f"UNIQUE ({', '.join(idx_cols)})",
                        )
                    )

            # Foreign keys
            foreign_keys: list[ForeignKeyInfo] = []
            cur = await conn.execute(f"PRAGMA foreign_key_list({quoted})")
            for fk in await cur.fetchall():
                # id, seq, table, from, to, on_update, on_delete, match
                fk_id = int(fk[0])
                ref_table = str(fk[2])
                from_col = str(fk[3])
                to_col = str(fk[4]) if fk[4] is not None else ""
                fk_name = f"fk_{exact_name}_{fk_id}_{from_col}"
                foreign_keys.append(
                    ForeignKeyInfo(
                        constraint_name=fk_name,
                        column=from_col,
                        ref_schema="main",
                        ref_table=ref_table,
                        ref_column=to_col or "id",
                    )
                )
                constraints.append(
                    ConstraintInfo(
                        name=fk_name,
                        constraint_type="FOREIGN KEY",
                        definition=f"FOREIGN KEY ({from_col}) REFERENCES {ref_table}({to_col or 'id'})",
                    )
                )

            stat1 = await self._load_stat1_estimates(conn)
            return TableDetail(
                schema_name="main",
                table=exact_name,
                table_type=obj_type,
                estimated_rows=stat1.get(exact_name.lower()),
                comment=None,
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
        resolved_schema = _resolve_schema_name(schema)
        if resolved_schema.lower() != "main":
            raise DatabaseExecutionError(
                f"Schema '{schema}' does not exist in SQLite connection '{self.config.connection_id}'.",
                hint="SQLite uses schema 'main'. Omit `schema` or pass `schema='main'`.",
            )

        async with self._read_only_connection() as conn:
            rel = await self._get_existing_relation(conn, table)
            if rel is None:
                raise DatabaseExecutionError(
                    f"Table or view '{table}' was not found in schema 'main'.",
                    hint="Call `list_tables` to inspect valid table names.",
                )
            exact_name = rel[0]

            outbound: list[ForeignKeyInfo] = []
            cur = await conn.execute(f"PRAGMA foreign_key_list({_quote_ident(exact_name)})")
            for fk in await cur.fetchall():
                fk_id = int(fk[0])
                ref_table = str(fk[2])
                from_col = str(fk[3])
                to_col = str(fk[4]) if fk[4] is not None else "id"
                outbound.append(
                    ForeignKeyInfo(
                        constraint_name=f"fk_{exact_name}_{fk_id}_{from_col}",
                        column=from_col,
                        ref_schema="main",
                        ref_table=ref_table,
                        ref_column=to_col,
                    )
                )

            inbound: list[InboundForeignKeyInfo] = []
            cur = await conn.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                ORDER BY name
                """
            )
            all_tables = [str(r[0]) for r in await cur.fetchall()]
            target_lower = exact_name.lower()
            for other in all_tables:
                fk_cur = await conn.execute(f"PRAGMA foreign_key_list({_quote_ident(other)})")
                for fk in await fk_cur.fetchall():
                    if str(fk[2]).lower() == target_lower:
                        fk_id = int(fk[0])
                        from_col = str(fk[3])
                        to_col = str(fk[4]) if fk[4] is not None else "id"
                        inbound.append(
                            InboundForeignKeyInfo(
                                constraint_name=f"fk_{other}_{fk_id}_{from_col}",
                                from_schema="main",
                                from_table=other,
                                from_column=from_col,
                                to_column=to_col,
                            )
                        )

            return RelationshipInfo(
                schema_name="main",
                table=exact_name,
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
        sample = await self.sample_rows(table=table, schema=schema, columns=None, limit=limit)
        return RawQueryResult(
            columns=sample.columns,
            rows=sample.rows,
            truncated=sample.truncated,
            execution_time_ms=sample.execution_time_ms,
        )

    async def sample_rows(
        self,
        *,
        table: str,
        schema: str = "public",
        columns: list[str] | None = None,
        limit: int = 5,
    ) -> SampleResult:
        resolved_schema = _resolve_schema_name(schema)
        if resolved_schema.lower() != "main":
            raise DatabaseExecutionError(
                f"Schema '{schema}' does not exist in SQLite connection '{self.config.connection_id}'.",
                hint="SQLite uses schema 'main'. Omit `schema` or pass `schema='main'`.",
            )

        start = time.perf_counter()
        async with self._read_only_connection() as conn:
            rel = await self._get_existing_relation(conn, table)
            if rel is None:
                raise DatabaseExecutionError(
                    f"Table or view '{table}' was not found in schema 'main'.",
                    hint="Call `list_tables` to inspect valid table names.",
                )
            exact_name = rel[0]
            quoted_table = _quote_ident(exact_name)

            if columns:
                info_cur = await conn.execute(f"PRAGMA table_info({quoted_table})")
                available = [str(r[1]) for r in await info_cur.fetchall()]
                resolved_cols = _resolve_requested_columns(columns, available, f"main.{exact_name}")
                select_list = ", ".join(_quote_ident(c) for c in resolved_cols)
            else:
                select_list = "*"

            cur = await conn.execute(
                f"SELECT {select_list} FROM {_quote_ident('main')}.{quoted_table} LIMIT ?",
                (limit + 1,),
            )
            fetched = await cur.fetchmany(limit + 1)
            col_names = [desc[0] for desc in (cur.description or [])]

        truncated = len(fetched) > limit
        rows = [list(r) for r in fetched[:limit]]
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        return SampleResult(
            schema_name="main",
            table=exact_name,
            sampling_method="limit",
            columns=col_names,
            rows=rows,
            truncated=truncated,
            execution_time_ms=round(elapsed_ms, 2),
        )

    async def get_relation_row_estimates(
        self,
        relations: list[str],
        *,
        schemas: list[str] | None = None,
    ) -> dict[str, int]:
        if not relations:
            return {}
        try:
            async with self._read_only_connection() as conn:
                stat1 = await self._load_stat1_estimates(conn)
        except Exception:
            return {}
        wanted = {r.lower() for r in relations}
        return {k: v for k, v in stat1.items() if k in wanted}

    async def execute_read_query(self, *, sql: str, max_rows: int = 50) -> RawQueryResult:
        start = time.perf_counter()
        async with self._read_only_connection() as conn:
            cur = await conn.execute(sql)
            if cur.description is None:
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                return RawQueryResult(
                    columns=[],
                    rows=[],
                    truncated=False,
                    execution_time_ms=round(elapsed_ms, 2),
                )
            col_names = [desc[0] for desc in cur.description]
            fetched = await cur.fetchmany(max_rows + 1)

        truncated = len(fetched) > max_rows
        rows = [list(r) for r in fetched[:max_rows]]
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
        start = time.perf_counter()
        warnings: list[str] = []
        if analyze:
            warnings.append(
                "SQLite EXPLAIN QUERY PLAN returns the static query plan only (EXPLAIN ANALYZE is not supported in SQLite)."
            )

        async with self._read_only_connection() as conn:
            cur = await conn.execute(f"EXPLAIN QUERY PLAN {sql}")
            raw_rows = await cur.fetchall()

        plan_rows = [
            {
                "id": row[0],
                "parent": row[1],
                "notused": row[2],
                "detail": str(row[3]),
            }
            for row in raw_rows
        ]
        _extract_sqlite_explain_warnings(plan_rows, warnings)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        return ExplainResult(
            plan=plan_rows,
            execution_time_ms=round(elapsed_ms, 2),
            warnings=warnings,
        )

    async def get_overview(self) -> DatabaseOverview:
        async with self._read_only_connection() as conn:
            cur = await conn.execute("SELECT sqlite_version()")
            row = await cur.fetchone()
            version_str = f"SQLite {row[0]}" if row and row[0] else f"SQLite {sqlite3.sqlite_version}"

            cur = await conn.execute("PRAGMA journal_mode")
            jm_row = await cur.fetchone()
            journal_mode = str(jm_row[0]) if jm_row and jm_row[0] else "unknown"

            cur = await conn.execute("PRAGMA foreign_keys")
            fk_row = await cur.fetchone()
            fk_status = "on" if fk_row and fk_row[0] else "off"

        schemas = await self.list_schemas(include_system=False)
        db_name = self._db_path.name if self._db_path is not None else "sqlite"
        return DatabaseOverview(
            connection_id=self.config.connection_id,
            engine=self.config.engine,
            version=version_str,
            database_name=db_name,
            timezone="UTC",
            extensions=[f"journal_mode={journal_mode}", f"foreign_keys={fk_status}"],
            schemas=schemas,
        )

    async def check_freshness(
        self,
        *,
        table: str,
        schema: str = "public",
        timestamp_column: str | None = None,
    ) -> FreshnessResult:
        """Return MAX(timestamp_column) on SQLite using double-quoted catalog-validated identifiers."""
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
            stmt = f"SELECT MAX({_quote_ident(chosen)}) FROM {_quote_ident(detail.table)}"
            async with self._read_only_connection() as conn:
                cur = await conn.execute(stmt)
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
        async with self._conn_lock:
            if self._conn is not None:
                await self._conn.close()
                self._conn = None
