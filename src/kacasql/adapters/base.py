"""Abstract database adapter interface and engine-agnostic domain models."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import Counter
from typing import Any

from pydantic import BaseModel, Field

from kacasql.core.config import EffectiveConnectionConfig
from kacasql.core.errors import DatabaseExecutionError

MAX_SAMPLE_COLUMNS = 50


def resolve_requested_columns(
    requested: list[str],
    available: list[str],
    table_label: str,
) -> list[str]:
    """Map user-requested column names onto real catalog column names (case-insensitive, deduped).

    Raises a `DatabaseExecutionError` with an LLM-friendly hint for unknown columns so the
    adapter never interpolates arbitrary identifiers that do not exist in the catalog.
    """
    cleaned = [c.strip() for c in requested if isinstance(c, str) and c.strip()]
    if len(cleaned) > MAX_SAMPLE_COLUMNS:
        raise DatabaseExecutionError(
            f"Too many columns requested ({len(cleaned)}); maximum is {MAX_SAMPLE_COLUMNS}.",
            hint="Request only the columns you need to understand the data format.",
        )
    exact = {c: c for c in available}
    lowered: dict[str, str] = {}
    for c in available:
        lowered.setdefault(c.lower(), c)

    resolved: list[str] = []
    unknown: list[str] = []
    for name in cleaned:
        real = exact.get(name) or lowered.get(name.lower())
        if real is None:
            unknown.append(name)
        elif real not in resolved:
            resolved.append(real)

    if unknown:
        preview = ", ".join(available[:30]) + (" ..." if len(available) > 30 else "")
        raise DatabaseExecutionError(
            f"Unknown column(s) for '{table_label}': {', '.join(unknown)}.",
            hint=f"Available columns: {preview}. Omit `columns` to sample all columns.",
        )
    return resolved


class SchemaInfo(BaseModel):
    name: str
    table_count: int = 0
    view_count: int = 0


class TableInfo(BaseModel):
    schema_name: str
    name: str
    table_type: str  # "table" | "view" | "materialized_view"
    estimated_rows: int | None = None
    total_size: str | None = None
    stats_last_analyzed: str | None = None
    comment: str | None = None


class SchemaSearchMatch(BaseModel):
    schema_name: str
    table: str
    column: str | None = None
    data_type: str | None = None
    match_type: str  # "table" | "column"
    comment: str | None = None


class ColumnInfo(BaseModel):
    name: str
    data_type: str
    is_nullable: bool
    default: str | None = None
    is_primary_key: bool = False
    comment: str | None = None
    enum_values: list[str] | None = None


class IndexInfo(BaseModel):
    name: str
    is_unique: bool
    is_primary: bool
    columns: list[str] = Field(default_factory=list)
    definition: str


class ConstraintInfo(BaseModel):
    name: str
    constraint_type: str
    definition: str


class ForeignKeyInfo(BaseModel):
    constraint_name: str
    column: str
    ref_schema: str
    ref_table: str
    ref_column: str


class InboundForeignKeyInfo(BaseModel):
    constraint_name: str
    from_schema: str
    from_table: str
    from_column: str
    to_column: str


class TableDetail(BaseModel):
    schema_name: str
    table: str
    table_type: str
    estimated_rows: int | None = None
    total_size: str | None = None
    stats_last_analyzed: str | None = None
    comment: str | None = None
    columns: list[ColumnInfo] = Field(default_factory=list)
    indexes: list[IndexInfo] = Field(default_factory=list)
    constraints: list[ConstraintInfo] = Field(default_factory=list)
    foreign_keys: list[ForeignKeyInfo] = Field(default_factory=list)


class RelationshipInfo(BaseModel):
    schema_name: str
    table: str
    outbound: list[ForeignKeyInfo] = Field(default_factory=list)
    inbound: list[InboundForeignKeyInfo] = Field(default_factory=list)


class RawQueryResult(BaseModel):
    columns: list[str] = Field(default_factory=list)
    rows: list[list[Any]] = Field(default_factory=list)
    truncated: bool = False
    execution_time_ms: float = 0.0


class SampleResult(RawQueryResult):
    """Raw sampled rows plus the sampling strategy that produced them (v1.2)."""

    schema_name: str
    table: str
    sampling_method: str  # e.g. "tablesample_system" | "limit"


class ExplainResult(BaseModel):
    plan: Any
    execution_time_ms: float
    warnings: list[str] = Field(default_factory=list)


class DatabaseOverview(BaseModel):
    connection_id: str
    engine: str
    version: str
    database_name: str
    timezone: str
    extensions: list[str] = Field(default_factory=list)
    schemas: list[SchemaInfo] = Field(default_factory=list)


class ColumnProfile(BaseModel):
    """Statistical profile for a single table column (v2.0)."""

    column: str
    data_type: str
    null_fraction: float | None = None
    null_percent: float | None = None
    distinct_count: int | None = None
    min_value: Any = None
    max_value: Any = None
    top_values: list[dict[str, Any]] = Field(default_factory=list)
    source: str = "sample"  # "pg_stats" | "summarize" | "sample"
    masked: bool = False


class TableProfile(BaseModel):
    """Statistical profile for a table (v2.0)."""

    schema_name: str
    table: str
    estimated_rows: int | None = None
    stats_last_analyzed: str | None = None
    sample_size: int | None = None
    source: str = "sample"  # "pg_stats" | "summarize" | "sample"
    profiled_columns: list[ColumnProfile] = Field(default_factory=list)


class FreshnessResult(BaseModel):
    """Data freshness check result for a table (v2.0)."""

    schema_name: str
    table: str
    timestamp_column: str | None = None
    latest_value: str | None = None
    stats_last_analyzed: str | None = None
    estimated_rows: int | None = None
    candidate_columns: list[str] = Field(default_factory=list)


_TIMESTAMP_NAME_PRIORITY: tuple[str, ...] = (
    "updated_at",
    "modified_at",
    "last_updated",
    "last_modified",
    "synced_at",
    "ingested_at",
    "loaded_at",
    "created_at",
    "event_time",
    "occurred_at",
    "timestamp",
    "created_date",
    "updated_date",
)
_TIMESTAMP_TYPE_HINTS: tuple[str, ...] = ("timestamp", "datetime", "date")


def detect_timestamp_columns(columns: list[ColumnInfo]) -> list[str]:
    """Return candidate timestamp/date column names ordered by freshness priority."""
    by_lower = {c.name.lower(): c for c in columns}
    ordered: list[str] = []
    seen: set[str] = set()

    for preferred in _TIMESTAMP_NAME_PRIORITY:
        col = by_lower.get(preferred)
        if col is not None and col.name not in seen:
            ordered.append(col.name)
            seen.add(col.name)

    for col in columns:
        if col.name in seen:
            continue
        dtype = col.data_type.lower()
        name_l = col.name.lower()
        if any(hint in dtype for hint in _TIMESTAMP_TYPE_HINTS) or name_l.endswith(("_at", "_timestamp", "_date")):
            ordered.append(col.name)
            seen.add(col.name)

    return ordered


class BaseDatabaseAdapter(ABC):
    """Engine-agnostic contract for all KacaSQL database adapters."""

    def __init__(self, config: EffectiveConnectionConfig) -> None:
        self._config = config

    @property
    def config(self) -> EffectiveConnectionConfig:
        return self._config

    @property
    @abstractmethod
    def dialect(self) -> str:
        """Return the sqlglot dialect name (e.g. 'postgres', 'mysql')."""

    @abstractmethod
    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        """List available schemas/namespaces."""

    @abstractmethod
    async def list_tables(
        self,
        *,
        schema: str = "public",
        include_views: bool = True,
    ) -> list[TableInfo]:
        """List tables and optionally views inside a schema."""

    @abstractmethod
    async def search_schema(
        self,
        *,
        query: str,
        schema: str | None = None,
        limit: int = 30,
    ) -> list[SchemaSearchMatch]:
        """Search tables and columns by case-insensitive substring."""

    @abstractmethod
    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        """Return full technical metadata for a table or view."""

    @abstractmethod
    async def get_table_relationships(
        self,
        *,
        table: str,
        schema: str = "public",
    ) -> RelationshipInfo:
        """Return outbound and inbound foreign key relationships for a table."""

    @abstractmethod
    async def get_table_sample(
        self,
        *,
        table: str,
        schema: str = "public",
        limit: int = 5,
    ) -> RawQueryResult:
        """Fetch a small sample of rows from a table."""

    async def sample_rows(
        self,
        *,
        table: str,
        schema: str = "public",
        columns: list[str] | None = None,
        limit: int = 5,
    ) -> SampleResult:
        """Fetch a small, fast sample of rows (optionally projecting `columns`) — v1.2.

        Engine adapters override this with fast sampling (e.g. PostgreSQL `TABLESAMPLE`) and
        catalog-validated column projection. This default keeps pre-v1.2 custom adapters working
        by delegating to `get_table_sample` and projecting columns client-side.
        """
        raw = await self.get_table_sample(table=table, schema=schema, limit=limit)
        out_columns = list(raw.columns)
        out_rows = [list(r) for r in raw.rows]
        if columns:
            resolved = resolve_requested_columns(columns, out_columns, f"{schema}.{table}")
            idx = [out_columns.index(c) for c in resolved]
            out_columns = resolved
            out_rows = [[r[i] for i in idx] for r in out_rows]
        return SampleResult(
            schema_name=schema,
            table=table,
            sampling_method="limit",
            columns=out_columns,
            rows=out_rows,
            truncated=raw.truncated,
            execution_time_ms=raw.execution_time_ms,
        )

    async def get_relation_row_estimates(
        self,
        relations: list[str],
        *,
        schemas: list[str] | None = None,
    ) -> dict[str, int]:
        """Return `{lower_relation_name: estimated_total_rows}` from catalog statistics.

        Used by the EXPLAIN-first guard to know how many rows a full scan READS. Unqualified names
        resolve through the session's search path; `schemas` adds explicitly referenced schemas.
        The default returns `{}` (guard falls back to plan estimates), keeping custom adapters working.
        """
        return {}

    @abstractmethod
    async def execute_read_query(self, *, sql: str, max_rows: int = 50) -> RawQueryResult:
        """Execute a validated read-only SQL query with timeout and row cap."""

    @abstractmethod
    async def explain_query(
        self,
        *,
        sql: str,
        analyze: bool = False,
        buffers: bool = False,
    ) -> ExplainResult:
        """Run EXPLAIN (optionally ANALYZE/BUFFERS) inside a rolled-back read-only transaction."""

    @abstractmethod
    async def get_overview(self) -> DatabaseOverview:
        """Return database version, active extensions, timezone, and schemas."""

    async def profile_table(
        self,
        *,
        table: str,
        schema: str = "public",
        columns: list[str] | None = None,
        top_n: int = 5,
        sample_limit: int = 200,
    ) -> TableProfile:
        """Compute per-column profiling metrics (null %, distinct count, min/max, top-N).

        Adapters with native fast statistics (e.g. PostgreSQL `pg_stats`, DuckDB `SUMMARIZE`)
        override this method. This default safely profiles a bounded sample of rows.
        """
        detail = await self.describe_table(table=table, schema=schema)
        all_col_names = [c.name for c in detail.columns]
        target_names = (
            resolve_requested_columns(columns, all_col_names, f"{detail.schema_name}.{detail.table}")
            if columns
            else all_col_names
        )
        col_types = {c.name: c.data_type for c in detail.columns}

        sample = await self.sample_rows(
            table=detail.table,
            schema=detail.schema_name,
            columns=target_names,
            limit=sample_limit,
        )
        total_rows = len(sample.rows)
        col_index = {name: i for i, name in enumerate(sample.columns)}
        profiles: list[ColumnProfile] = []

        for col_name in target_names:
            idx = col_index.get(col_name)
            values = [row[idx] for row in sample.rows] if idx is not None else []
            null_count = sum(1 for v in values if v is None)
            non_null = [v for v in values if v is not None]
            null_frac = round(null_count / total_rows, 4) if total_rows > 0 else None
            null_pct = round(null_frac * 100.0, 2) if null_frac is not None else None

            # Use stringified key fallback for unhashable types (dict/list/JSONB)
            hashable_vals: list[Any] = []
            for v in non_null:
                try:
                    hash(v)
                    hashable_vals.append(v)
                except TypeError:
                    hashable_vals.append(str(v))

            counts = Counter(hashable_vals)
            distinct_count = len(counts) if total_rows > 0 else 0

            min_val: Any = None
            max_val: Any = None
            if non_null:
                try:
                    min_val = min(non_null)
                    max_val = max(non_null)
                except TypeError:
                    str_vals = [str(v) for v in non_null]
                    min_val = min(str_vals)
                    max_val = max(str_vals)

            top_items = [
                {"value": val, "count": cnt}
                for val, cnt in counts.most_common(max(1, min(top_n, 20)))
            ]
            profiles.append(
                ColumnProfile(
                    column=col_name,
                    data_type=col_types.get(col_name, "unknown"),
                    null_fraction=null_frac,
                    null_percent=null_pct,
                    distinct_count=distinct_count,
                    min_value=min_val,
                    max_value=max_val,
                    top_values=top_items,
                    source="sample",
                )
            )

        return TableProfile(
            schema_name=detail.schema_name,
            table=detail.table,
            estimated_rows=detail.estimated_rows,
            stats_last_analyzed=detail.stats_last_analyzed,
            sample_size=total_rows,
            source="sample",
            profiled_columns=profiles,
        )

    async def check_freshness(
        self,
        *,
        table: str,
        schema: str = "public",
        timestamp_column: str | None = None,
    ) -> FreshnessResult:
        """Check data freshness via MAX(timestamp_column) and catalog analyze timestamp.

        Engine adapters override this to safely query `MAX(<quoted_column>)`. This default
        returns detected candidate timestamp columns and `stats_last_analyzed` without issuing
        engine-specific SQL.
        """
        detail = await self.describe_table(table=table, schema=schema)
        candidates = detect_timestamp_columns(detail.columns)
        chosen: str | None = None
        if timestamp_column:
            resolved = resolve_requested_columns(
                [timestamp_column],
                [c.name for c in detail.columns],
                f"{detail.schema_name}.{detail.table}",
            )
            chosen = resolved[0]
        elif candidates:
            chosen = candidates[0]
        return FreshnessResult(
            schema_name=detail.schema_name,
            table=detail.table,
            timestamp_column=chosen,
            latest_value=None,
            stats_last_analyzed=detail.stats_last_analyzed,
            estimated_rows=detail.estimated_rows,
            candidate_columns=candidates,
        )

    @abstractmethod
    async def close(self) -> None:
        """Close underlying connection pool gracefully."""
