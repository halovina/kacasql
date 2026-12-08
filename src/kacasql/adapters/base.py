"""Abstract database adapter interface and engine-agnostic domain models."""

from __future__ import annotations

from abc import ABC, abstractmethod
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

    @abstractmethod
    async def close(self) -> None:
        """Close underlying connection pool gracefully."""
