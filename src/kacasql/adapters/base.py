"""Abstract database adapter interface and engine-agnostic domain models."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field

from kacasql.core.config import EffectiveConnectionConfig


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
