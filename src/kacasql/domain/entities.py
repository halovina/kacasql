"""Pure Domain Entities and Value Objects for KacaSQL.

Independent of YAML files, environment variables, MCP transport, or database drivers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

DEFAULT_MASKED_COLUMNS: list[str] = [
    "*password*",
    "*secret*",
    "*token*",
    "api_key*",
    "credit_card*",
    "nik",
]

SUPPORTED_PII_VALUE_PRESETS: frozenset[str] = frozenset(
    {"credit_card", "jwt", "id_nik", "id_npwp", "email"}
)

DEFAULT_MAX_PAYLOAD_BYTES = 51_200
DEFAULT_SCAN_ROW_THRESHOLD = 100_000
DEFAULT_AUDIT_MAX_SQL_CHARS = 2_000
DEFAULT_AUDIT_MAX_BYTES = 10_485_760  # 10 MB

# Heuristic to reject obvious nested-quantifier ReDoS patterns such as (a+)+ or (.*)*
_REDOS_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*?{]")


class PIIValuePatternConfig(BaseModel):
    """Value object defining a ReDoS-checked custom regex for value-level PII redaction."""

    name: str = Field(min_length=1, max_length=64)
    pattern: str = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def validate_regex_safety(self) -> PIIValuePatternConfig:
        if _REDOS_NESTED_QUANTIFIER_RE.search(self.pattern):
            raise ValueError(
                f"Custom PII regex '{self.name}' contains nested quantifiers that may cause catastrophic backtracking (ReDoS)."
            )
        try:
            re.compile(self.pattern)
        except re.error as exc:
            raise ValueError(f"Invalid regex in custom PII pattern '{self.name}': {exc}") from exc
        return self


class PublicConnectionInfo(BaseModel):
    """Safe connection summary returned by list_connections (never includes DSN/host/user)."""

    connection_id: str
    engine: str
    environment: str
    access_mode: str
    description: str


class ConnectionGuardrailProfile(BaseModel):
    """Pure domain profile describing a connection's effective guardrails and metadata.

    Contains no OS environment lookups or driver pool specifics so Domain and
    Application layers remain completely decoupled from Infrastructure config loaders.
    """

    connection_id: str
    engine: Literal["postgres", "mysql"]
    environment: Literal["local", "dev", "staging", "prod"] = "local"
    access_mode: Literal["read_only"] = "read_only"
    description: str = ""
    query_timeout_sec: int = 15
    timeout_ms: int | None = None
    default_max_rows: int = 50
    hard_max_rows: int = 200
    max_cell_chars: int = 1000
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES
    block_full_table_scan: bool | None = None
    scan_row_threshold: int = DEFAULT_SCAN_ROW_THRESHOLD
    allowed_schemas: list[str] | None = None
    blocked_tables: list[str] = Field(default_factory=list)
    masked_columns: list[str] = Field(default_factory=lambda: list(DEFAULT_MASKED_COLUMNS))
    pii_value_presets: list[str] = Field(default_factory=list)
    custom_pii_value_patterns: list[PIIValuePatternConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def populate_v1_1_defaults(self) -> ConnectionGuardrailProfile:
        if self.timeout_ms is None:
            self.timeout_ms = self.query_timeout_sec * 1000
        if self.block_full_table_scan is None:
            self.block_full_table_scan = self.environment == "prod"
        return self

    def to_public_info(self) -> PublicConnectionInfo:
        """Return safe metadata about this connection without any credentials."""
        return PublicConnectionInfo(
            connection_id=self.connection_id,
            engine=self.engine,
            environment=self.environment,
            access_mode=self.access_mode,
            description=self.description,
        )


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
    table_type: str = "table"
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
    connection_id: str = ""
    engine: str = "postgres"
    version: str
    database_name: str = ""
    timezone: str = "UTC"
    extensions: list[str] = Field(default_factory=list)
    schemas: list[SchemaInfo] = Field(default_factory=list)


@dataclass(frozen=True)
class AuditEvent:
    """Immutable domain event emitted by every application use case invocation."""

    tool: str
    connection_id: str | None
    status: str
    duration_ms: float
    row_count: int | None = None
    detail: str | None = None
    raw_sql: str | None = None
    dialect: str = "postgres"
    ast_status: str | None = None
    block_reason: str | None = None
    truncated: bool | None = None
    truncation_reason: str | None = None
