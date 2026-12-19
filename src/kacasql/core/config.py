"""Configuration models and YAML loader for KacaSQL multi-connection setup."""

from __future__ import annotations

import logging
import math
import os
import re
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from kacasql.core.errors import ConfigError

logger = logging.getLogger("kacasql.config")

_SUPPORTED_URI_SCHEMES = frozenset(
    {"postgres", "postgresql", "mysql", "mysql+aiomysql", "mysql+pymysql"}
)
_INVALID_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")


def has_valid_uri_host_ports(netloc: str) -> bool:
    """Validate single-host or comma-separated multi-host `host[:port]` authority entries."""
    hostport_part = netloc.rsplit("@", 1)[-1]
    if not hostport_part:
        return True
    for entry in hostport_part.split(","):
        if not entry:
            return False
        parsed_entry = urlparse(f"//{entry}")
        try:
            _ = parsed_entry.port
        except ValueError:
            return False
        if not parsed_entry.hostname:
            return False
    return True


def _is_clean_db_uri(dsn: str) -> bool:
    """Return True if a database URI is already well-formed and properly percent-encoded."""
    if _INVALID_PERCENT_RE.search(dsn):
        return False
    parsed = urlparse(dsn)
    if parsed.fragment:
        return False
    if parsed.netloc.count("@") > 1:
        return False
    if not has_valid_uri_host_ports(parsed.netloc):
        return False
    return bool(parsed.hostname) or "host=" in parsed.query


def normalize_dsn_uri(dsn: str, *, connection_id: str | None = None) -> str:
    """Auto URL-encode unencoded special characters in URI credentials (user/password).

    Works for both PostgreSQL (`postgresql://`, `postgres://`) and MySQL
    (`mysql://`, `mysql+aiomysql://`, `mysql+pymysql://`) URIs while leaving
    already-encoded URIs and libpq key=value strings untouched (idempotent).
    """
    if "://" not in dsn:
        return dsn

    scheme, rest = dsn.split("://", 1)
    if scheme.lower() not in _SUPPORTED_URI_SCHEMES:
        return dsn

    if _is_clean_db_uri(dsn):
        return dsn

    if "@" not in rest:
        return dsn

    userinfo, host_and_tail = rest.rsplit("@", 1)
    if ":" in userinfo:
        raw_user, raw_password = userinfo.split(":", 1)
        encoded_userinfo = f"{quote(raw_user, safe='')}:{quote(raw_password, safe='')}"
    else:
        encoded_userinfo = quote(userinfo, safe="")

    normalized = f"{scheme}://{encoded_userinfo}@{host_and_tail}"
    if normalized != dsn and connection_id:
        logger.info(
            "Auto URL-encoded unencoded special characters in DSN credentials for connection '%s'.",
            connection_id,
        )
    return normalized

DEFAULT_CONFIG_ENV = "KACASQL_CONFIG"
DEFAULT_CONFIG_PATH = "connections.yaml"

DEFAULT_MASKED_COLUMNS: list[str] = [
    "*password*",
    "*secret*",
    "*token*",
    "api_key*",
    "credit_card*",
    "nik",
]

DEFAULT_CREDENTIAL_BLOCKED_TABLES: list[str] = [
    "*token*",
    "*credential*",
    "*signing_key*",
    "password_*",
]

SUPPORTED_PII_VALUE_PRESETS: frozenset[str] = frozenset(
    {"credit_card", "jwt", "id_nik", "id_npwp", "email"}
)

MAX_CONNECTION_TAGS = 20
MAX_TAG_CHARS = 64
_REMOTE_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")

# Heuristic to reject obvious nested-quantifier ReDoS patterns such as (a+)+ or (.*)*
_REDOS_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*?{]")

DEFAULT_MAX_PAYLOAD_BYTES = 51_200
DEFAULT_SCAN_ROW_THRESHOLD = 100_000
DEFAULT_AUDIT_MAX_SQL_CHARS = 2_000
DEFAULT_AUDIT_MAX_BYTES = 10_485_760  # 10 MB

MAX_ANNOTATION_CHARS = 2_000
MAX_ANNOTATION_ENTRIES = 2_000
# Identifier segment allowed in annotation keys (letters, digits, `_`, `$`, `-`).
_ANNOTATION_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_$\-]+$")


def _normalize_annotation_map(
    raw: dict[str, str],
    *,
    kind: str,
    min_parts: int,
    max_parts: int,
) -> dict[str, str]:
    """Validate and lower-case annotation keys (`table`/`schema.table` or `table.column`/`schema.table.column`)."""
    normalized: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"Annotation {kind} keys must be non-empty strings.")
        parts = [p.strip() for p in key.strip().split(".")]
        if not (min_parts <= len(parts) <= max_parts) or not all(
            _ANNOTATION_SEGMENT_RE.match(p) for p in parts
        ):
            expected = (
                "'table' or 'schema.table'" if kind == "table" else "'table.column' or 'schema.table.column'"
            )
            raise ValueError(f"Invalid annotation {kind} key '{key}'. Expected {expected}.")
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Annotation for {kind} '{key}' must be a non-empty string.")
        text = value.strip()
        if len(text) > MAX_ANNOTATION_CHARS:
            raise ValueError(
                f"Annotation for {kind} '{key}' exceeds {MAX_ANNOTATION_CHARS} characters."
            )
        normalized[".".join(parts).lower()] = text
    return normalized


class AnnotationsConfig(BaseModel):
    """Business data dictionary (v1.2) injected into schema discovery tool outputs.

    Keys are case-insensitive. Tables: `orders` or `public.orders`.
    Columns: `orders.amount_cents` or `public.orders.amount_cents`.
    Schema-qualified keys take precedence over unqualified ones.
    """

    tables: dict[str, str] = Field(default_factory=dict)
    columns: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_annotations(self) -> AnnotationsConfig:
        if len(self.tables) + len(self.columns) > MAX_ANNOTATION_ENTRIES:
            raise ValueError(f"Too many annotations (max {MAX_ANNOTATION_ENTRIES} entries per connection).")
        self.tables = _normalize_annotation_map(self.tables, kind="table", min_parts=1, max_parts=2)
        self.columns = _normalize_annotation_map(self.columns, kind="column", min_parts=2, max_parts=3)
        return self

    @property
    def is_empty(self) -> bool:
        return not self.tables and not self.columns


class PIIValuePatternConfig(BaseModel):
    """User-defined regex pattern for value-level PII redaction."""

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


FullScanGuardMode = Literal["block", "warn", "off"]
EngineType = Literal["postgres", "mysql", "sqlite", "duckdb"]
TLSMode = Literal["disable", "prefer", "require", "verify-ca", "verify-full"]
ToolsetName = Literal["core", "analytics"]
DEFAULT_TOOLSETS: list[ToolsetName] = ["core"]


class SSHTunnelConfig(BaseModel):
    """Built-in SSH bastion port-forwarding configuration (v1.3).

    Credentials (key passphrases or SSH passwords) must only be supplied via
    environment variable names (`passphrase_env`, `password_env`), never plaintext.
    """

    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=255)
    port: int = Field(default=22, ge=1, le=65535)
    user: str = Field(min_length=1, max_length=128)
    private_key_path: str | None = None
    passphrase_env: str | None = None
    password_env: str | None = None
    known_hosts_path: str | None = None
    strict_host_key_checking: bool = True
    remote_host: str | None = None
    remote_port: int | None = Field(default=None, ge=1, le=65535)
    connect_timeout_sec: int = Field(default=15, ge=1, le=120)
    keepalive_interval_sec: int = Field(default=30, ge=0, le=300)

    @model_validator(mode="after")
    def validate_ssh_tunnel(self) -> SSHTunnelConfig:
        self.host = self.host.strip()
        self.user = self.user.strip()
        if not self.host:
            raise ValueError("ssh_tunnel.host cannot be empty.")
        if not self.user:
            raise ValueError("ssh_tunnel.user cannot be empty.")
        for field_name in (
            "private_key_path",
            "passphrase_env",
            "password_env",
            "known_hosts_path",
            "remote_host",
        ):
            val = getattr(self, field_name)
            if val is not None:
                cleaned = val.strip()
                if not cleaned:
                    raise ValueError(f"ssh_tunnel.{field_name} cannot be blank when provided.")
                setattr(self, field_name, cleaned)
        return self


class TLSConfig(BaseModel):
    """Declarative TLS / SSL settings for PostgreSQL & MySQL connections (v1.3)."""

    model_config = ConfigDict(extra="forbid")

    mode: TLSMode = "require"
    ca_cert_path: str | None = None
    client_cert_path: str | None = None
    client_key_path: str | None = None
    server_hostname: str | None = None

    @model_validator(mode="after")
    def validate_tls(self) -> TLSConfig:
        for field_name in ("ca_cert_path", "client_cert_path", "client_key_path", "server_hostname"):
            val = getattr(self, field_name)
            if val is not None:
                cleaned = val.strip()
                if not cleaned:
                    raise ValueError(f"tls.{field_name} cannot be blank when provided.")
                setattr(self, field_name, cleaned)
        if bool(self.client_cert_path) != bool(self.client_key_path):
            raise ValueError(
                "tls.client_cert_path and tls.client_key_path must both be set when configuring client certificates."
            )
        return self


class GuardrailsConfig(BaseModel):
    """Production guardrails block (v1.1+) supported in both defaults and per-connection config."""

    timeout_ms: int | None = Field(default=None, ge=100, le=300_000)
    default_max_rows: int | None = Field(default=None, ge=1, le=1000)
    max_rows: int | None = Field(default=None, ge=1, le=5000)
    hard_max_rows: int | None = Field(default=None, ge=1, le=5000)
    max_cell_chars: int | None = Field(default=None, ge=50, le=50000)
    max_payload_bytes: int | None = Field(default=None, ge=1024, le=5_242_880)
    block_full_table_scan: bool | None = None
    # v1.2: `block` rejects, `warn` executes but attaches `plan_guard_warning`, `off` skips the pre-flight
    # EXPLAIN. Supersedes `block_full_table_scan` (true -> block, false -> off); set only one per level.
    full_scan_guard_mode: FullScanGuardMode | None = None
    scan_row_threshold: int | None = Field(default=None, ge=1, le=1_000_000_000)
    allowed_schemas: list[str] | None = None
    blocked_tables: list[str] = Field(default_factory=list)
    block_credential_tables: bool | None = None
    custom_pii_columns: list[str] = Field(default_factory=list)
    pii_value_presets: list[str] = Field(default_factory=list)
    custom_pii_value_patterns: list[PIIValuePatternConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_guardrails(self) -> GuardrailsConfig:
        if self.block_full_table_scan is not None and self.full_scan_guard_mode is not None:
            raise ValueError(
                "Set either `full_scan_guard_mode` (block | warn | off) or the legacy "
                "`block_full_table_scan` (true | false) in the same guardrails block, not both."
            )
        invalid_presets = [p for p in self.pii_value_presets if p not in SUPPORTED_PII_VALUE_PRESETS]
        if invalid_presets:
            supported = ", ".join(sorted(SUPPORTED_PII_VALUE_PRESETS))
            raise ValueError(
                f"Unknown pii_value_presets: {', '.join(invalid_presets)}. Supported presets: {supported}."
            )
        if self.allowed_schemas is not None:
            cleaned = [s.strip() for s in self.allowed_schemas if s and s.strip()]
            if not cleaned:
                raise ValueError("allowed_schemas cannot be empty when explicitly specified.")
            self.allowed_schemas = list(dict.fromkeys(cleaned))
        self.blocked_tables = list(dict.fromkeys(t.strip() for t in self.blocked_tables if t and t.strip()))
        self.custom_pii_columns = list(
            dict.fromkeys(c.strip() for c in self.custom_pii_columns if c and c.strip())
        )
        self.pii_value_presets = list(dict.fromkeys(self.pii_value_presets))
        return self


class AuditConfig(BaseModel):
    """Resolved local JSONL audit trail settings."""

    audit_log_path: str | None = None
    redact_sql_literals: bool = True
    max_sql_chars: int = Field(default=DEFAULT_AUDIT_MAX_SQL_CHARS, ge=100, le=50000)
    max_bytes: int = Field(default=DEFAULT_AUDIT_MAX_BYTES, ge=10_240, le=1_073_741_824)


class DefaultsConfig(BaseModel):
    """Global default settings inherited by all connections unless overridden."""

    query_timeout_sec: int = Field(default=15, ge=1, le=300)
    default_max_rows: int = Field(default=50, ge=1, le=1000)
    hard_max_rows: int = Field(default=200, ge=1, le=5000)
    max_cell_chars: int = Field(default=1000, ge=50, le=50000)
    pool_min_size: int = Field(default=1, ge=0, le=20)
    pool_max_size: int = Field(default=4, ge=1, le=50)
    masked_columns: list[str] = Field(default_factory=lambda: list(DEFAULT_MASKED_COLUMNS))
    toolsets: list[ToolsetName] = Field(default_factory=lambda: list(DEFAULT_TOOLSETS), min_length=1)
    guardrails: GuardrailsConfig = Field(default_factory=GuardrailsConfig)
    audit_log_path: str | None = None
    audit_redact_sql_literals: bool = True
    audit_max_sql_chars: int = Field(default=DEFAULT_AUDIT_MAX_SQL_CHARS, ge=100, le=50000)
    audit_max_bytes: int = Field(default=DEFAULT_AUDIT_MAX_BYTES, ge=10_240, le=1_073_741_824)

    @model_validator(mode="after")
    def validate_bounds(self) -> DefaultsConfig:
        effective_hard = (
            self.guardrails.max_rows
            if self.guardrails.max_rows is not None
            else (
                self.guardrails.hard_max_rows
                if self.guardrails.hard_max_rows is not None
                else self.hard_max_rows
            )
        )
        effective_default = (
            self.guardrails.default_max_rows
            if self.guardrails.default_max_rows is not None
            else self.default_max_rows
        )
        if effective_default > effective_hard:
            raise ValueError("default_max_rows cannot be greater than hard_max_rows")
        if self.pool_min_size > self.pool_max_size:
            raise ValueError("pool_min_size cannot be greater than pool_max_size")
        self.toolsets = list(dict.fromkeys(self.toolsets))
        return self


class ConnectionConfig(BaseModel):
    """Per-connection configuration entry from connections.yaml."""

    engine: EngineType = "postgres"
    dsn_env: str | None = Field(default=None, min_length=1)
    path: str | None = Field(default=None, min_length=1)
    allowed_paths: list[str] = Field(default_factory=list)
    environment: Literal["local", "dev", "staging", "prod"] = "local"
    access_mode: Literal["read_only"] = "read_only"
    description: str = ""
    owner: str | None = Field(default=None, max_length=128)
    tags: list[str] = Field(default_factory=list)
    query_timeout_sec: int | None = Field(default=None, ge=1, le=300)
    default_max_rows: int | None = Field(default=None, ge=1, le=1000)
    hard_max_rows: int | None = Field(default=None, ge=1, le=5000)
    max_cell_chars: int | None = Field(default=None, ge=50, le=50000)
    pool_min_size: int | None = Field(default=None, ge=0, le=20)
    pool_max_size: int | None = Field(default=None, ge=1, le=50)
    masked_columns: list[str] = Field(default_factory=list)
    guardrails: GuardrailsConfig = Field(default_factory=GuardrailsConfig)
    annotations: AnnotationsConfig = Field(default_factory=AnnotationsConfig)
    ssh_tunnel: SSHTunnelConfig | None = None
    tls: TLSConfig | None = None

    @model_validator(mode="after")
    def validate_connection_source(self) -> ConnectionConfig:
        if self.dsn_env is not None:
            self.dsn_env = self.dsn_env.strip()
            if not self.dsn_env:
                raise ValueError("dsn_env cannot be blank.")
        if self.path is not None:
            self.path = self.path.strip()
            if not self.path:
                raise ValueError("path cannot be blank.")

        if self.owner is not None:
            self.owner = self.owner.strip()
            if not self.owner:
                raise ValueError("owner cannot be blank when provided.")

        if self.tags:
            cleaned_tags: list[str] = []
            for raw_tag in self.tags:
                tag = raw_tag.strip()
                if not tag:
                    raise ValueError("tags cannot contain blank values.")
                if len(tag) > MAX_TAG_CHARS:
                    raise ValueError(f"Tag '{tag[:20]}...' exceeds {MAX_TAG_CHARS} characters.")
                cleaned_tags.append(tag)
            deduped_tags = list(dict.fromkeys(cleaned_tags))
            if len(deduped_tags) > MAX_CONNECTION_TAGS:
                raise ValueError(f"Too many tags (max {MAX_CONNECTION_TAGS} per connection).")
            self.tags = deduped_tags

        if self.engine in ("sqlite", "duckdb"):
            if bool(self.dsn_env) == bool(self.path):
                raise ValueError(
                    f"{self.engine.upper() if self.engine == 'sqlite' else 'DuckDB'} connections must set "
                    "exactly one of 'dsn_env' or 'path'."
                )
            if self.ssh_tunnel is not None:
                raise ValueError(
                    f"ssh_tunnel is not supported for '{self.engine}' connections (embedded local engine)."
                )
            if self.tls is not None:
                raise ValueError(
                    f"tls is not supported for '{self.engine}' connections (embedded local engine)."
                )
            if self.engine == "sqlite" and self.allowed_paths:
                raise ValueError("'allowed_paths' is only supported for 'duckdb' connections, not 'sqlite'.")
            if self.engine == "duckdb" and self.allowed_paths:
                cleaned_paths: list[str] = []
                for raw_path in self.allowed_paths:
                    p = raw_path.strip()
                    if not p:
                        raise ValueError("allowed_paths cannot contain blank entries.")
                    if _REMOTE_SCHEME_RE.match(p):
                        raise ValueError(
                            f"allowed_paths entry '{p}' must be a local filesystem path, not a remote URL."
                        )
                    cleaned_paths.append(p)
                self.allowed_paths = list(dict.fromkeys(cleaned_paths))
        else:
            if not self.dsn_env:
                raise ValueError(
                    f"Connection with engine '{self.engine}' requires 'dsn_env' (environment variable name)."
                )
            if self.path is not None:
                raise ValueError(
                    f"'path' is only supported for 'sqlite' and 'duckdb' connections, not '{self.engine}'; use 'dsn_env'."
                )
            if self.allowed_paths:
                raise ValueError(
                    f"'allowed_paths' is only supported for 'duckdb' connections, not '{self.engine}'."
                )
        return self


class EffectiveConnectionConfig(BaseModel):
    """Resolved connection configuration with defaults and v1.1+ guardrails merged."""

    connection_id: str
    engine: EngineType
    dsn_env: str | None = None
    path: str | None = None
    allowed_paths: list[str] = Field(default_factory=list)
    environment: Literal["local", "dev", "staging", "prod"]
    access_mode: Literal["read_only"]
    description: str
    owner: str | None = None
    tags: list[str] = Field(default_factory=list)
    query_timeout_sec: int
    timeout_ms: int | None = None
    default_max_rows: int
    hard_max_rows: int
    max_cell_chars: int
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES
    block_full_table_scan: bool | None = None
    full_scan_guard_mode: FullScanGuardMode | None = None
    scan_row_threshold: int = DEFAULT_SCAN_ROW_THRESHOLD
    allowed_schemas: list[str] | None = None
    blocked_tables: list[str] = Field(default_factory=list)
    block_credential_tables: bool = True
    pool_min_size: int
    pool_max_size: int
    masked_columns: list[str]
    pii_value_presets: list[str] = Field(default_factory=list)
    custom_pii_value_patterns: list[PIIValuePatternConfig] = Field(default_factory=list)
    annotations: AnnotationsConfig = Field(default_factory=AnnotationsConfig)
    ssh_tunnel: SSHTunnelConfig | None = None
    tls: TLSConfig | None = None

    @model_validator(mode="after")
    def populate_v1_1_defaults(self) -> EffectiveConnectionConfig:
        if self.timeout_ms is None:
            self.timeout_ms = self.query_timeout_sec * 1000
        if self.full_scan_guard_mode is None:
            if self.block_full_table_scan is None:
                self.block_full_table_scan = self.environment == "prod"
            self.full_scan_guard_mode = "block" if self.block_full_table_scan else "off"
        # Keep the legacy boolean in sync: it means "queries are rejected".
        self.block_full_table_scan = self.full_scan_guard_mode == "block"
        return self

    def resolve_dsn(self) -> str:
        """Read the database DSN lazily from the configured environment variable or SQLite path.

        Automatically URL-encodes unencoded special characters in URI credentials
        (such as '%', '@', '#', ':', '/', '?') for both PostgreSQL and MySQL.
        """
        if self.dsn_env:
            dsn = os.environ.get(self.dsn_env)
            if not dsn or not dsn.strip():
                raise ConfigError(
                    f"Environment variable '{self.dsn_env}' is not set for connection '{self.connection_id}'.",
                    hint=f"Export {self.dsn_env} with a valid connection string before using '{self.connection_id}'.",
                )
            return normalize_dsn_uri(dsn.strip(), connection_id=self.connection_id)
        if self.engine in ("sqlite", "duckdb") and self.path:
            return self.path.strip()
        raise ConfigError(
            f"No DSN source configured for connection '{self.connection_id}'.",
            hint="Configure 'dsn_env' (or 'path' for SQLite/DuckDB connections).",
        )

    def to_public_info(self) -> PublicConnectionInfo:
        """Return safe metadata about this connection without any credentials."""
        return PublicConnectionInfo(
            connection_id=self.connection_id,
            engine=self.engine,
            environment=self.environment,
            access_mode=self.access_mode,
            description=self.description,
            owner=self.owner,
            tags=list(self.tags),
        )


class PublicConnectionInfo(BaseModel):
    """Safe connection summary returned by list_connections (never includes DSN/host/user)."""

    connection_id: str
    engine: str
    environment: str
    access_mode: str
    description: str
    owner: str | None = None
    tags: list[str] = Field(default_factory=list)


class KacaSQLConfig(BaseModel):
    """Top-level configuration model for KacaSQL."""

    defaults: DefaultsConfig = Field(default_factory=DefaultsConfig)
    connections: dict[str, ConnectionConfig] = Field(min_length=1)

    def get_enabled_toolsets(self) -> tuple[ToolsetName, ...]:
        """Return the deduplicated enabled toolsets configured for this server."""
        return tuple(self.defaults.toolsets)

    def get_audit_config(self) -> AuditConfig:
        """Resolve local JSONL audit settings (KACASQL_AUDIT_LOG env overrides YAML path)."""
        d = self.defaults
        env_path = os.environ.get("KACASQL_AUDIT_LOG")
        resolved_path = env_path.strip() if env_path and env_path.strip() else d.audit_log_path
        return AuditConfig(
            audit_log_path=resolved_path,
            redact_sql_literals=d.audit_redact_sql_literals,
            max_sql_chars=d.audit_max_sql_chars,
            max_bytes=d.audit_max_bytes,
        )

    def get_effective_connection(self, connection_id: str) -> EffectiveConnectionConfig:
        """Merge global defaults with a specific connection's overrides and v1.1 guardrails."""
        conn = self.connections[connection_id]
        d = self.defaults
        dg = d.guardrails
        cg = conn.guardrails

        # Timeout (ms): guardrails.timeout_ms > flat query_timeout_sec > defaults.guardrails > defaults.flat
        if cg.timeout_ms is not None:
            timeout_ms = cg.timeout_ms
        elif conn.query_timeout_sec is not None:
            timeout_ms = conn.query_timeout_sec * 1000
        elif dg.timeout_ms is not None:
            timeout_ms = dg.timeout_ms
        else:
            timeout_ms = d.query_timeout_sec * 1000
        query_timeout_sec = max(1, math.ceil(timeout_ms / 1000))

        # Hard max rows: guardrails.max_rows > guardrails.hard_max_rows > flat hard_max_rows > defaults
        default_hard = (
            dg.max_rows
            if dg.max_rows is not None
            else (dg.hard_max_rows if dg.hard_max_rows is not None else d.hard_max_rows)
        )
        hard_max_rows = (
            cg.max_rows
            if cg.max_rows is not None
            else (
                cg.hard_max_rows
                if cg.hard_max_rows is not None
                else (conn.hard_max_rows if conn.hard_max_rows is not None else default_hard)
            )
        )

        # Default max rows
        base_default_rows = dg.default_max_rows if dg.default_max_rows is not None else d.default_max_rows
        explicit_conn_default = (
            cg.default_max_rows if cg.default_max_rows is not None else conn.default_max_rows
        )
        default_max_rows = (
            explicit_conn_default
            if explicit_conn_default is not None
            else min(base_default_rows, hard_max_rows)
        )
        if default_max_rows > hard_max_rows:
            raise ConfigError(
                f"Connection '{connection_id}' has default_max_rows ({default_max_rows}) > hard_max_rows ({hard_max_rows})."
            )

        max_cell_chars = (
            cg.max_cell_chars
            if cg.max_cell_chars is not None
            else (
                conn.max_cell_chars
                if conn.max_cell_chars is not None
                else (dg.max_cell_chars if dg.max_cell_chars is not None else d.max_cell_chars)
            )
        )

        max_payload_bytes = (
            cg.max_payload_bytes
            if cg.max_payload_bytes is not None
            else (dg.max_payload_bytes if dg.max_payload_bytes is not None else DEFAULT_MAX_PAYLOAD_BYTES)
        )

        # Full-scan guard mode: connection beats defaults; at each level the explicit v1.2
        # `full_scan_guard_mode` or legacy `block_full_table_scan` bool applies. Environment-aware
        # default when neither level sets it: `block` on prod, `off` elsewhere.
        def _level_mode(g: GuardrailsConfig) -> FullScanGuardMode | None:
            if g.full_scan_guard_mode is not None:
                return g.full_scan_guard_mode
            if g.block_full_table_scan is not None:
                return "block" if g.block_full_table_scan else "off"
            return None

        full_scan_guard_mode: FullScanGuardMode = (
            _level_mode(cg) or _level_mode(dg) or ("block" if conn.environment == "prod" else "off")
        )
        block_full_table_scan = full_scan_guard_mode == "block"

        scan_row_threshold = (
            cg.scan_row_threshold
            if cg.scan_row_threshold is not None
            else (dg.scan_row_threshold if dg.scan_row_threshold is not None else DEFAULT_SCAN_ROW_THRESHOLD)
        )

        allowed_schemas = cg.allowed_schemas if cg.allowed_schemas is not None else dg.allowed_schemas
        block_credential_tables = (
            cg.block_credential_tables
            if cg.block_credential_tables is not None
            else (dg.block_credential_tables if dg.block_credential_tables is not None else True)
        )
        default_denylist = DEFAULT_CREDENTIAL_BLOCKED_TABLES if block_credential_tables else []
        blocked_tables = list(dict.fromkeys([*default_denylist, *dg.blocked_tables, *cg.blocked_tables]))

        pool_min = conn.pool_min_size if conn.pool_min_size is not None else d.pool_min_size
        pool_max = conn.pool_max_size if conn.pool_max_size is not None else d.pool_max_size
        if pool_min > pool_max:
            raise ConfigError(
                f"Connection '{connection_id}' has pool_min_size ({pool_min}) > pool_max_size ({pool_max})."
            )

        # Union of global defaults, guardrails custom_pii_columns, and connection-specific masked columns.
        merged_masked = list(
            dict.fromkeys(
                [
                    *d.masked_columns,
                    *dg.custom_pii_columns,
                    *conn.masked_columns,
                    *cg.custom_pii_columns,
                ]
            )
        )

        merged_presets = list(dict.fromkeys([*dg.pii_value_presets, *cg.pii_value_presets]))

        # Merge custom value patterns by name (connection overrides default with same name).
        patterns_by_name: dict[str, PIIValuePatternConfig] = {
            p.name: p for p in dg.custom_pii_value_patterns
        }
        for p in cg.custom_pii_value_patterns:
            patterns_by_name[p.name] = p
        merged_value_patterns = list(patterns_by_name.values())

        return EffectiveConnectionConfig(
            connection_id=connection_id,
            engine=conn.engine,
            dsn_env=conn.dsn_env,
            path=conn.path,
            allowed_paths=list(conn.allowed_paths),
            environment=conn.environment,
            access_mode=conn.access_mode,
            description=conn.description,
            owner=conn.owner,
            tags=list(conn.tags),
            timeout_ms=timeout_ms,
            query_timeout_sec=query_timeout_sec,
            default_max_rows=default_max_rows,
            hard_max_rows=hard_max_rows,
            max_cell_chars=max_cell_chars,
            max_payload_bytes=max_payload_bytes,
            block_full_table_scan=block_full_table_scan,
            full_scan_guard_mode=full_scan_guard_mode,
            scan_row_threshold=scan_row_threshold,
            allowed_schemas=list(allowed_schemas) if allowed_schemas is not None else None,
            blocked_tables=blocked_tables,
            block_credential_tables=block_credential_tables,
            pool_min_size=pool_min,
            pool_max_size=pool_max,
            masked_columns=merged_masked,
            pii_value_presets=merged_presets,
            custom_pii_value_patterns=merged_value_patterns,
            annotations=conn.annotations,
            ssh_tunnel=conn.ssh_tunnel,
            tls=conn.tls,
        )


def load_config(config_path: str | Path | None = None) -> KacaSQLConfig:
    """Load and validate KacaSQL YAML configuration."""
    resolved_path = Path(
        config_path if config_path is not None else os.environ.get(DEFAULT_CONFIG_ENV, DEFAULT_CONFIG_PATH)
    )
    if not resolved_path.exists():
        raise ConfigError(
            f"Configuration file not found: {resolved_path}",
            hint=f"Create '{resolved_path}' (see config/connections.example.yaml) or set {DEFAULT_CONFIG_ENV}.",
        )

    try:
        raw_text = resolved_path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
    except Exception as exc:
        raise ConfigError(
            f"Failed to read or parse YAML config '{resolved_path}': {exc}",
            hint="Verify the YAML syntax in your connections configuration file.",
        ) from exc

    if not isinstance(raw_data, dict):
        raise ConfigError(
            f"Invalid configuration format in '{resolved_path}': expected a YAML mapping.",
            hint="Ensure the config file contains 'connections:' mapping.",
        )

    try:
        config = KacaSQLConfig.model_validate(raw_data)
        # Validate merged bounds for every connection upfront.
        for conn_id in config.connections:
            config.get_effective_connection(conn_id)
        return config
    except ValidationError as exc:
        raise ConfigError(
            f"Invalid configuration in '{resolved_path}': {exc}",
            hint="Check engine ('postgres', 'mysql', 'sqlite', or 'duckdb'), access_mode ('read_only'), and required fields.",
        ) from exc
