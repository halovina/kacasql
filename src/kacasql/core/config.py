"""Configuration models and YAML loader for KacaSQL multi-connection setup."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlparse

import yaml
from pydantic import BaseModel, Field, ValidationError, model_validator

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


class DefaultsConfig(BaseModel):
    """Global default settings inherited by all connections unless overridden."""

    query_timeout_sec: int = Field(default=15, ge=1, le=300)
    default_max_rows: int = Field(default=50, ge=1, le=1000)
    hard_max_rows: int = Field(default=200, ge=1, le=5000)
    max_cell_chars: int = Field(default=1000, ge=50, le=50000)
    pool_min_size: int = Field(default=1, ge=0, le=20)
    pool_max_size: int = Field(default=4, ge=1, le=50)
    masked_columns: list[str] = Field(default_factory=lambda: list(DEFAULT_MASKED_COLUMNS))

    @model_validator(mode="after")
    def validate_bounds(self) -> DefaultsConfig:
        if self.default_max_rows > self.hard_max_rows:
            raise ValueError("default_max_rows cannot be greater than hard_max_rows")
        if self.pool_min_size > self.pool_max_size:
            raise ValueError("pool_min_size cannot be greater than pool_max_size")
        return self


class ConnectionConfig(BaseModel):
    """Per-connection configuration entry from connections.yaml."""

    engine: Literal["postgres", "mysql"] = "postgres"
    dsn_env: str = Field(min_length=1)
    environment: Literal["local", "dev", "staging", "prod"] = "local"
    access_mode: Literal["read_only"] = "read_only"
    description: str = ""
    query_timeout_sec: int | None = Field(default=None, ge=1, le=300)
    default_max_rows: int | None = Field(default=None, ge=1, le=1000)
    hard_max_rows: int | None = Field(default=None, ge=1, le=5000)
    max_cell_chars: int | None = Field(default=None, ge=50, le=50000)
    pool_min_size: int | None = Field(default=None, ge=0, le=20)
    pool_max_size: int | None = Field(default=None, ge=1, le=50)
    masked_columns: list[str] = Field(default_factory=list)


class EffectiveConnectionConfig(BaseModel):
    """Resolved connection configuration with defaults merged."""

    connection_id: str
    engine: Literal["postgres", "mysql"]
    dsn_env: str
    environment: Literal["local", "dev", "staging", "prod"]
    access_mode: Literal["read_only"]
    description: str
    query_timeout_sec: int
    default_max_rows: int
    hard_max_rows: int
    max_cell_chars: int
    pool_min_size: int
    pool_max_size: int
    masked_columns: list[str]

    def resolve_dsn(self) -> str:
        """Read the database DSN lazily from the configured environment variable.

        Automatically URL-encodes unencoded special characters in URI credentials
        (such as '%', '@', '#', ':', '/', '?') for both PostgreSQL and MySQL.
        """
        dsn = os.environ.get(self.dsn_env)
        if not dsn or not dsn.strip():
            raise ConfigError(
                f"Environment variable '{self.dsn_env}' is not set for connection '{self.connection_id}'.",
                hint=f"Export {self.dsn_env} with a valid connection string before using '{self.connection_id}'.",
            )
        return normalize_dsn_uri(dsn.strip(), connection_id=self.connection_id)

    def to_public_info(self) -> PublicConnectionInfo:
        """Return safe metadata about this connection without any credentials."""
        return PublicConnectionInfo(
            connection_id=self.connection_id,
            engine=self.engine,
            environment=self.environment,
            access_mode=self.access_mode,
            description=self.description,
        )


class PublicConnectionInfo(BaseModel):
    """Safe connection summary returned by list_connections (never includes DSN/host/user)."""

    connection_id: str
    engine: str
    environment: str
    access_mode: str
    description: str


class KacaSQLConfig(BaseModel):
    """Top-level configuration model for KacaSQL."""

    defaults: DefaultsConfig = Field(default_factory=DefaultsConfig)
    connections: dict[str, ConnectionConfig] = Field(min_length=1)

    def get_effective_connection(self, connection_id: str) -> EffectiveConnectionConfig:
        """Merge global defaults with a specific connection's overrides."""
        conn = self.connections[connection_id]
        d = self.defaults

        hard_max_rows = conn.hard_max_rows if conn.hard_max_rows is not None else d.hard_max_rows
        default_max_rows = (
            conn.default_max_rows if conn.default_max_rows is not None else min(d.default_max_rows, hard_max_rows)
        )
        if default_max_rows > hard_max_rows:
            raise ConfigError(
                f"Connection '{connection_id}' has default_max_rows ({default_max_rows}) > hard_max_rows ({hard_max_rows})."
            )

        pool_min = conn.pool_min_size if conn.pool_min_size is not None else d.pool_min_size
        pool_max = conn.pool_max_size if conn.pool_max_size is not None else d.pool_max_size
        if pool_min > pool_max:
            raise ConfigError(
                f"Connection '{connection_id}' has pool_min_size ({pool_min}) > pool_max_size ({pool_max})."
            )

        # Union of global defaults and connection-specific masked column patterns (preserving order).
        merged_masked = list(dict.fromkeys([*d.masked_columns, *conn.masked_columns]))

        return EffectiveConnectionConfig(
            connection_id=connection_id,
            engine=conn.engine,
            dsn_env=conn.dsn_env,
            environment=conn.environment,
            access_mode=conn.access_mode,
            description=conn.description,
            query_timeout_sec=conn.query_timeout_sec if conn.query_timeout_sec is not None else d.query_timeout_sec,
            default_max_rows=default_max_rows,
            hard_max_rows=hard_max_rows,
            max_cell_chars=conn.max_cell_chars if conn.max_cell_chars is not None else d.max_cell_chars,
            pool_min_size=pool_min,
            pool_max_size=pool_max,
            masked_columns=merged_masked,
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
            hint="Check engine ('postgres' or 'mysql'), access_mode ('read_only'), and required fields.",
        ) from exc
