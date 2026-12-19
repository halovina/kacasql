"""Multi-connection registry and lazy adapter lifecycle manager for KacaSQL."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Callable

from kacasql.core.config import (
    EffectiveConnectionConfig,
    KacaSQLConfig,
    PublicConnectionInfo,
    ToolsetName,
)
from kacasql.core.errors import (
    AmbiguousConnectionError,
    ConfigError,
    ConnectionNotFoundError,
)

if TYPE_CHECKING:
    from kacasql.adapters.base import BaseDatabaseAdapter

logger = logging.getLogger("kacasql.connection_manager")

AdapterFactory = Callable[[EffectiveConnectionConfig], "BaseDatabaseAdapter"]


def _default_adapter_factory(cfg: EffectiveConnectionConfig) -> BaseDatabaseAdapter:
    """Instantiate the concrete adapter for the connection's engine."""
    if cfg.engine == "postgres":
        from kacasql.adapters.postgres import PostgresAdapter

        return PostgresAdapter(cfg)
    if cfg.engine == "mysql":
        from kacasql.adapters.mysql import MySQLAdapter

        return MySQLAdapter(cfg)
    if cfg.engine == "sqlite":
        from kacasql.adapters.sqlite import SQLiteAdapter

        return SQLiteAdapter(cfg)
    if cfg.engine == "duckdb":
        try:
            from kacasql.adapters.duckdb import DuckDBAdapter
        except ImportError as exc:
            raise ConfigError(
                f"DuckDB engine requested for connection '{cfg.connection_id}', "
                "but the optional 'duckdb' adapter/dependency is not installed.",
                hint="Install the DuckDB extra via `uv add 'kacasql[duckdb]'` or `uvx 'kacasql[duckdb]'`.",
            ) from exc

        return DuckDBAdapter(cfg)
    raise ConfigError(
        f"Unsupported database engine '{cfg.engine}' for connection '{cfg.connection_id}'.",
        hint="Supported engines are 'postgres', 'mysql', 'sqlite', and 'duckdb'.",
    )


class ConnectionManager:
    """Resolves connection_id values and lazily manages database adapter pools."""

    def __init__(
        self,
        config: KacaSQLConfig,
        *,
        adapter_factory: AdapterFactory | None = None,
    ) -> None:
        self._config = config
        self._adapter_factory = adapter_factory or _default_adapter_factory
        self._adapters: dict[str, BaseDatabaseAdapter] = {}
        self._locks: dict[str, asyncio.Lock] = {
            conn_id: asyncio.Lock() for conn_id in config.connections
        }

    @property
    def enabled_toolsets(self) -> tuple[ToolsetName, ...]:
        """Return the enabled toolsets from the loaded configuration."""
        return self._config.get_enabled_toolsets()

    def list_connections(self) -> list[PublicConnectionInfo]:
        """Return safe metadata for all configured connections (never credentials)."""
        return [
            self._config.get_effective_connection(conn_id).to_public_info()
            for conn_id in self._config.connections
        ]

    def resolve_connection_id(self, connection_id: str | None) -> str:
        """Resolve an explicit connection_id, or auto-default ONLY when exactly 1 exists."""
        available = list(self._config.connections.keys())
        if connection_id is None or not connection_id.strip():
            if len(available) == 1:
                return available[0]
            raise AmbiguousConnectionError(
                f"Multiple connections are configured ({', '.join(available)}); 'connection_id' is required.",
                hint="Call `list_connections` and pass an explicit `connection_id` parameter.",
            )

        target = connection_id.strip()
        if target not in self._config.connections:
            raise ConnectionNotFoundError(
                f"Unknown connection_id '{target}'. Available connections: {', '.join(available)}.",
                hint="Call `list_connections` to see valid connection IDs.",
            )
        return target

    def get_effective_config(self, connection_id: str | None) -> EffectiveConnectionConfig:
        """Return merged configuration for the resolved connection_id."""
        resolved_id = self.resolve_connection_id(connection_id)
        return self._config.get_effective_connection(resolved_id)

    async def get_adapter(self, connection_id: str | None) -> BaseDatabaseAdapter:
        """Return (and lazily initialize) the database adapter for `connection_id`."""
        resolved_id = self.resolve_connection_id(connection_id)

        if resolved_id in self._adapters:
            return self._adapters[resolved_id]

        lock = self._locks[resolved_id]
        async with lock:
            if resolved_id in self._adapters:
                return self._adapters[resolved_id]

            effective_cfg = self._config.get_effective_connection(resolved_id)
            adapter = self._adapter_factory(effective_cfg)
            self._adapters[resolved_id] = adapter
            logger.info(
                "Lazily registered %s adapter for connection '%s' (env=%s)",
                effective_cfg.engine,
                resolved_id,
                effective_cfg.environment,
            )
            return adapter

    async def close_all(self) -> None:
        """Gracefully close all initialized adapter pools."""
        for conn_id, adapter in list(self._adapters.items()):
            try:
                await adapter.close()
                logger.info("Closed connection pool for '%s'", conn_id)
            except Exception as exc:
                logger.warning("Error while closing pool for '%s': %s", conn_id, exc)
        self._adapters.clear()
