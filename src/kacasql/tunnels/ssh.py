"""Built-in async SSH bastion port-forwarding tunnel powered by asyncssh (v1.3)."""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from psycopg import conninfo as pg_conninfo

from kacasql.core.config import SSHTunnelConfig
from kacasql.core.errors import ConfigError, TunnelError, sanitize_message

logger = logging.getLogger("kacasql.tunnels.ssh")

_DEFAULT_PORTS: dict[str, int] = {
    "postgres": 5432,
    "mysql": 3306,
}


def extract_dsn_target(
    dsn: str,
    *,
    engine: str,
    connection_id: str,
    default_port: int | None = None,
) -> tuple[str, int]:
    """Extract `(remote_host, remote_port)` from a PostgreSQL or MySQL DSN.

    Supports URI DSNs (`postgresql://`, `mysql://`) as well as PostgreSQL libpq
    `key=value` connection strings.
    """
    fallback_port = default_port if default_port is not None else _DEFAULT_PORTS.get(engine, 5432)

    if "://" in dsn:
        parsed = urlparse(dsn)
        host = parsed.hostname
        if not host:
            raise ConfigError(
                f"Cannot determine remote database host for SSH tunnel on connection '{connection_id}'.",
                hint="Include a hostname in the DSN or set ssh_tunnel.remote_host explicitly.",
            )
        try:
            port = parsed.port or fallback_port
        except ValueError as exc:
            raise ConfigError(
                f"Invalid port in DSN for connection '{connection_id}'.",
                hint="Verify the DSN port is a valid integer.",
            ) from exc
        return host, port

    if engine == "postgres":
        try:
            params = pg_conninfo.conninfo_to_dict(dsn)
        except Exception as exc:
            raise ConfigError(
                f"Failed to parse PostgreSQL DSN for SSH tunnel on connection '{connection_id}'.",
                hint="Use a valid PostgreSQL URI or libpq key=value string.",
            ) from exc
        host = str(params.get("host") or params.get("hostaddr") or "").strip()
        if not host:
            raise ConfigError(
                f"Cannot determine remote PostgreSQL host for SSH tunnel on connection '{connection_id}'.",
                hint="Include 'host=...' in the DSN or set ssh_tunnel.remote_host explicitly.",
            )
        raw_port = params.get("port")
        try:
            port = int(raw_port) if raw_port else fallback_port
        except ValueError as exc:
            raise ConfigError(
                f"Invalid port in PostgreSQL DSN for connection '{connection_id}'.",
                hint="Verify the 'port' parameter is a valid integer.",
            ) from exc
        return host, port

    raise ConfigError(
        f"Cannot extract remote host/port from DSN for engine '{engine}' on connection '{connection_id}'.",
        hint="Use a standard URI DSN or specify ssh_tunnel.remote_host and ssh_tunnel.remote_port.",
    )


def rewrite_dsn_host_port(
    dsn: str,
    *,
    engine: str,
    local_host: str,
    local_port: int,
) -> str:
    """Rewrite a PostgreSQL or MySQL DSN to target the local SSH tunnel endpoint."""
    if "://" in dsn:
        parsed = urlparse(dsn)
        userinfo = ""
        if "@" in parsed.netloc:
            userinfo = parsed.netloc.rsplit("@", 1)[0] + "@"
        host_literal = f"[{local_host}]" if ":" in local_host else local_host
        new_netloc = f"{userinfo}{host_literal}:{local_port}"
        return urlunparse(
            (
                parsed.scheme,
                new_netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )

    if engine == "postgres":
        params = pg_conninfo.conninfo_to_dict(dsn)
        params["host"] = local_host
        params["port"] = str(local_port)
        params.pop("hostaddr", None)
        return pg_conninfo.make_conninfo(**params)

    return dsn


def _classify_ssh_error(exc: Exception, *, connection_id: str) -> tuple[str, str]:
    """Return a credential-free (reason, hint) pair for SSH bastion failures."""
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return (
            "timed out while connecting to the SSH bastion host.",
            "Verify bastion reachability, firewall/VPN rules, and ssh_tunnel.connect_timeout_sec.",
        )

    raw = str(exc).strip()
    lower = raw.lower()
    if "permission denied" in lower or "authentication failed" in lower:
        return (
            "SSH authentication failed.",
            "Verify ssh_tunnel.user, private_key_path, passphrase_env, or password_env.",
        )
    if "host key" in lower or "known_hosts" in lower:
        return (
            "SSH host key verification failed.",
            "Add the bastion host key to known_hosts (or set ssh_tunnel.known_hosts_path / strict_host_key_checking: false for dev).",
        )
    if "connection refused" in lower:
        return (
            "SSH bastion refused the connection.",
            "Verify the SSH daemon is running on ssh_tunnel.host and ssh_tunnel.port.",
        )
    if any(
        needle in lower
        for needle in (
            "nodename nor servname",
            "name or service not known",
            "getaddrinfo failed",
            "temporary failure in name resolution",
        )
    ):
        return (
            "DNS resolution failed for SSH bastion host.",
            "Verify ssh_tunnel.host and your network/VPN connectivity.",
        )
    if "passphrase" in lower or "key is encrypted" in lower or "incorrect passphrase" in lower:
        return (
            "SSH private key is encrypted or passphrase is invalid.",
            "Set ssh_tunnel.passphrase_env to the environment variable containing the key passphrase.",
        )
    return (
        sanitize_message(raw) or exc.__class__.__name__,
        f"Verify ssh_tunnel configuration and connectivity for connection '{connection_id}'.",
    )


class SSHTunnelManager:
    """Manages an async SSH bastion connection and local TCP port forwarder."""

    def __init__(
        self,
        config: SSHTunnelConfig,
        *,
        connection_id: str,
        remote_host: str,
        remote_port: int,
    ) -> None:
        self._config = config
        self._connection_id = connection_id
        self._remote_host = config.remote_host or remote_host
        self._remote_port = config.remote_port or remote_port
        self._conn: Any = None
        self._listener: Any = None
        self._local_port: int | None = None
        self._lock = asyncio.Lock()

    @property
    def local_host(self) -> str:
        return "127.0.0.1"

    @property
    def local_port(self) -> int | None:
        return self._local_port

    @property
    def remote_host(self) -> str:
        return self._remote_host

    @property
    def remote_port(self) -> int:
        return self._remote_port

    @property
    def is_alive(self) -> bool:
        return (
            self._conn is not None
            and self._listener is not None
            and self._local_port is not None
            and not self._conn.is_closed()
        )

    def _build_connect_kwargs(self) -> dict[str, Any]:
        """Resolve SSH authentication & host-key options without leaking credentials."""
        cfg = self._config
        kwargs: dict[str, Any] = {
            "host": cfg.host,
            "port": cfg.port,
            "username": cfg.user,
            "keepalive_interval": cfg.keepalive_interval_sec or None,
        }

        if cfg.strict_host_key_checking:
            if cfg.known_hosts_path:
                kh_path = Path(os.path.expanduser(cfg.known_hosts_path))
                if not kh_path.is_file():
                    raise ConfigError(
                        f"SSH known_hosts file not found for connection '{self._connection_id}'.",
                        hint="Verify ssh_tunnel.known_hosts_path exists or set strict_host_key_checking: false for dev.",
                    )
                kwargs["known_hosts"] = str(kh_path)
            # When known_hosts_path is omitted and strict_host_key_checking is True,
            # asyncssh defaults to ~/.ssh/known_hosts automatically.
        else:
            kwargs["known_hosts"] = None

        if cfg.private_key_path:
            key_path = Path(os.path.expanduser(cfg.private_key_path))
            if not key_path.is_file():
                raise ConfigError(
                    f"SSH private key file not found for connection '{self._connection_id}'.",
                    hint="Verify ssh_tunnel.private_key_path points to an existing readable key file.",
                )
            kwargs["client_keys"] = [str(key_path)]

        if cfg.passphrase_env:
            passphrase = os.environ.get(cfg.passphrase_env)
            if not passphrase:
                raise ConfigError(
                    f"Environment variable '{cfg.passphrase_env}' is not set for SSH tunnel on '{self._connection_id}'.",
                    hint=f"Export {cfg.passphrase_env} before connecting to '{self._connection_id}'.",
                )
            kwargs["passphrase"] = passphrase

        if cfg.password_env:
            password = os.environ.get(cfg.password_env)
            if not password:
                raise ConfigError(
                    f"Environment variable '{cfg.password_env}' is not set for SSH tunnel on '{self._connection_id}'.",
                    hint=f"Export {cfg.password_env} before connecting to '{self._connection_id}'.",
                )
            kwargs["password"] = password

        return kwargs

    async def start(self) -> tuple[str, int]:
        """Lazily establish the SSH bastion connection and local port forwarder."""
        if self.is_alive and self._local_port is not None:
            return self.local_host, self._local_port

        async with self._lock:
            if self.is_alive and self._local_port is not None:
                return self.local_host, self._local_port

            await self._close_unlocked()

            connect_kwargs = self._build_connect_kwargs()
            try:
                import asyncssh
            except ImportError as exc:
                raise TunnelError(
                    "SSH tunneling requires the 'asyncssh' package.",
                    hint="Install asyncssh (e.g. `uv add asyncssh`).",
                ) from exc

            try:
                conn = await asyncio.wait_for(
                    asyncssh.connect(**connect_kwargs),
                    timeout=float(self._config.connect_timeout_sec),
                )
                listener = await asyncio.wait_for(
                    conn.forward_local_port(
                        self.local_host,
                        0,
                        self._remote_host,
                        self._remote_port,
                    ),
                    timeout=float(self._config.connect_timeout_sec),
                )
                local_port = int(listener.get_port())
            except ConfigError:
                raise
            except Exception as exc:
                reason, hint = _classify_ssh_error(exc, connection_id=self._connection_id)
                logger.error(
                    "SSH tunnel setup failed for '%s': %s",
                    self._connection_id,
                    reason,
                )
                raise TunnelError(
                    f"Failed to establish SSH tunnel for '{self._connection_id}': {reason}",
                    hint=hint,
                ) from exc

            self._conn = conn
            self._listener = listener
            self._local_port = local_port
            logger.info(
                "Opened SSH tunnel for '%s' on local port %d",
                self._connection_id,
                local_port,
            )
            return self.local_host, local_port

    async def _close_unlocked(self) -> None:
        listener = self._listener
        conn = self._conn
        self._listener = None
        self._conn = None
        self._local_port = None

        if listener is not None:
            try:
                listener.close()
                await listener.wait_closed()
            except Exception as exc:
                logger.warning("Error closing SSH listener for '%s': %s", self._connection_id, exc)

        if conn is not None:
            try:
                conn.close()
                await conn.wait_closed()
            except Exception as exc:
                logger.warning("Error closing SSH connection for '%s': %s", self._connection_id, exc)

    async def close(self) -> None:
        """Gracefully close the port forwarder and SSH bastion connection."""
        async with self._lock:
            await self._close_unlocked()
            logger.info("Closed SSH tunnel for '%s'", self._connection_id)
