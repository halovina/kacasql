"""Built-in SSH bastion tunneling and declarative TLS helpers (v1.3)."""

from kacasql.tunnels.ssh import (
    SSHTunnelManager,
    extract_dsn_target,
    rewrite_dsn_host_port,
)
from kacasql.tunnels.tls import (
    apply_postgres_tls_kwargs,
    build_ssl_context,
)

__all__ = [
    "SSHTunnelManager",
    "apply_postgres_tls_kwargs",
    "build_ssl_context",
    "extract_dsn_target",
    "rewrite_dsn_host_port",
]
