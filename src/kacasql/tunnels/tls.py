"""Declarative TLS / SSL helpers for KacaSQL database adapters (v1.3)."""

from __future__ import annotations

import os
import ssl
from pathlib import Path
from typing import Any

from kacasql.core.config import TLSConfig
from kacasql.core.errors import ConfigError


def _resolve_cert_path(raw_path: str, *, field_name: str, connection_id: str) -> str:
    """Expand `~` and verify that a configured TLS certificate/key file exists."""
    expanded = Path(os.path.expanduser(raw_path))
    if not expanded.is_file():
        raise ConfigError(
            f"TLS file for '{field_name}' not found for connection '{connection_id}'.",
            hint=f"Verify that the path configured in 'tls.{field_name}' exists and is readable.",
        )
    return str(expanded)


def build_ssl_context(
    tls: TLSConfig,
    *,
    connection_id: str,
) -> ssl.SSLContext | None:
    """Build a Python `ssl.SSLContext` from a declarative `TLSConfig` (used by MySQL/Redis).

    Returns `None` when `tls.mode == "disable"`.
    """
    if tls.mode == "disable":
        return None

    cafile = (
        _resolve_cert_path(tls.ca_cert_path, field_name="ca_cert_path", connection_id=connection_id)
        if tls.ca_cert_path
        else None
    )

    if tls.mode in ("prefer", "require"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if cafile:
            ctx.load_verify_locations(cafile=cafile)
    elif tls.mode == "verify-ca":
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:  # "verify-full"
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED

    if tls.client_cert_path and tls.client_key_path:
        certfile = _resolve_cert_path(
            tls.client_cert_path, field_name="client_cert_path", connection_id=connection_id
        )
        keyfile = _resolve_cert_path(
            tls.client_key_path, field_name="client_key_path", connection_id=connection_id
        )
        try:
            ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
        except ssl.SSLError as exc:
            raise ConfigError(
                f"Failed to load TLS client certificate/key for connection '{connection_id}': {exc}",
                hint="Verify tls.client_cert_path and tls.client_key_path are valid PEM files and match.",
            ) from exc

    return ctx


def apply_postgres_tls_kwargs(
    tls: TLSConfig,
    *,
    connection_id: str,
) -> dict[str, Any]:
    """Translate `TLSConfig` into libpq/psycopg connection keyword arguments."""
    kwargs: dict[str, Any] = {"sslmode": tls.mode}
    if tls.ca_cert_path:
        kwargs["sslrootcert"] = _resolve_cert_path(
            tls.ca_cert_path, field_name="ca_cert_path", connection_id=connection_id
        )
    if tls.client_cert_path and tls.client_key_path:
        kwargs["sslcert"] = _resolve_cert_path(
            tls.client_cert_path, field_name="client_cert_path", connection_id=connection_id
        )
        kwargs["sslkey"] = _resolve_cert_path(
            tls.client_key_path, field_name="client_key_path", connection_id=connection_id
        )
    return kwargs
