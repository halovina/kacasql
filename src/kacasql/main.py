"""CLI entry point for KacaSQL (`kacasql`) running over stdio transport."""

from __future__ import annotations

import argparse
import logging
import sys

from kacasql import __version__
from kacasql.core.audit import configure_audit_writer
from kacasql.core.config import load_config
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import ConfigError
from kacasql.core.logging_utils import configure_logging
from kacasql.server import create_server


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="kacasql",
        description="KacaSQL — Strict read-only, multi-connection MCP server for PostgreSQL and MySQL.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to connections.yaml (defaults to KACASQL_CONFIG env var or ./connections.yaml).",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity emitted to stderr (default: INFO).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Start the KacaSQL MCP server using stdio transport."""
    args = _parse_args(argv)
    logger = configure_logging(getattr(logging, args.log_level))

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        logger.error("Configuration error: %s", exc.message)
        if exc.hint:
            logger.error("Hint: %s", exc.hint)
        sys.exit(1)

    audit_cfg = config.get_audit_config()
    configure_audit_writer(audit_cfg)

    manager = ConnectionManager(config)
    mcp = create_server(manager)

    logger.info(
        "Starting KacaSQL MCP server (stdio) with %d configured connection(s): %s",
        len(config.connections),
        ", ".join(config.connections.keys()),
    )
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
