"""Discovery MCP tools: list_connections, list_schemas, list_tables, search_schema."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

from kacasql.core.access_control import AccessPolicy
from kacasql.core.annotations import get_table_annotation
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import AccessControlError, format_error_for_llm
from kacasql.core.logging_utils import audit_log


def register_discovery_tools(mcp: MCPServer, manager: ConnectionManager) -> None:
    """Register schema & connection discovery tools on the FastMCP server."""

    @mcp.tool()
    async def list_connections() -> dict[str, Any]:
        """List all configured database connections (engine, environment, access mode, description).

        Call this first when multiple database connections are configured to discover valid
        `connection_id` values. Never exposes credentials or host details.
        """
        start = time.perf_counter()
        try:
            conns = [c.model_dump() for c in manager.list_connections()]
            audit_log(
                tool="list_connections",
                connection_id=None,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(conns),
            )
            return {"connections": conns, "count": len(conns)}
        except Exception as exc:
            audit_log(
                tool="list_connections",
                connection_id=None,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)

    @mcp.tool()
    async def list_schemas(
        connection_id: str | None = None,
        include_system: bool = False,
    ) -> dict[str, Any]:
        """List available schemas/namespaces in the target database along with table & view counts.

        Args:
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            include_system: Include system catalogs like pg_catalog and information_schema (default False).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            policy = AccessPolicy.from_config(adapter.config)
            schemas = policy.filter_schemas(
                await adapter.list_schemas(include_system=include_system)
            )
            audit_log(
                tool="list_schemas",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(schemas),
            )
            return {
                "connection_id": resolved_id,
                "schemas": [s.model_dump() for s in schemas],
                "count": len(schemas),
            }
        except Exception as exc:
            audit_log(
                tool="list_schemas",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)

    @mcp.tool()
    async def list_tables(
        connection_id: str | None = None,
        schema: str = "public",
        include_views: bool = True,
    ) -> dict[str, Any]:
        """List tables and views in a schema with estimated row counts, sizes, and comments.

        Args:
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            schema: Schema name to inspect (default 'public').
            include_views: Whether to include views and materialized views (default True).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            policy = AccessPolicy.from_config(adapter.config)
            if adapter.config.engine == "postgres" or schema != "public":
                policy.check_schema_access(schema)
            raw_tables = await adapter.list_tables(schema=schema, include_views=include_views)
            if raw_tables:
                policy.check_schema_access(raw_tables[0].schema_name)
            tables = policy.filter_tables(raw_tables)
            audit_log(
                tool="list_tables",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(tables),
            )
            table_payloads = [t.model_dump() for t in tables]
            annotations = adapter.config.annotations
            if not annotations.is_empty:
                for item in table_payloads:
                    note = get_table_annotation(
                        annotations, table=item["name"], schema=item["schema_name"]
                    )
                    if note:
                        item["annotation"] = note
            return {
                "connection_id": resolved_id,
                "schema": schema,
                "tables": table_payloads,
                "count": len(tables),
            }
        except AccessControlError as exc:
            audit_log(
                tool="list_tables",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="list_tables",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)

    @mcp.tool()
    async def search_schema(
        query: str,
        connection_id: str | None = None,
        schema: str | None = None,
        limit: int = 30,
    ) -> dict[str, Any]:
        """Search for tables and columns matching a case-insensitive substring.

        Useful during backend debugging to quickly find all tables containing a specific
        column (e.g., `tenant_id`, `status`, `user_id`) or table name pattern.

        Args:
            query: Substring to search in table and column names.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            schema: Optional schema filter. Searches all non-system schemas when omitted.
            limit: Maximum number of matches to return (1-100, default 30).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            if not query or not query.strip():
                return {
                    "error": True,
                    "error_type": "invalid_input",
                    "message": "Search query cannot be empty.",
                    "hint": "Provide a non-empty table or column keyword to search for.",
                }
            safe_limit = max(1, min(int(limit), 100))
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            policy = AccessPolicy.from_config(adapter.config)
            if schema is not None:
                policy.check_schema_access(schema)
            raw_matches = await adapter.search_schema(
                query=query.strip(),
                schema=schema,
                limit=safe_limit,
            )
            matches = policy.filter_search_matches(raw_matches)
            audit_log(
                tool="search_schema",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(matches),
            )
            return {
                "connection_id": resolved_id,
                "query": query.strip(),
                "matches": [m.model_dump() for m in matches],
                "count": len(matches),
            }
        except AccessControlError as exc:
            audit_log(
                tool="search_schema",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="search_schema",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)
