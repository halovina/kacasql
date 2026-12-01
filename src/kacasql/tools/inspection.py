"""Inspection MCP tools: describe_table, get_table_relationships, get_table_sample."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import format_error_for_llm
from kacasql.core.formatter import format_rows
from kacasql.core.logging_utils import audit_log


def register_inspection_tools(mcp: MCPServer, manager: ConnectionManager) -> None:
    """Register table inspection and sampling tools on the FastMCP server."""

    @mcp.tool()
    async def describe_table(
        table: str,
        connection_id: str | None = None,
        schema: str = "public",
    ) -> dict[str, Any]:
        """Inspect full technical details of a table or view: columns, types, defaults, PKs, indexes, constraints, FKs, and comments.

        Args:
            table: Table or view name.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            schema: Schema name (default 'public').
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            detail = await adapter.describe_table(table=table, schema=schema)
            audit_log(
                tool="describe_table",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(detail.columns),
            )
            payload = detail.model_dump()
            payload["connection_id"] = resolved_id
            return payload
        except Exception as exc:
            audit_log(
                tool="describe_table",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)

    @mcp.tool()
    async def get_table_relationships(
        table: str,
        connection_id: str | None = None,
        schema: str = "public",
    ) -> dict[str, Any]:
        """List outbound (references) and inbound (referenced by) foreign keys for a table.

        Args:
            table: Table name.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            schema: Schema name (default 'public').
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            rel = await adapter.get_table_relationships(table=table, schema=schema)
            audit_log(
                tool="get_table_relationships",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(rel.outbound) + len(rel.inbound),
            )
            payload = rel.model_dump()
            payload["connection_id"] = resolved_id
            return payload
        except Exception as exc:
            audit_log(
                tool="get_table_relationships",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)

    @mcp.tool()
    async def get_table_sample(
        table: str,
        connection_id: str | None = None,
        schema: str = "public",
        limit: int = 5,
    ) -> dict[str, Any]:
        """Fetch sample rows from a table with automatic PII masking and cell truncation.

        Args:
            table: Table or view name.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            schema: Schema name (default 'public').
            limit: Number of sample rows to fetch (1-20, default 5).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            safe_limit = max(1, min(int(limit), 20))
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            raw = await adapter.get_table_sample(table=table, schema=schema, limit=safe_limit)
            formatted_rows, masked_applied = format_rows(
                raw.columns,
                raw.rows,
                masked_patterns=adapter.config.masked_columns,
                max_cell_chars=adapter.config.max_cell_chars,
            )
            audit_log(
                tool="get_table_sample",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(formatted_rows),
            )
            return {
                "connection_id": resolved_id,
                "schema": schema,
                "table": table,
                "columns": raw.columns,
                "rows": formatted_rows,
                "row_count": len(formatted_rows),
                "execution_time_ms": raw.execution_time_ms,
                "masked_columns_applied": masked_applied,
            }
        except Exception as exc:
            audit_log(
                tool="get_table_sample",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)
