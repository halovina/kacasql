"""Query execution & EXPLAIN MCP tools with 2-layer strict read-only guardrails."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import SQLGuardError, format_error_for_llm
from kacasql.core.formatter import format_rows
from kacasql.core.logging_utils import audit_log
from kacasql.core.sql_guard import validate_read_only_sql


def register_query_tools(mcp: MCPServer, manager: ConnectionManager) -> None:
    """Register strict read-only query and EXPLAIN tools on the FastMCP server."""

    @mcp.tool()
    async def execute_read_query(
        sql: str,
        connection_id: str | None = None,
        max_rows: int | None = None,
    ) -> dict[str, Any]:
        """Execute a single read-only SELECT query with AST validation, READ ONLY transaction, timeout, row cap, and PII masking.

        Args:
            sql: A single read-only SELECT / WITH query.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            max_rows: Maximum number of rows to return (capped at the connection's configured hard_max_rows).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)

            # Layer 1: AST validation
            validated_sql = validate_read_only_sql(sql, dialect=adapter.dialect)

            effective_limit = (
                adapter.config.default_max_rows
                if max_rows is None
                else max(1, min(int(max_rows), adapter.config.hard_max_rows))
            )

            # Layer 2: Database READ ONLY transaction + statement_timeout + fetch cap
            raw = await adapter.execute_read_query(sql=validated_sql, max_rows=effective_limit)

            formatted_rows, masked_applied = format_rows(
                raw.columns,
                raw.rows,
                masked_patterns=adapter.config.masked_columns,
                max_cell_chars=adapter.config.max_cell_chars,
            )

            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(formatted_rows),
            )
            return {
                "connection_id": resolved_id,
                "columns": raw.columns,
                "rows": formatted_rows,
                "row_count": len(formatted_rows),
                "truncated": raw.truncated,
                "execution_time_ms": raw.execution_time_ms,
                "masked_columns_applied": masked_applied,
            }
        except SQLGuardError as exc:
            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)

    @mcp.tool()
    async def explain_query(
        sql: str,
        connection_id: str | None = None,
        analyze: bool = False,
        buffers: bool = False,
    ) -> dict[str, Any]:
        """Inspect the execution plan of a read-only SELECT query to diagnose slow queries.

        Runs inside a strict READ ONLY transaction with statement_timeout and always rolls back.

        Args:
            sql: A single read-only SELECT / WITH query (without the EXPLAIN keyword).
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            analyze: Execute the query to gather actual timing and row counts (default False).
            buffers: Include buffer usage statistics (requires analyze=True in PostgreSQL; default False).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)

            # Layer 1: AST validation
            validated_sql = validate_read_only_sql(sql, dialect=adapter.dialect)

            # Layer 2: EXPLAIN inside READ ONLY transaction + ROLLBACK
            result = await adapter.explain_query(
                sql=validated_sql,
                analyze=analyze,
                buffers=buffers,
            )
            audit_log(
                tool="explain_query",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
            payload = result.model_dump()
            payload["connection_id"] = resolved_id
            return payload
        except SQLGuardError as exc:
            audit_log(
                tool="explain_query",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="explain_query",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)
