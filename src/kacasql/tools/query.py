"""Query execution & EXPLAIN MCP tools with v1.1 multi-layer strict read-only guardrails."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

from kacasql.core.access_control import AccessPolicy
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import (
    AccessControlError,
    PlanGuardError,
    SQLGuardError,
    format_error_for_llm,
)
from kacasql.core.formatter import build_truncation_meta, format_query_rows
from kacasql.core.logging_utils import audit_log
from kacasql.core.plan_guard import enforce_explain_plan_guard
from kacasql.core.sql_guard import validate_read_only_sql


def register_query_tools(mcp: MCPServer, manager: ConnectionManager) -> None:
    """Register strict read-only query and EXPLAIN tools on the FastMCP server."""

    @mcp.tool()
    async def execute_read_query(
        sql: str,
        connection_id: str | None = None,
        max_rows: int | None = None,
    ) -> dict[str, Any]:
        """Execute a single read-only SELECT query with AST validation, access control, EXPLAIN-first guard, READ ONLY transaction, timeout, row/payload caps, and PII masking.

        Args:
            sql: A single read-only SELECT / WITH query.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            max_rows: Maximum number of rows to return (capped at the connection's configured hard_max_rows).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        dialect = "postgres"
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            dialect = adapter.dialect
            policy = AccessPolicy.from_config(adapter.config)

            # Layer 1: AST read-only & access control validation
            validated_sql = validate_read_only_sql(sql, dialect=dialect, access_policy=policy)

            # Layer 1.5: EXPLAIN-first full table scan blocker (default True on prod)
            if adapter.config.block_full_table_scan:
                plan_result = await adapter.explain_query(
                    sql=validated_sql,
                    analyze=False,
                    buffers=False,
                )
                enforce_explain_plan_guard(
                    plan_result.plan,
                    engine=adapter.config.engine,
                    scan_row_threshold=adapter.config.scan_row_threshold,
                )

            effective_limit = (
                adapter.config.default_max_rows
                if max_rows is None
                else max(1, min(int(max_rows), adapter.config.hard_max_rows))
            )

            # Layer 2: Database READ ONLY transaction + statement_timeout + fetch cap
            raw = await adapter.execute_read_query(sql=validated_sql, max_rows=effective_limit)

            # Layer 3: Column & value PII masking + cell truncation + payload byte budget
            formatted = format_query_rows(
                raw.columns,
                raw.rows,
                masked_patterns=adapter.config.masked_columns,
                max_cell_chars=adapter.config.max_cell_chars,
                max_payload_bytes=adapter.config.max_payload_bytes,
                pii_value_presets=adapter.config.pii_value_presets,
                custom_pii_value_patterns=adapter.config.custom_pii_value_patterns,
            )

            is_truncated = raw.truncated or formatted.truncated_by_payload
            meta = build_truncation_meta(
                truncated_by_rows=raw.truncated,
                truncated_by_payload=formatted.truncated_by_payload,
                returned_rows=len(formatted.rows),
                payload_bytes=formatted.payload_bytes,
                max_rows_applied=effective_limit,
                max_payload_bytes=adapter.config.max_payload_bytes,
            )

            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(formatted.rows),
                raw_sql=sql,
                dialect=dialect,
                ast_status="ALLOWED",
                truncated=is_truncated,
                truncation_reason=meta["truncation_reason"] if meta else None,
            )

            response: dict[str, Any] = {
                "connection_id": resolved_id,
                "columns": raw.columns,
                "rows": formatted.rows,
                "row_count": len(formatted.rows),
                "truncated": is_truncated,
                "execution_time_ms": raw.execution_time_ms,
                "masked_columns_applied": formatted.masked_columns_applied,
            }
            if formatted.value_pii_redactions > 0:
                response["value_pii_redactions"] = formatted.value_pii_redactions
            if meta is not None:
                response["_meta"] = meta
            return response
        except (SQLGuardError, AccessControlError) as exc:
            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                ast_status="BLOCKED",
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except PlanGuardError as exc:
            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                ast_status="ALLOWED",
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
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
        dialect = "postgres"
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            dialect = adapter.dialect
            policy = AccessPolicy.from_config(adapter.config)

            # Layer 1: AST read-only & access control validation
            validated_sql = validate_read_only_sql(sql, dialect=dialect, access_policy=policy)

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
                raw_sql=sql,
                dialect=dialect,
                ast_status="ALLOWED",
            )
            payload = result.model_dump()
            payload["connection_id"] = resolved_id
            return payload
        except (SQLGuardError, AccessControlError) as exc:
            audit_log(
                tool="explain_query",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                ast_status="BLOCKED",
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="explain_query",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)
