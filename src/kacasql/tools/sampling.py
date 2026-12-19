"""Masked safe data sampling MCP tool (v1.2): sample_rows."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

from kacasql.core.access_control import AccessPolicy
from kacasql.core.annotations import get_column_annotations
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import AccessControlError, format_error_for_llm
from kacasql.core.formatter import build_truncation_meta, format_query_rows, strip_nulls
from kacasql.core.logging_utils import audit_log

MAX_SAMPLE_ROWS = 20


def register_sampling_tools(mcp: MCPServer, manager: ConnectionManager) -> None:
    """Register masked data sampling tools on the MCP server."""

    @mcp.tool()
    async def sample_rows(
        table: str,
        connection_id: str | None = None,
        schema: str = "public",
        columns: list[str] | None = None,
        limit: int = 5,
    ) -> dict[str, Any]:
        """Fetch a few representative rows (fast random sampling) to learn real data formats safely.

        Use it to understand JSON/JSONB shapes, date formats, and status codes before writing SQL.
        PostgreSQL uses `TABLESAMPLE SYSTEM (1)` on large tables (falling back to LIMIT); MySQL uses
        LIMIT. Every cell passes through column-name and value-level PII masking, cell truncation,
        and the payload byte budget before it is returned.

        Args:
            table: Table or view name.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            schema: Schema name (default 'public').
            columns: Optional subset of columns to return (default: all columns).
            limit: Number of rows to sample (1-20, default 5).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            safe_limit = max(1, min(int(limit), MAX_SAMPLE_ROWS))
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            cfg = adapter.config
            policy = AccessPolicy.from_config(cfg)
            policy.precheck_table_access(table, schema=schema, engine=cfg.engine)

            raw = await adapter.sample_rows(
                table=table,
                schema=schema,
                columns=columns or None,
                limit=safe_limit,
            )
            policy.check_table_access(raw.table, schema=raw.schema_name)

            formatted = format_query_rows(
                raw.columns,
                raw.rows,
                masked_patterns=cfg.masked_columns,
                max_cell_chars=cfg.max_cell_chars,
                max_payload_bytes=cfg.max_payload_bytes,
                pii_value_presets=cfg.pii_value_presets,
                custom_pii_value_patterns=cfg.custom_pii_value_patterns,
            )
            meta = build_truncation_meta(
                truncated_by_rows=False,
                truncated_by_payload=formatted.truncated_by_payload,
                returned_rows=len(formatted.rows),
                payload_bytes=formatted.payload_bytes,
                max_rows_applied=safe_limit,
                max_payload_bytes=cfg.max_payload_bytes,
            )
            audit_log(
                tool="sample_rows",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(formatted.rows),
                truncated=formatted.truncated_by_payload,
                truncation_reason=meta["truncation_reason"] if meta else None,
            )
            response: dict[str, Any] = {
                "connection_id": resolved_id,
                "schema": raw.schema_name,
                "table": raw.table,
                "sampling_method": raw.sampling_method,
                "columns": raw.columns,
                "rows": formatted.rows,
                "row_count": len(formatted.rows),
                "execution_time_ms": raw.execution_time_ms,
                "masked_columns_applied": formatted.masked_columns_applied,
            }
            notes = get_column_annotations(cfg.annotations, table=raw.table, schema=raw.schema_name)
            column_notes = {c: notes[c.lower()] for c in raw.columns if c.lower() in notes}
            if column_notes:
                response["column_annotations"] = column_notes
            if formatted.value_pii_redactions > 0:
                response["value_pii_redactions"] = formatted.value_pii_redactions
            if meta is not None:
                response["_meta"] = meta
            return strip_nulls(response)
        except AccessControlError as exc:
            audit_log(
                tool="sample_rows",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="sample_rows",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)
