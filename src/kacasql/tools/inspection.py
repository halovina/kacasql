"""Inspection MCP tools: describe_table, get_table_relationships."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

from kacasql.core.access_control import AccessPolicy
from kacasql.core.annotations import annotate_table_payload
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import AccessControlError, format_error_for_llm
from kacasql.core.formatter import match_masked_column_pattern, strip_nulls
from kacasql.core.logging_utils import audit_log


def _precheck_table_access(
    policy: AccessPolicy,
    *,
    engine: str,
    table: str,
    schema: str,
) -> None:
    """Enforce table/schema access before hitting the DB (handling MySQL's default 'public' fallback)."""
    policy.precheck_table_access(table, schema=schema, engine=engine)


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
            policy = AccessPolicy.from_config(adapter.config)
            _precheck_table_access(policy, engine=adapter.config.engine, table=table, schema=schema)

            detail = await adapter.describe_table(table=table, schema=schema)
            policy.check_table_access(detail.table, schema=detail.schema_name)

            audit_log(
                tool="describe_table",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(detail.columns),
            )
            payload = detail.model_dump()
            masked_patterns = adapter.config.masked_columns
            for col in payload.get("columns", []):
                # v1.2: only surface enum labels for enum columns.
                if not col.get("enum_values"):
                    col.pop("enum_values", None)
                # v2.0: surface PII masking policy so the LLM knows masked cells are intentional.
                matched_pattern = match_masked_column_pattern(col["name"], masked_patterns)
                if matched_pattern is not None:
                    col["masked"] = True
                    col["mask_reason"] = f"PII column pattern '{matched_pattern}'"
            annotate_table_payload(
                payload,
                adapter.config.annotations,
                table=detail.table,
                schema=detail.schema_name,
            )
            payload["connection_id"] = resolved_id
            return strip_nulls(payload)
        except AccessControlError as exc:
            audit_log(
                tool="describe_table",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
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
            policy = AccessPolicy.from_config(adapter.config)
            _precheck_table_access(policy, engine=adapter.config.engine, table=table, schema=schema)

            raw_rel = await adapter.get_table_relationships(table=table, schema=schema)
            policy.check_table_access(raw_rel.table, schema=raw_rel.schema_name)
            rel = policy.filter_relationships(raw_rel)

            audit_log(
                tool="get_table_relationships",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(rel.outbound) + len(rel.inbound),
            )
            payload = rel.model_dump()
            payload["connection_id"] = resolved_id
            return strip_nulls(payload)
        except AccessControlError as exc:
            audit_log(
                tool="get_table_relationships",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="get_table_relationships",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)
