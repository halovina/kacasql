"""Smart schema discovery MCP tool (v1.2): get_schema_subgraph."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

from kacasql.core.access_control import AccessPolicy
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import AccessControlError, KacaSQLError, format_error_for_llm
from kacasql.core.logging_utils import audit_log
from kacasql.core.schema_graph import (
    DEFAULT_MAX_TABLES,
    MAX_TARGET_TABLES,
    build_schema_subgraph,
    parse_table_ref,
    serialize_subgraph,
)


def register_schema_tools(mcp: MCPServer, manager: ConnectionManager) -> None:
    """Register FK-subgraph schema discovery tools on the MCP server."""

    @mcp.tool()
    async def get_schema_subgraph(
        target_tables: list[str],
        connection_id: str | None = None,
        depth: int = 1,
        schema: str = "public",
        max_tables: int = DEFAULT_MAX_TABLES,
    ) -> dict[str, Any]:
        """Return compact DDL-like summaries for target tables plus their FK neighbors (up to `depth` hops).

        Prefer this over many `describe_table` calls in large databases: it traverses outbound and
        inbound foreign keys and returns column types, PKs, FKs, indexes, enum values, comments, and
        semantic annotations (business data dictionary) for just the relevant subgraph.

        Args:
            target_tables: 1-10 starting tables, as 'table' or 'schema.table'.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            depth: FK hops to traverse from the targets (0-2, default 1).
            schema: Default schema for unqualified target tables (default 'public').
            max_tables: Maximum tables in the subgraph (1-50, default 25).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            refs = [t for t in (target_tables or []) if isinstance(t, str) and t.strip()]
            if not refs:
                raise KacaSQLError(
                    "`target_tables` must contain at least one table name.",
                    hint="Pass e.g. target_tables=['orders'] or ['public.orders', 'public.users'].",
                )
            if len(refs) > MAX_TARGET_TABLES:
                raise KacaSQLError(
                    f"Too many target tables ({len(refs)}); maximum is {MAX_TARGET_TABLES}.",
                    hint="Start from the few tables central to your question and rely on `depth` to pull in neighbors.",
                )

            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            policy = AccessPolicy.from_config(adapter.config)
            targets = list(dict.fromkeys(parse_table_ref(r, schema) for r in refs))

            result = await build_schema_subgraph(
                adapter,
                policy,
                targets=targets,
                depth=depth,
                max_tables=max_tables,
            )
            payload = serialize_subgraph(
                result,
                policy=policy,
                annotations=adapter.config.annotations,
                max_payload_bytes=adapter.config.max_payload_bytes,
            )
            meta = payload.get("_meta")
            audit_log(
                tool="get_schema_subgraph",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=payload["table_count"],
                truncated=bool(meta),
                truncation_reason=meta["truncation_reason"] if meta else None,
            )
            return {
                "connection_id": resolved_id,
                "depth": max(0, min(int(depth), 2)),
                **payload,
            }
        except AccessControlError as exc:
            audit_log(
                tool="get_schema_subgraph",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="get_schema_subgraph",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)
