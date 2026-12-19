"""MCPServer assembly for KacaSQL."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from mcp.server.mcpserver import MCPServer

from kacasql.core.connection_manager import ConnectionManager
from kacasql.prompts.developer import register_developer_prompts
from kacasql.resources.overview import register_overview_resource
from kacasql.tools.analytics import register_analytics_tools
from kacasql.tools.discovery import register_discovery_tools
from kacasql.tools.inspection import register_inspection_tools
from kacasql.tools.query import register_query_tools
from kacasql.tools.sampling import register_sampling_tools
from kacasql.tools.schema import register_schema_tools


def create_server(manager: ConnectionManager) -> MCPServer:
    """Create and wire up the KacaSQL MCPServer with graceful pool shutdown."""

    @asynccontextmanager
    async def lifespan(_server: MCPServer) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await manager.close_all()

    mcp = MCPServer(
        name="KacaSQL",
        instructions=(
            "KacaSQL is a strict read-only, multi-connection database MCP server for backend developers. "
            "Always call `list_connections` first if you do not know the target `connection_id`. "
            "Use `describe_table`, `get_table_relationships`, and `search_schema` before writing complex SELECT queries. "
            "In large databases, call `get_schema_subgraph(target_tables=[...], depth=1)` to get compact DDL for the "
            "relevant tables and their FK neighbors (including business annotations), and `sample_rows` to see "
            "masked real data formats (JSON shapes, status codes, dates). Respect any `annotation` notes "
            "(e.g. deprecated tables, unit conventions). Use `explain_query` `advice` to fix slow queries."
        ),
        lifespan=lifespan,
    )

    enabled_toolsets = set(manager.enabled_toolsets)
    if "core" in enabled_toolsets:
        register_discovery_tools(mcp, manager)
        register_inspection_tools(mcp, manager)
        register_query_tools(mcp, manager)
        register_schema_tools(mcp, manager)
        register_sampling_tools(mcp, manager)
    if "analytics" in enabled_toolsets:
        register_analytics_tools(mcp, manager)
    register_overview_resource(mcp, manager)
    register_developer_prompts(mcp)

    return mcp
