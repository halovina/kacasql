"""Database overview MCP resource: db://{connection_id}/overview."""

from __future__ import annotations

import json

from mcp.server.mcpserver import MCPServer

from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import format_error_for_llm


def register_overview_resource(mcp: MCPServer, manager: ConnectionManager) -> None:
    """Register the `db://{connection_id}/overview` resource."""

    @mcp.resource("db://{connection_id}/overview")
    async def database_overview(connection_id: str) -> str:
        """Return database version, active extensions, server timezone, and non-system schemas."""
        try:
            adapter = await manager.get_adapter(connection_id)
            overview = await adapter.get_overview()
            return json.dumps(overview.model_dump(), indent=2, ensure_ascii=False)
        except Exception as exc:
            return json.dumps(format_error_for_llm(exc), indent=2, ensure_ascii=False)
