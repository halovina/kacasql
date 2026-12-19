"""Unit tests verifying FastMCP server wiring and primitive registration."""

from __future__ import annotations

from pathlib import Path

import pytest

from kacasql.core.config import load_config
from kacasql.core.connection_manager import ConnectionManager
from kacasql.server import create_server


@pytest.mark.asyncio
async def test_server_registers_all_v1_primitives(tmp_path: Path) -> None:
    cfg_file = tmp_path / "connections.yaml"
    cfg_file.write_text(
        """
connections:
  local_pg:
    engine: postgres
    dsn_env: LOCAL_PG_DSN
    description: "Test local PG"
""",
        encoding="utf-8",
    )
    manager = ConnectionManager(load_config(cfg_file))
    mcp = create_server(manager)

    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    expected_tools = {
        "list_connections",
        "check_connections",
        "list_schemas",
        "list_tables",
        "search_schema",
        "describe_table",
        "get_table_relationships",
        "execute_read_query",
        "explain_query",
        # v1.2 AI context engineering tools (get_table_sample consolidated into sample_rows in v2.0)
        "get_schema_subgraph",
        "sample_rows",
    }
    assert expected_tools == tool_names

    templates = await mcp.list_resource_templates()
    template_uris = {str(r.uri_template) for r in templates}
    assert "db://{connection_id}/overview" in template_uris

    prompts = await mcp.list_prompts()
    prompt_names = {p.name for p in prompts}
    assert {"debug-slow-query", "explore-table-context"} == prompt_names
