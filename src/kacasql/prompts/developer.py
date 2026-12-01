"""Backend developer MCP prompt templates for KacaSQL."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer


def register_developer_prompts(mcp: MCPServer) -> None:
    """Register backend debugging & exploration prompt templates."""

    @mcp.prompt(name="debug-slow-query")
    def debug_slow_query(sql: str, connection_id: str = "") -> str:
        """Guided workflow to diagnose and optimize a slow SQL query."""
        conn_note = (
            f"Target connection_id: `{connection_id}`."
            if connection_id
            else "First call `list_connections` to confirm the target `connection_id`."
        )
        return (
            "You are helping a backend developer diagnose a slow SQL query using KacaSQL (strict read-only).\n"
            f"{conn_note}\n\n"
            "Follow these steps systematically:\n"
            "1. Identify all tables referenced in the SQL below and call `describe_table` on each to inspect existing indexes, constraints, and estimated row counts.\n"
            "2. Run `explain_query(sql=..., analyze=False)` first to inspect the planner's estimated plan safely. If the estimated cost looks reasonable, run `explain_query(sql=..., analyze=True, buffers=True)`.\n"
            "3. Pinpoint the primary bottleneck (e.g., `Seq Scan` on large tables, missing composite index, non-sargable predicate, expensive sort/hash spill, or N+1 join pattern).\n"
            "4. Provide concrete, copy-pasteable recommendations: an optimized SELECT query and/or suggested `CREATE INDEX CONCURRENTLY` DDL for the developer to review and apply via their migration tool.\n\n"
            f"SQL to diagnose:\n```sql\n{sql}\n```"
        )

    @mcp.prompt(name="explore-table-context")
    def explore_table_context(
        table: str,
        schema: str = "public",
        connection_id: str = "",
    ) -> str:
        """Guided workflow to understand a table's structure, relationships, and sample data."""
        conn_note = (
            f"Target connection_id: `{connection_id}`."
            if connection_id
            else "First call `list_connections` to confirm the target `connection_id`."
        )
        return (
            f"You are helping a backend developer understand the table `{schema}.{table}` using KacaSQL.\n"
            f"{conn_note}\n\n"
            "Follow these steps:\n"
            f"1. Call `describe_table(table='{table}', schema='{schema}')` to inspect columns, types, defaults, indexes, constraints, and comments.\n"
            f"2. Call `get_table_relationships(table='{table}', schema='{schema}')` to map both outbound and inbound foreign keys.\n"
            f"3. Call `get_table_sample(table='{table}', schema='{schema}', limit=5)` to observe real data formats (enums, JSONB structure, IDs; note PII columns are masked).\n"
            "4. Summarize: (a) what domain entity this table represents, (b) key columns & invariants, (c) how it joins to neighboring tables, and (d) any gotchas for backend/ORM queries."
        )
