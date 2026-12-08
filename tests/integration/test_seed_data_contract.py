"""Live seed-data contract & feature tests driven by the extended Docker fixtures (docker/README.md).

Every check goes through the real MCP protocol (`mcp.Client` in-process) against the seeded
PostgreSQL 16 and MySQL 8.4 containers, so a seed change that silently weakens a guardrail test
(e.g. the volume table shrinking below `scan_row_threshold`) fails loudly here.

Run with:
    docker compose -f docker/docker-compose.yml up -d --wait
    KACASQL_TEST_PG_DSN=postgresql://kacasql:kacasql_dev_password@127.0.0.1:5439/ecommerce \
    KACASQL_TEST_MYSQL_DSN=mysql://kacasql:kacasql_dev_password@127.0.0.1:3309/ecommerce \
        uv run pytest tests/integration/test_seed_data_contract.py -v
"""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Awaitable, Callable

import pytest
from mcp import Client

from kacasql.core.config import KacaSQLConfig
from kacasql.core.connection_manager import ConnectionManager
from kacasql.server import create_server

TEST_PG_DSN = os.environ.get("KACASQL_TEST_PG_DSN")
TEST_MYSQL_DSN = os.environ.get("KACASQL_TEST_MYSQL_DSN")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (TEST_PG_DSN and TEST_MYSQL_DSN),
        reason="Set both KACASQL_TEST_PG_DSN and KACASQL_TEST_MYSQL_DSN to run seed-data contract tests.",
    ),
]

ENGINES = ["pg", "my"]
SCHEMA = {"pg": "public", "my": "ecommerce"}
ALICE = "11111111-1111-1111-1111-111111111111"

# Raw PII values seeded into support_tickets (free text + JSON); none may ever be returned.
RAW_PII_VALUES = (
    "4111 1111 1111 1111",
    "3273010101900001",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJidWRpIn0.c2lnbmF0dXJlX3ZhbHVl",
    "01.234.567.8-901.000",
    "alice.alt@example.com",
    "finance@example.com",
    "kaca_live_ABCDEFGHIJKLMNOPQRSTUVWX12",
)

Call = Callable[..., Awaitable[dict[str, Any]]]


def _conn(engine: str, dsn_env: str, **extra: Any) -> dict[str, Any]:
    return {"engine": engine, "dsn_env": dsn_env, **extra}


@asynccontextmanager
async def mcp_session(**per_engine: Any) -> AsyncIterator[Call]:
    """Open an MCP client session with `pg` and `my` connections sharing the given overrides."""
    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "pg": _conn("postgres", "KACASQL_TEST_PG_DSN", **per_engine),
                "my": _conn("mysql", "KACASQL_TEST_MYSQL_DSN", **per_engine),
            }
        }
    )
    manager = ConnectionManager(cfg)
    async with Client(create_server(manager), mode="legacy") as client:

        async def call(tool: str, **args: Any) -> dict[str, Any]:
            result = await client.call_tool(tool, args)
            assert not result.is_error, result.content
            assert isinstance(result.structured_content, dict)
            return result.structured_content

        yield call


async def _scalar(call: Call, conn: str, sql: str) -> Any:
    res = await call("execute_read_query", sql=sql, connection_id=conn)
    assert "error" not in res, res
    return next(iter(res["rows"][0].values()))


# ---------------------------------------------------------------------------
# 1. Data contract: exact, deterministic row counts & distributions
# ---------------------------------------------------------------------------

EXPECTED_COUNTS = {
    "users": 2,
    "products": 2,
    "orders": 2,
    "order_items": 3,
    "user_events": 200_000,
    "support_tickets": 5,
    "billing_tokens": 2,
    "audit_logs": 3,
    "shipments": 2,
    "product_reviews": 4,
}


@pytest.mark.parametrize("conn", ENGINES)
async def test_seed_row_counts_are_exact(conn: str) -> None:
    async with mcp_session() as call:
        for table, expected in EXPECTED_COUNTS.items():
            count = await _scalar(call, conn, f"SELECT COUNT(*) AS n FROM {SCHEMA[conn]}.{table}")
            assert int(count) == expected, (conn, table)

        dist = await call(
            "execute_read_query",
            sql="SELECT event_type, COUNT(*) AS n FROM user_events GROUP BY event_type ORDER BY event_type",
            connection_id=conn,
        )
        assert {r["event_type"]: int(r["n"]) for r in dist["rows"]} == {
            "add_to_cart": 40_000,
            "checkout": 40_000,
            "login": 40_000,
            "page_view": 40_000,
            "search": 40_000,
        }


async def test_pg_analytics_matview_and_partitioned_table() -> None:
    async with mcp_session() as call:
        tables = await call("list_tables", connection_id="pg", schema="analytics")
        kinds = {t["name"]: t["table_type"] for t in tables["tables"]}
        assert kinds["user_event_daily"] == "materialized_view"
        assert kinds["page_views"] == "table"  # partitioned parent (relkind 'p')
        assert {"page_views_2026_01", "page_views_2026_02"} <= set(kinds)

        assert int(await _scalar(call, "pg", "SELECT SUM(event_count) AS n FROM analytics.user_event_daily")) == 200_000
        assert int(await _scalar(call, "pg", "SELECT COUNT(*) AS n FROM analytics.page_views")) == 200

        detail = await call("describe_table", connection_id="pg", schema="analytics", table="page_views")
        assert detail["table_type"] == "table"
        assert {c["name"] for c in detail["columns"]} == {"id", "path", "viewed_at"}


@pytest.mark.parametrize("conn", ENGINES)
async def test_planner_statistics_reflect_seeded_volume(conn: str) -> None:
    async with mcp_session() as call:
        tables = await call("list_tables", connection_id=conn, schema=SCHEMA[conn])
        estimated = {t["name"]: t["estimated_rows"] for t in tables["tables"]}
        # ANALYZE ran at the end of the seed: estimates must clear the default scan threshold.
        assert estimated["user_events"] >= 100_000, estimated["user_events"]


@pytest.mark.parametrize("conn", ENGINES)
async def test_utf8_comments_and_enums_survive_seeding(conn: str) -> None:
    async with mcp_session() as call:
        users = await call("describe_table", connection_id=conn, table="users")
        comments = {c["name"]: c["comment"] for c in users["columns"]}
        assert comments["password_hash"] == "Bcrypt hash — must be masked by KacaSQL"

        tickets = await call("describe_table", connection_id=conn, table="support_tickets")
        priority = next(c for c in tickets["columns"] if c["name"] == "priority")
        assert priority["enum_values"] == ["LOW", "MEDIUM", "HIGH", "URGENT"]


# ---------------------------------------------------------------------------
# 2. Sampling: TABLESAMPLE on large PostgreSQL tables
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("conn", "method"), [("pg", "tablesample_system"), ("my", "limit")])
async def test_sample_rows_uses_fast_sampling_on_volume_table(conn: str, method: str) -> None:
    async with mcp_session() as call:
        res = await call(
            "sample_rows",
            connection_id=conn,
            table="user_events",
            columns=["event_type", "payload"],
            limit=5,
        )
        assert res["sampling_method"] == method
        assert res["row_count"] == 5
        assert res["columns"] == ["event_type", "payload"]
        assert {r["event_type"] for r in res["rows"]} <= {
            "page_view", "add_to_cart", "checkout", "search", "login",
        }


# ---------------------------------------------------------------------------
# 3. EXPLAIN-first guard & index advisor with the DEFAULT threshold (100k)
# ---------------------------------------------------------------------------

UNINDEXED_FILTER = "SELECT id FROM user_events WHERE event_type = 'checkout'"
# Non-selective filter (~160k of 200k rows match): estimated output rows exceed the threshold on both engines.
NON_SELECTIVE_SCAN = "SELECT id FROM user_events WHERE event_type <> 'checkout'"


@pytest.mark.parametrize("conn", ENGINES)
async def test_prod_plan_guard_blocks_unindexed_scan_on_volume_table(conn: str) -> None:
    async with mcp_session(environment="prod") as call:
        blocked = await call("execute_read_query", connection_id=conn, sql=NON_SELECTIVE_SCAN)
        assert blocked["error_type"] == "plan_guard_rejected", blocked
        scan = blocked["offending_scans"][0]
        assert scan["table"] == "user_events"
        assert scan["estimated_rows"] >= 100_000

        # Small core tables never trip the guard.
        ok = await call("execute_read_query", connection_id=conn, sql="SELECT id FROM orders WHERE tenant_id = 101")
        assert ok.get("error") is not True, ok


@pytest.mark.parametrize("conn", ENGINES)
async def test_prod_plan_guard_blocks_selective_filter_full_scan(conn: str) -> None:
    """A selective filter still READS the whole 200k-row table and must be blocked on both engines.

    PostgreSQL's `Plan Rows` (~40k) is the post-filter estimate; the guard compares the table's
    catalog row estimate (reltuples) instead. MySQL reports `rows_examined_per_scan` directly.
    """
    async with mcp_session(environment="prod") as call:
        blocked = await call("execute_read_query", connection_id=conn, sql=UNINDEXED_FILTER)
        assert blocked.get("error_type") == "plan_guard_rejected", blocked
        scan = blocked["offending_scans"][0]
        assert scan["table"] == "user_events"
        assert scan["estimated_rows"] >= 150_000
        if conn == "pg":
            assert scan["estimated_output_rows"] < 100_000  # the part the v1.1 guard used to compare


async def test_pg_catalog_row_estimates_respect_search_path_and_schemas() -> None:
    from kacasql.adapters.postgres import PostgresAdapter

    cfg = KacaSQLConfig.model_validate(
        {"connections": {"pg": _conn("postgres", "KACASQL_TEST_PG_DSN")}}
    ).get_effective_connection("pg")
    adapter = PostgresAdapter(cfg)
    try:
        visible = await adapter.get_relation_row_estimates(["user_events", "orders", "page_views_2026_01"])
        assert visible["user_events"] == 200_000  # exact after ANALYZE
        assert visible["orders"] == 2
        assert "page_views_2026_01" not in visible  # analytics is not on the search path

        qualified = await adapter.get_relation_row_estimates(["page_views_2026_01"], schemas=["analytics"])
        assert qualified["page_views_2026_01"] > 0
        assert await adapter.get_relation_row_estimates([]) == {}
    finally:
        await adapter.close()


async def test_pg_plan_guard_allows_indexed_and_limit_only_access() -> None:
    async with mcp_session(environment="prod") as call:
        indexed = await call(
            "execute_read_query",
            connection_id="pg",
            sql=(
                f"SELECT id, event_type FROM user_events WHERE user_id = '{ALICE}' "
                "AND occurred_at < '2026-01-01 01:00:00+00'"
            ),
        )
        assert indexed.get("error") is not True, indexed
        assert indexed["row_count"] == 29  # minutes 1..59, even ones (2..58) belong to alice

        peek = await call("execute_read_query", connection_id="pg", sql="SELECT * FROM user_events LIMIT 5")
        assert peek.get("error") is not True, peek  # limit-aware exception
        assert peek["row_count"] == 5


async def test_pg_plan_guard_filtered_limit_uses_selectivity() -> None:
    """v1.2: `WHERE <unindexed> LIMIT n` is allowed when ~n / selectivity rows are read (< threshold)."""
    async with mcp_session(environment="prod") as call:
        # event_type = 'checkout' matches 1 in 5 rows -> ~25 rows read for LIMIT 5.
        peek = await call(
            "execute_read_query", connection_id="pg",
            sql="SELECT id, event_type FROM user_events WHERE event_type = 'checkout' LIMIT 5",
        )
        assert peek.get("error") is not True, peek
        assert peek["row_count"] == 5
        assert {r["event_type"] for r in peek["rows"]} == {"checkout"}

        # Value the planner expects to be (near) absent: the whole table would be read.
        rare = await call(
            "execute_read_query", connection_id="pg",
            sql="SELECT id FROM user_events WHERE event_type = 'refund' LIMIT 5",
        )
        assert rare.get("error_type") == "plan_guard_rejected", rare

        # A LIMIT large enough to read ~150k rows (30k / 0.2) is still a full scan.
        large = await call(
            "execute_read_query", connection_id="pg",
            sql="SELECT id FROM user_events WHERE event_type = 'checkout' LIMIT 30000",
        )
        assert large.get("error_type") == "plan_guard_rejected", large

        # ORDER BY between LIMIT and the scan forces a full read: never exempt.
        ordered = await call(
            "execute_read_query", connection_id="pg",
            sql="SELECT id FROM user_events WHERE event_type = 'checkout' ORDER BY id DESC LIMIT 5",
        )
        if ordered.get("error") is True:  # PK index scan backward is also a valid plan
            assert ordered["error_type"] == "plan_guard_rejected", ordered


@pytest.mark.parametrize("conn", ENGINES)
async def test_plan_guard_warn_mode_returns_rows_with_warning(conn: str) -> None:
    async with mcp_session(environment="prod", guardrails={"full_scan_guard_mode": "warn"}) as call:
        res = await call("execute_read_query", connection_id=conn, sql=UNINDEXED_FILTER, max_rows=10)
        assert res.get("error") is not True, res
        assert res["row_count"] == 10
        warning = res["plan_guard_warning"]
        assert warning["offending_scans"][0]["table"] == "user_events"
        assert warning["offending_scans"][0]["estimated_rows"] >= 150_000

        clean = await call(
            "execute_read_query", connection_id=conn, sql="SELECT id FROM orders WHERE tenant_id = 101"
        )
        assert "plan_guard_warning" not in clean


@pytest.mark.parametrize("conn", ENGINES)
async def test_index_advisor_flags_missing_index_on_volume_table(conn: str) -> None:
    async with mcp_session() as call:
        res = await call("explain_query", connection_id=conn, sql=UNINDEXED_FILTER)
        missing = [a for a in res["advice"] if a["category"] == "missing_index"]
        assert len(missing) == 1, res["advice"]
        assert missing[0]["severity"] == "high"
        assert missing[0]["table"] == f"{SCHEMA[conn]}.user_events"
        assert f"ON {SCHEMA[conn]}.user_events (event_type)" in missing[0]["suggestion"]

        indexed = await call(
            "explain_query",
            connection_id=conn,
            sql=f"SELECT id FROM user_events WHERE user_id = '{ALICE}' AND occurred_at < '2026-01-01 01:00:00'",
        )
        assert not [a for a in indexed["advice"] if a["category"] == "missing_index"], indexed["advice"]


# ---------------------------------------------------------------------------
# 4. Value-level PII redaction on free text / JSON
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("conn", ENGINES)
async def test_value_level_pii_is_redacted_from_free_text_and_json(conn: str) -> None:
    async with mcp_session(
        guardrails={
            "pii_value_presets": ["credit_card", "jwt", "id_nik", "id_npwp", "email"],
            "custom_pii_value_patterns": [{"name": "internal_api_key", "pattern": "kaca_live_[A-Za-z0-9]{24,}"}],
        }
    ) as call:
        res = await call(
            "execute_read_query",
            connection_id=conn,
            sql="SELECT id, body, metadata FROM support_tickets ORDER BY id",
        )
        dumped = json.dumps(res)
        for raw in RAW_PII_VALUES:
            assert raw not in dumped, (conn, raw)
        # card + NIK + email(json) | jwt + npwp(json) | npwp + email | none | custom key
        assert res["value_pii_redactions"] == 8
        bodies = [r["body"] for r in res["rows"]]
        assert bodies[0] == "Please refund to card [REDACTED:credit_card]. My NIK is [REDACTED:id_nik]."
        assert bodies[3] == "No personal data here, just asking about delivery time."
        assert "[REDACTED:internal_api_key]" in bodies[4]


# ---------------------------------------------------------------------------
# 5. Access control over sensitive tables & FK subgraph traversal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("conn", ENGINES)
async def test_blocked_sensitive_tables_are_invisible_everywhere(conn: str) -> None:
    async with mcp_session(guardrails={"blocked_tables": ["billing_tokens", "audit_*"]}) as call:
        tables = await call("list_tables", connection_id=conn, schema=SCHEMA[conn])
        names = {t["name"] for t in tables["tables"]}
        assert "billing_tokens" not in names and "audit_logs" not in names
        assert {"user_events", "support_tickets", "shipments", "product_reviews"} <= names

        for tool, args in (
            ("describe_table", {"table": "billing_tokens"}),
            ("sample_rows", {"table": "audit_logs"}),
            ("execute_read_query", {"sql": "SELECT u.email FROM users u JOIN billing_tokens b ON b.user_id = u.id"}),
            ("get_schema_subgraph", {"target_tables": ["audit_logs"]}),
        ):
            res = await call(tool, connection_id=conn, **args)
            assert res["error_type"] == "access_control_rejected", (tool, res)

        rel = await call("get_table_relationships", connection_id=conn, table="users")
        assert "billing_tokens" not in {fk["from_table"] for fk in rel["inbound"]}

        sub = await call("get_schema_subgraph", connection_id=conn, target_tables=["users"], depth=1)
        assert "billing_tokens" not in json.dumps(sub)


@pytest.mark.parametrize("conn", ENGINES)
async def test_schema_subgraph_depth_two_from_shipments(conn: str) -> None:
    async with mcp_session() as call:
        res = await call("get_schema_subgraph", connection_id=conn, target_tables=["shipments"], depth=2)
        depths = {t["table"]: t["depth"] for t in res["tables"]}
        assert depths["shipments"] == 0
        assert depths["orders"] == 1
        assert {"users", "order_items", "support_tickets"} <= {t for t, d in depths.items() if d == 2}
        assert "product_reviews" not in depths  # 3 hops away
        schema = SCHEMA[conn]
        assert f"{schema}.shipments.order_id -> {schema}.orders.id" in res["relationships"]
        assert f"{schema}.orders.user_id -> {schema}.users.id" in res["relationships"]
