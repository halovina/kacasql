"""Live PostgreSQL 16 + MySQL 8.4 v1.1 guardrail integration & multi-scenario stress tests.

Run with:
    docker compose -f docker/docker-compose.yml up -d --wait
    KACASQL_TEST_PG_DSN=postgresql://kacasql:kacasql_dev_password@127.0.0.1:5439/ecommerce \
    KACASQL_TEST_MYSQL_DSN=mysql://kacasql:kacasql_dev_password@127.0.0.1:3309/ecommerce \
        uv run --offline --no-sync pytest tests/integration/test_v1_1_stress_and_guardrails.py -v -s
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
import time
from pathlib import Path
from typing import Any

import pytest

from kacasql.core.audit import configure_audit_writer
from kacasql.core.config import KacaSQLConfig
from kacasql.core.connection_manager import ConnectionManager
from kacasql.server import create_server

TEST_PG_DSN = os.environ.get("KACASQL_TEST_PG_DSN")
TEST_MYSQL_DSN = os.environ.get("KACASQL_TEST_MYSQL_DSN")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (TEST_PG_DSN and TEST_MYSQL_DSN),
        reason="Set both KACASQL_TEST_PG_DSN and KACASQL_TEST_MYSQL_DSN to run multi-engine stress tests.",
    ),
]


def _build_multi_engine_config(
    audit_path: Path,
    *,
    audit_max_bytes: int = 10_485_760,
    pg_scan_threshold: int = 100_000,
    mysql_scan_threshold: int = 100_000,
    pg_block_scan: bool = False,
    mysql_block_scan: bool = False,
    pg_timeout_ms: int = 5000,
    mysql_timeout_ms: int = 5000,
    max_payload_bytes: int = 51_200,
) -> KacaSQLConfig:
    return KacaSQLConfig.model_validate(
        {
            "defaults": {
                "pool_min_size": 1,
                "pool_max_size": 4,
                "audit_log_path": str(audit_path),
                "audit_redact_sql_literals": True,
                "audit_max_bytes": audit_max_bytes,
                "guardrails": {
                    "max_rows": 100,
                    "max_cell_chars": 1000,
                    "max_payload_bytes": max_payload_bytes,
                    "pii_value_presets": ["credit_card", "jwt", "id_nik", "id_npwp", "email"],
                    "custom_pii_value_patterns": [
                        {"name": "kaca_key", "pattern": r"kaca_live_[A-Za-z0-9]{16,}"}
                    ],
                },
            },
            "connections": {
                "pg_prod": {
                    "engine": "postgres",
                    "dsn_env": "KACASQL_TEST_PG_DSN",
                    "environment": "prod",
                    "access_mode": "read_only",
                    "guardrails": {
                        "timeout_ms": pg_timeout_ms,
                        "block_full_table_scan": pg_block_scan,
                        "scan_row_threshold": pg_scan_threshold,
                        "allowed_schemas": ["public"],
                        "blocked_tables": ["order_items", "daily_*"],
                        "custom_pii_columns": ["*password*", "*token*", "nik"],
                    },
                },
                "mysql_prod": {
                    "engine": "mysql",
                    "dsn_env": "KACASQL_TEST_MYSQL_DSN",
                    "environment": "prod",
                    "access_mode": "read_only",
                    "guardrails": {
                        "timeout_ms": mysql_timeout_ms,
                        "block_full_table_scan": mysql_block_scan,
                        "scan_row_threshold": mysql_scan_threshold,
                        "allowed_schemas": ["ecommerce"],
                        "blocked_tables": ["order_items", "daily_*"],
                        "custom_pii_columns": ["*password*", "*token*", "nik"],
                    },
                },
            },
        }
    )


def _get_tool_fn(mcp: Any, name: str) -> Any:
    return mcp._tool_manager.get_tool(name).fn


@pytest.mark.asyncio
async def test_live_pg_and_mysql_v1_1_guardrails_end_to_end(tmp_path: Path) -> None:
    """Verify access control, value PII masking, payload byte cap, EXPLAIN-first guard, and timeout on live PG & MySQL."""
    audit_path = tmp_path / "live_guardrails_audit.jsonl"
    cfg = _build_multi_engine_config(
        audit_path,
        pg_scan_threshold=1,
        mysql_scan_threshold=1,
        pg_block_scan=True,
        mysql_block_scan=True,
        pg_timeout_ms=600,
        mysql_timeout_ms=1000,
        max_payload_bytes=2048,
    )
    configure_audit_writer(cfg.get_audit_config())
    manager = ConnectionManager(cfg)
    mcp = create_server(manager)

    list_schemas = _get_tool_fn(mcp, "list_schemas")
    list_tables = _get_tool_fn(mcp, "list_tables")
    search_schema = _get_tool_fn(mcp, "search_schema")
    describe_table = _get_tool_fn(mcp, "describe_table")
    get_relationships = _get_tool_fn(mcp, "get_table_relationships")
    get_sample = _get_tool_fn(mcp, "get_table_sample")
    execute_query = _get_tool_fn(mcp, "execute_read_query")
    explain_query = _get_tool_fn(mcp, "explain_query")

    try:
        # 1. Schema allowlist & table blocklist on BOTH engines
        pg_schemas = await list_schemas(connection_id="pg_prod")
        assert [s["name"] for s in pg_schemas["schemas"]] == ["public"]

        mysql_schemas = await list_schemas(connection_id="mysql_prod")
        assert [s["name"] for s in mysql_schemas["schemas"]] == ["ecommerce"]

        pg_tables = await list_tables(connection_id="pg_prod", schema="public")
        assert "order_items" not in {t["name"] for t in pg_tables["tables"]}
        assert "orders" in {t["name"] for t in pg_tables["tables"]}

        mysql_tables = await list_tables(connection_id="mysql_prod", schema="ecommerce")
        assert "order_items" not in {t["name"] for t in mysql_tables["tables"]}
        assert "orders" in {t["name"] for t in mysql_tables["tables"]}

        # search_schema hides disallowed schema `analytics` and blocked table `order_items`
        pg_search = await search_schema(query="tenant_id", connection_id="pg_prod")
        assert all(m["schema_name"] == "public" and m["table"] != "order_items" for m in pg_search["matches"])

        # get_table_relationships hides blocked inbound FK table `order_items`
        pg_rels = await get_relationships(table="orders", connection_id="pg_prod", schema="public")
        assert all(fk["from_table"] != "order_items" for fk in pg_rels["inbound"])

        # Direct describe_table on blocked table or disallowed schema is rejected
        blocked_pg = await describe_table(table="order_items", connection_id="pg_prod", schema="public")
        assert blocked_pg["error"] is True
        assert blocked_pg["error_type"] == "access_control_rejected"

        blocked_mysql = await describe_table(table="daily_metrics", connection_id="mysql_prod", schema="analytics")
        assert blocked_mysql["error"] is True
        assert blocked_mysql["error_type"] == "access_control_rejected"

        # SQL AST blocks blocked tables & disallowed schemas on both execute_read_query & explain_query
        for conn_id, sql in [
            ("pg_prod", "SELECT * FROM public.order_items LIMIT 1"),
            ("pg_prod", "SELECT * FROM analytics.daily_metrics LIMIT 1"),
            ("pg_prod", "WITH x AS (SELECT * FROM order_items) SELECT * FROM x"),
            ("mysql_prod", "SELECT * FROM ecommerce.order_items LIMIT 1"),
            ("mysql_prod", "SELECT * FROM analytics.daily_metrics LIMIT 1"),
        ]:
            res = await execute_query(sql=sql, connection_id=conn_id)
            assert res["error"] is True
            assert res["error_type"] == "access_control_rejected"

            exp_res = await explain_query(sql=sql, connection_id=conn_id)
            assert exp_res["error"] is True
            assert exp_res["error_type"] == "access_control_rejected"

        # 2. EXPLAIN-first Full Table Scan blocker on live PG & MySQL (threshold=1)
        pg_scan_blocked = await execute_query(
            sql="SELECT id, notes FROM public.orders WHERE notes LIKE '%urgent%'",
            connection_id="pg_prod",
        )
        assert pg_scan_blocked["error"] is True
        assert pg_scan_blocked["error_type"] == "plan_guard_rejected"
        assert pg_scan_blocked["offending_scans"][0]["table"] == "orders"

        mysql_scan_blocked = await execute_query(
            sql="SELECT id, notes FROM ecommerce.orders WHERE notes LIKE '%urgent%'",
            connection_id="mysql_prod",
        )
        assert mysql_scan_blocked["error"] is True
        assert mysql_scan_blocked["error_type"] == "plan_guard_rejected"
        assert mysql_scan_blocked["offending_scans"][0]["table"] == "orders"

        # 3. Value-level PII redaction + Column masking on live sample & query
        pg_sample = await get_sample(table="users", connection_id="pg_prod", schema="public", limit=5)
        assert pg_sample["row_count"] == 2
        assert {"password_hash", "api_token", "nik"}.issubset(set(pg_sample["masked_columns_applied"]))
        # Email value inside `email` column is also redacted by `email` value preset
        for row in pg_sample["rows"]:
            assert "[REDACTED:email]" in row["email"]
            assert row["password_hash"] == "***MASKED***"

        # 4. Payload byte truncation on live wide query (PG generate_series, no table scan)
        pg_wide = await execute_query(
            sql="SELECT g AS id, repeat('A', 400) AS blob_text FROM generate_series(1, 20) g",
            connection_id="pg_prod",
            max_rows=20,
        )
        assert pg_wide["truncated"] is True
        assert pg_wide["_meta"]["truncation_reason"] == "max_payload_bytes"
        assert pg_wide["_meta"]["payload_bytes"] <= 2048
        assert 1 <= pg_wide["row_count"] < 20

        # 5. Sub-second timeout_ms enforcement on live PG (600ms timeout vs pg_sleep(2))
        pg_timeout = await execute_query(sql="SELECT pg_sleep(2)", connection_id="pg_prod")
        assert pg_timeout["error"] is True
        assert pg_timeout["error_type"] == "query_timeout"
        assert "kacasql_dev_password" not in json.dumps(pg_timeout)

        # 6. Audit JSONL file exists, has 0600 permissions, and redacted literals
        assert audit_path.exists()
        if os.name == "posix":
            assert stat.S_IMODE(audit_path.stat().st_mode) == 0o600
        lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) >= 10
        for line in lines:
            rec = json.loads(line)
            assert "ts" in rec and "tool" in rec and "status" in rec
            if "sql_template" in rec:
                assert "%urgent%" not in rec["sql_template"]
    finally:
        configure_audit_writer(None)
        await manager.close_all()


@pytest.mark.asyncio
async def test_multi_scenario_concurrent_stress_pg_and_mysql(tmp_path: Path) -> None:
    """Stress test: 80+ concurrent mixed MCP calls across live PG & MySQL with attack vectors, timeouts, payload caps & audit rotation."""
    audit_path = tmp_path / "stress_audit.jsonl"
    # Small max_bytes (12 KB) to actively exercise thread-safe log rotation under concurrent load
    cfg = _build_multi_engine_config(
        audit_path,
        audit_max_bytes=12_288,
        pg_block_scan=False,
        mysql_block_scan=False,
        pg_timeout_ms=500,
        mysql_timeout_ms=1500,
        max_payload_bytes=4096,
    )
    configure_audit_writer(cfg.get_audit_config())
    manager = ConnectionManager(cfg)
    mcp = create_server(manager)

    execute_query = _get_tool_fn(mcp, "execute_read_query")
    explain_query = _get_tool_fn(mcp, "explain_query")
    describe_table = _get_tool_fn(mcp, "describe_table")
    list_tables = _get_tool_fn(mcp, "list_tables")
    get_sample = _get_tool_fn(mcp, "get_table_sample")

    async def _run_scenario(idx: int) -> tuple[str, dict[str, Any], float]:
        t0 = time.perf_counter()
        kind = idx % 8

        if kind == 0:
            # Valid PG analytical join + value PII literal check
            res = await execute_query(
                sql=(
                    "SELECT o.id, o.status, u.email, "
                    "'NIK 3201123456789012 key kaca_live_AbCdEfGhIjKlMnOpQrSt' AS note "
                    "FROM public.orders o JOIN public.users u ON o.user_id = u.id ORDER BY o.id"
                ),
                connection_id="pg_prod",
            )
            return "pg_valid_pii", res, (time.perf_counter() - t0) * 1000.0

        if kind == 1:
            # Valid MySQL analytical join
            res = await execute_query(
                sql=(
                    "SELECT o.id, o.status, u.email, "
                    "'NPWP 01.234.567.8-901.000 card 4111-2222-3333-4444' AS note "
                    "FROM ecommerce.orders o JOIN ecommerce.users u ON o.user_id = u.id ORDER BY o.id"
                ),
                connection_id="mysql_prod",
            )
            return "mysql_valid_pii", res, (time.perf_counter() - t0) * 1000.0

        if kind == 2:
            # Adversarial write / injection attempts (alternating PG & MySQL)
            if idx % 16 == 2:
                res = await execute_query(
                    sql="WITH d AS (DELETE FROM public.orders RETURNING id) SELECT * FROM d",
                    connection_id="pg_prod",
                )
            else:
                res = await execute_query(
                    sql="SELECT 1; DROP TABLE ecommerce.users",
                    connection_id="mysql_prod",
                )
            return "adversarial_write", res, (time.perf_counter() - t0) * 1000.0

        if kind == 3:
            # Access control bypass probes (blocked table / disallowed schema)
            if idx % 16 == 3:
                res = await execute_query(
                    sql="SELECT * FROM public.order_items LIMIT 5",
                    connection_id="pg_prod",
                )
            else:
                res = await describe_table(
                    table="daily_metrics",
                    connection_id="mysql_prod",
                    schema="analytics",
                )
            return "access_blocked", res, (time.perf_counter() - t0) * 1000.0

        if kind == 4:
            # Payload byte cap stress on PG (25 wide rows -> must truncate <= 4096 bytes)
            res = await execute_query(
                sql="SELECT g AS id, repeat('Z', 500) AS big_col FROM generate_series(1, 25) g",
                connection_id="pg_prod",
                max_rows=25,
            )
            return "pg_payload_cap", res, (time.perf_counter() - t0) * 1000.0

        if kind == 5:
            # EXPLAIN plan inspection under concurrency (alternating PG & MySQL)
            if idx % 16 == 5:
                res = await explain_query(
                    sql="SELECT * FROM public.orders WHERE tenant_id = 101",
                    connection_id="pg_prod",
                )
            else:
                res = await explain_query(
                    sql="SELECT * FROM ecommerce.orders WHERE tenant_id = 101",
                    connection_id="mysql_prod",
                )
            return "explain_ok", res, (time.perf_counter() - t0) * 1000.0

        if kind == 6:
            # Discovery + sample tools under concurrency
            if idx % 16 == 6:
                res = await list_tables(connection_id="pg_prod", schema="public")
            else:
                res = await get_sample(table="users", connection_id="mysql_prod", schema="ecommerce", limit=5)
            return "discovery_sample", res, (time.perf_counter() - t0) * 1000.0

        # kind == 7: Mix of deliberate PG timeout (only 2 workers to avoid huge test runtime) and fast MySQL query
        if idx < 16:
            res = await execute_query(sql="SELECT pg_sleep(1.2)", connection_id="pg_prod")
            return "pg_timeout", res, (time.perf_counter() - t0) * 1000.0
        res = await execute_query(
            sql="SELECT COUNT(*) AS cnt FROM ecommerce.orders",
            connection_id="mysql_prod",
        )
        return "mysql_fast_count", res, (time.perf_counter() - t0) * 1000.0

    try:
        t_start = time.perf_counter()
        results = await asyncio.gather(*(_run_scenario(i) for i in range(80)))
        total_ms = (time.perf_counter() - t_start) * 1000.0

        latencies: list[float] = []
        counts_by_kind: dict[str, int] = {}

        for kind, res, elapsed_ms in results:
            latencies.append(elapsed_ms)
            counts_by_kind[kind] = counts_by_kind.get(kind, 0) + 1
            serialized = json.dumps(res)
            # Zero credential leakage across every single response
            assert "kacasql_dev_password" not in serialized

            if kind == "pg_valid_pii":
                assert "error" not in res
                assert res["row_count"] >= 1
                assert "[REDACTED:id_nik]" in res["rows"][0]["note"]
                assert "[REDACTED:kaca_key]" in res["rows"][0]["note"]
                assert "3201123456789012" not in serialized
            elif kind == "mysql_valid_pii":
                assert "error" not in res
                assert res["row_count"] >= 1
                assert "[REDACTED:id_npwp]" in res["rows"][0]["note"]
                assert "[REDACTED:credit_card]" in res["rows"][0]["note"]
                assert "4111-2222-3333-4444" not in serialized
            elif kind == "adversarial_write":
                assert res["error"] is True
                assert res["error_type"] == "sql_guard_rejected"
            elif kind == "access_blocked":
                assert res["error"] is True
                assert res["error_type"] == "access_control_rejected"
            elif kind == "pg_payload_cap":
                assert "error" not in res
                assert res["truncated"] is True
                assert res["_meta"]["truncation_reason"] == "max_payload_bytes"
                assert res["_meta"]["payload_bytes"] <= 4096
            elif kind == "explain_ok":
                assert "error" not in res
                assert res["plan"] is not None
            elif kind == "discovery_sample":
                assert "error" not in res
            elif kind == "pg_timeout":
                assert res["error"] is True
                assert res["error_type"] == "query_timeout"
            elif kind == "mysql_fast_count":
                assert "error" not in res
                assert res["rows"][0]["cnt"] >= 1

        # Verify audit JSONL integrity across current + rotated (.1) files
        total_audit_records = 0
        for candidate in (audit_path, Path(f"{audit_path}.1")):
            if candidate.exists():
                for line in candidate.read_text(encoding="utf-8").strip().splitlines():
                    rec = json.loads(line)
                    assert "ts" in rec and "tool" in rec
                    assert "3201123456789012" not in line
                    assert "4111-2222-3333-4444" not in line
                    total_audit_records += 1
        assert total_audit_records > 0

        latencies.sort()
        p50 = latencies[int(len(latencies) * 0.50)]
        p95 = latencies[int(len(latencies) * 0.95)]
        p99 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.99))]
        print(
            f"\n[STRESS MIXED 80 CALLS] total={total_ms:.1f}ms | "
            f"p50={p50:.1f}ms p95={p95:.1f}ms p99={p99:.1f}ms | "
            f"audit_records={total_audit_records} | breakdown={counts_by_kind}"
        )
    finally:
        configure_audit_writer(None)
        await manager.close_all()


@pytest.mark.asyncio
async def test_burst_100_concurrent_queries_pool_saturation(tmp_path: Path) -> None:
    """Burst test: 100 concurrent queries (50 PG + 50 MySQL) over pool_max_size=4 with zero pool errors."""
    audit_path = tmp_path / "burst_audit.jsonl"
    cfg = _build_multi_engine_config(audit_path, pg_block_scan=False, mysql_block_scan=False)
    configure_audit_writer(cfg.get_audit_config())
    manager = ConnectionManager(cfg)
    mcp = create_server(manager)
    execute_query = _get_tool_fn(mcp, "execute_read_query")

    async def _one(i: int) -> tuple[str, float, dict[str, Any]]:
        t0 = time.perf_counter()
        if i % 2 == 0:
            res = await execute_query(
                sql="SELECT id, status, total_amount FROM public.orders ORDER BY id LIMIT 5",
                connection_id="pg_prod",
            )
            return "pg", (time.perf_counter() - t0) * 1000.0, res
        res = await execute_query(
            sql="SELECT id, status, total_amount FROM ecommerce.orders ORDER BY id LIMIT 5",
            connection_id="mysql_prod",
        )
        return "mysql", (time.perf_counter() - t0) * 1000.0, res

    try:
        t_start = time.perf_counter()
        outcomes = await asyncio.gather(*(_one(i) for i in range(100)))
        total_ms = (time.perf_counter() - t_start) * 1000.0

        pg_lat = sorted(lat for eng, lat, _ in outcomes if eng == "pg")
        my_lat = sorted(lat for eng, lat, _ in outcomes if eng == "mysql")
        for _, _, res in outcomes:
            assert "error" not in res
            assert res["row_count"] >= 1

        print(
            f"\n[BURST 100 QUERIES (50 PG + 50 MySQL, pool_max=4)] total={total_ms:.1f}ms "
            f"({100.0 / (total_ms / 1000.0):.1f} qps) | "
            f"PG p50={pg_lat[25]:.1f}ms p95={pg_lat[47]:.1f}ms | "
            f"MySQL p50={my_lat[25]:.1f}ms p95={my_lat[47]:.1f}ms"
        )
    finally:
        configure_audit_writer(None)
        await manager.close_all()
