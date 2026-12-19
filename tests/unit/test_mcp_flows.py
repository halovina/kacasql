"""End-to-end MCP protocol flow tests for every KacaSQL primitive (no database required).

Every test talks to the real `MCPServer` through the official in-process `mcp.Client`
(initialize handshake + JSON-RPC tool/resource/prompt calls), backed by a recording fake
`BaseDatabaseAdapter`. This verifies the full request path an MCP client (Claude Desktop,
Cursor, Antigravity IDE) exercises:

    client -> MCP tool schema validation -> connection resolution -> access control
           -> SQL AST guard -> EXPLAIN-first guard -> adapter -> PII masking / caps
           -> structured LLM-friendly response + audit trail

and the non-negotiable rules from AGENTS.md: strict read-only (unsafe SQL never reaches the
adapter), no stdout pollution, no credential leakage, explicit `connection_id`.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any, AsyncIterator

import pytest
from mcp import Client

from kacasql.adapters.base import (
    BaseDatabaseAdapter,
    ColumnInfo,
    DatabaseOverview,
    ExplainResult,
    ForeignKeyInfo,
    IndexInfo,
    InboundForeignKeyInfo,
    RawQueryResult,
    RelationshipInfo,
    SchemaInfo,
    SchemaSearchMatch,
    TableDetail,
    TableInfo,
)
from kacasql.core.audit import configure_audit_writer
from kacasql.core.config import AuditConfig, KacaSQLConfig
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import DatabaseExecutionError, QueryTimeoutError
from kacasql.core.logging_utils import configure_logging
from kacasql.server import create_server

SECRET_DSN = "postgresql://admin_user:S3cr3t-P4ss@db-primary.internal.example:5432/app"
SECRET_FRAGMENTS = ("S3cr3t-P4ss", "admin_user", "db-primary.internal.example")

ALL_TOOLS = {
    "list_connections",
    "check_connections",
    "list_schemas",
    "list_tables",
    "search_schema",
    "describe_table",
    "get_table_relationships",
    "execute_read_query",
    "explain_query",
    "get_schema_subgraph",
    "sample_rows",
}

# Minimal valid arguments for every database-backed tool (everything except list_connections / check_connections).
DB_TOOL_ARGS: dict[str, dict[str, Any]] = {
    "list_schemas": {},
    "list_tables": {},
    "search_schema": {"query": "order"},
    "describe_table": {"table": "orders"},
    "get_table_relationships": {"table": "orders"},
    "execute_read_query": {"sql": "SELECT id FROM orders WHERE id = 1"},
    "explain_query": {"sql": "SELECT id FROM orders WHERE id = 1"},
    "get_schema_subgraph": {"target_tables": ["orders"]},
    "sample_rows": {"table": "orders"},
}

UNSAFE_SQL = [
    "INSERT INTO orders (id) VALUES (1)",
    "UPDATE orders SET status = 'PAID'",
    "DELETE FROM orders",
    "DROP TABLE orders",
    "TRUNCATE orders",
    "CREATE TABLE x (id int)",
    "ALTER TABLE orders ADD COLUMN x int",
    "SELECT 1; DELETE FROM orders",
    "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
    "COPY orders TO '/tmp/orders.csv'",
    "SELECT * INTO orders_copy FROM orders",
    "SELECT * FROM orders FOR UPDATE",
    "SELECT pg_read_file('/etc/passwd')",
    "GRANT ALL ON orders TO public",
]


# ---------------------------------------------------------------------------
# Recording fake adapter
# ---------------------------------------------------------------------------


def _orders_detail(schema: str = "public") -> TableDetail:
    return TableDetail(
        schema_name=schema,
        table="orders",
        table_type="table",
        estimated_rows=500_000,
        columns=[
            ColumnInfo(name="id", data_type="integer", is_nullable=False, is_primary_key=True),
            ColumnInfo(name="user_id", data_type="integer", is_nullable=False),
            ColumnInfo(name="token_id", data_type="integer", is_nullable=True),
            ColumnInfo(
                name="status",
                data_type="order_status",
                is_nullable=False,
                enum_values=["PENDING", "PAID"],
            ),
            ColumnInfo(name="amount_cents", data_type="bigint", is_nullable=False),
        ],
        indexes=[IndexInfo(name="orders_pkey", is_unique=True, is_primary=True, columns=["id"], definition="pk")],
        foreign_keys=[
            ForeignKeyInfo(constraint_name="fk_u", column="user_id", ref_schema=schema, ref_table="users", ref_column="id"),
            ForeignKeyInfo(
                constraint_name="fk_t", column="token_id", ref_schema=schema, ref_table="billing_tokens", ref_column="id"
            ),
        ],
    )


def _users_detail(schema: str = "public") -> TableDetail:
    return TableDetail(
        schema_name=schema,
        table="users",
        table_type="table",
        estimated_rows=10_000,
        columns=[
            ColumnInfo(name="id", data_type="integer", is_nullable=False, is_primary_key=True),
            ColumnInfo(name="email", data_type="text", is_nullable=False),
        ],
        indexes=[IndexInfo(name="users_pkey", is_unique=True, is_primary=True, columns=["id"], definition="pk")],
    )


class RecordingAdapter(BaseDatabaseAdapter):
    """In-memory adapter that records every call so tests can assert guard ordering."""

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.closed = False
        self.explain_plan: Any = [{"Plan": {"Node Type": "Index Scan", "Relation Name": "orders", "Plan Rows": 1}}]
        self.query_result = RawQueryResult(
            columns=["id", "password_hash", "notes"],
            rows=[[1, "bcrypt$hash", "contact budi@example.com"]],
            truncated=False,
            execution_time_ms=1.5,
        )
        self.raise_on: dict[str, Exception] = {}
        self.relation_rows: dict[str, int] = {}

    @property
    def dialect(self) -> str:
        return "mysql" if self.config.engine == "mysql" else "postgres"

    def _record(self, name: str, **kwargs: Any) -> None:
        self.calls.append((name, kwargs))
        if name in self.raise_on:
            raise self.raise_on[name]

    def called(self, name: str) -> list[dict[str, Any]]:
        return [kw for n, kw in self.calls if n == name]

    async def close(self) -> None:
        self.closed = True

    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        self._record("list_schemas", include_system=include_system)
        return [SchemaInfo(name="public", table_count=3), SchemaInfo(name="private", table_count=1)]

    async def list_tables(self, *, schema: str = "public", include_views: bool = True) -> list[TableInfo]:
        self._record("list_tables", schema=schema, include_views=include_views)
        return [
            TableInfo(schema_name=schema, name=name, table_type="table")
            for name in ("orders", "users", "billing_tokens")
        ]

    async def search_schema(self, *, query: str, schema: str | None = None, limit: int = 30) -> list[SchemaSearchMatch]:
        self._record("search_schema", query=query, schema=schema, limit=limit)
        return [
            SchemaSearchMatch(schema_name="public", table="orders", match_type="table"),
            SchemaSearchMatch(schema_name="public", table="billing_tokens", match_type="table"),
            SchemaSearchMatch(schema_name="private", table="order_secrets", match_type="table"),
        ]

    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        self._record("describe_table", table=table, schema=schema)
        if table == "orders":
            return _orders_detail(schema)
        if table == "users":
            return _users_detail(schema)
        raise DatabaseExecutionError(f"Table or view '{schema}.{table}' does not exist.", hint="Call `list_tables`.")

    async def get_table_relationships(self, *, table: str, schema: str = "public") -> RelationshipInfo:
        self._record("get_table_relationships", table=table, schema=schema)
        detail = await self.describe_table(table=table, schema=schema)
        inbound = (
            [InboundForeignKeyInfo(constraint_name="fk_u", from_schema=schema, from_table="orders",
                                   from_column="user_id", to_column="id")]
            if table == "users"
            else []
        )
        return RelationshipInfo(schema_name=schema, table=table, outbound=detail.foreign_keys, inbound=inbound)

    async def get_table_sample(self, *, table: str, schema: str = "public", limit: int = 5) -> RawQueryResult:
        self._record("get_table_sample", table=table, schema=schema, limit=limit)
        return self.query_result

    async def get_relation_row_estimates(
        self, relations: list[str], *, schemas: list[str] | None = None
    ) -> dict[str, int]:
        self._record("get_relation_row_estimates", relations=relations, schemas=schemas)
        return {r.lower(): self.relation_rows[r.lower()] for r in relations if r.lower() in self.relation_rows}

    async def execute_read_query(self, *, sql: str, max_rows: int = 50) -> RawQueryResult:
        self._record("execute_read_query", sql=sql, max_rows=max_rows)
        return self.query_result

    async def explain_query(self, *, sql: str, analyze: bool = False, buffers: bool = False) -> ExplainResult:
        self._record("explain_query", sql=sql, analyze=analyze, buffers=buffers)
        return ExplainResult(plan=self.explain_plan, execution_time_ms=0.5, warnings=[])

    async def get_overview(self) -> DatabaseOverview:
        self._record("get_overview")
        return DatabaseOverview(
            connection_id=self.config.connection_id,
            engine=self.config.engine,
            version="16.4",
            database_name="app",
            timezone="UTC",
            schemas=[SchemaInfo(name="public"), SchemaInfo(name="private")],
        )


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------


class Harness:
    def __init__(self, cfg: KacaSQLConfig) -> None:
        self.adapters: dict[str, RecordingAdapter] = {}
        self.factory_calls: list[str] = []

        def factory(effective_cfg: Any) -> BaseDatabaseAdapter:
            self.factory_calls.append(effective_cfg.connection_id)
            adapter = RecordingAdapter(effective_cfg)
            self.adapters[effective_cfg.connection_id] = adapter
            return adapter

        self.manager = ConnectionManager(cfg, adapter_factory=factory)
        self.mcp = create_server(self.manager)
        self.client: Client | None = None
        self.responses: list[Any] = []

    async def call(self, tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self.client is not None
        result = await self.client.call_tool(tool, args or {})
        assert not result.is_error, f"{tool} raised a protocol-level error: {result.content}"
        payload = result.structured_content
        assert isinstance(payload, dict), f"{tool} must return a structured dict"
        # The text content block mirrors the structured payload for clients without structured output.
        assert json.loads(result.content[0].text) == payload
        self.responses.append(payload)
        return payload

    def adapter(self, conn: str = "db") -> RecordingAdapter:
        return self.adapters[conn]


def _cfg(connections: dict[str, dict[str, Any]], defaults: dict[str, Any] | None = None) -> KacaSQLConfig:
    return KacaSQLConfig.model_validate({"defaults": defaults or {}, "connections": connections})


def _single(**conn: Any) -> KacaSQLConfig:
    base: dict[str, Any] = {"engine": "postgres", "dsn_env": "KACASQL_FLOW_DSN"}
    base.update(conn)
    return _cfg({"db": base})


@pytest.fixture(autouse=True)
def _secret_dsn_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KACASQL_FLOW_DSN", SECRET_DSN)
    monkeypatch.setenv("KACASQL_FLOW_DSN_2", SECRET_DSN)


@pytest.fixture
async def harness_factory() -> AsyncIterator[Any]:
    # anyio cancel scopes inside `Client` must be entered and exited by the same task, while
    # pytest-asyncio runs fixture setup/teardown in different tasks: own the session in a task.
    opened: list[tuple[asyncio.Event, asyncio.Task[None]]] = []

    async def _open(cfg: KacaSQLConfig, *, mode: str = "legacy") -> Harness:
        h = Harness(cfg)
        ready, stop = asyncio.Event(), asyncio.Event()

        async def _session() -> None:
            async with Client(h.mcp, mode=mode) as client:
                h.client = client
                ready.set()
                await stop.wait()

        task = asyncio.create_task(_session())
        ready_wait = asyncio.create_task(ready.wait())
        await asyncio.wait({task, ready_wait}, return_when=asyncio.FIRST_COMPLETED)
        if not ready.is_set():
            ready_wait.cancel()
            await task  # re-raise the session start-up failure
        opened.append((stop, task))
        return h

    yield _open
    for stop, task in reversed(opened):
        stop.set()
        await task
    configure_audit_writer(None)


# ---------------------------------------------------------------------------
# 1. Handshake, capability discovery & tool contracts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["legacy", "auto"])
async def test_handshake_and_primitive_discovery(harness_factory: Any, mode: str) -> None:
    h = await harness_factory(_single(), mode=mode)
    assert h.client is not None
    assert "read-only" in (h.client.instructions or "")
    assert "get_schema_subgraph" in (h.client.instructions or "")

    tools = {t.name: t for t in (await h.client.list_tools()).tools}
    assert set(tools) == ALL_TOOLS
    for name, tool in tools.items():
        assert tool.description and len(tool.description) > 20, name
        props = tool.input_schema.get("properties", {})
        required = set(tool.input_schema.get("required", []))
        if name not in ("list_connections", "check_connections"):
            # Rule: every single-DB tool takes an explicit, optional connection_id (no global active connection).
            assert "connection_id" in props, name
            assert "connection_id" not in required, name

    assert set(tools["execute_read_query"].input_schema["required"]) == {"sql"}
    assert set(tools["get_schema_subgraph"].input_schema["required"]) == {"target_tables"}
    assert set(tools["sample_rows"].input_schema["required"]) == {"table"}

    templates = (await h.client.list_resource_templates()).resource_templates
    assert [t.uri_template for t in templates] == ["db://{connection_id}/overview"]
    prompts = {p.name for p in (await h.client.list_prompts()).prompts}
    assert prompts == {"debug-slow-query", "explore-table-context"}


async def test_invalid_tool_arguments_are_rejected_by_schema_before_any_db_access(harness_factory: Any) -> None:
    h = await harness_factory(_single())
    assert h.client is not None
    missing = await h.client.call_tool("describe_table", {})
    assert missing.is_error
    wrong_type = await h.client.call_tool("get_schema_subgraph", {"target_tables": "orders", "depth": "deep"})
    assert wrong_type.is_error
    assert h.factory_calls == []  # no adapter (and therefore no DB pool) was ever created


# ---------------------------------------------------------------------------
# 2. Connection resolution (explicit connection_id, lazy adapters)
# ---------------------------------------------------------------------------


async def test_single_connection_auto_defaults_for_every_db_tool(harness_factory: Any) -> None:
    h = await harness_factory(_single())
    for tool, args in DB_TOOL_ARGS.items():
        res = await h.call(tool, args)
        assert res.get("error") is not True, (tool, res)
        assert res["connection_id"] == "db", tool
    assert h.factory_calls == ["db"]  # lazily created exactly once and reused


@pytest.mark.parametrize("tool", sorted(DB_TOOL_ARGS))
async def test_multi_connection_requires_explicit_connection_id(harness_factory: Any, tool: str) -> None:
    cfg = _cfg({
        "pg": {"engine": "postgres", "dsn_env": "KACASQL_FLOW_DSN"},
        "my": {"engine": "mysql", "dsn_env": "KACASQL_FLOW_DSN_2"},
    })
    h = await harness_factory(cfg)

    ambiguous = await h.call(tool, DB_TOOL_ARGS[tool])
    assert ambiguous["error_type"] == "ambiguous_connection"
    assert "list_connections" in ambiguous["hint"]

    unknown = await h.call(tool, {**DB_TOOL_ARGS[tool], "connection_id": "nope"})
    assert unknown["error_type"] == "connection_not_found"

    ok = await h.call(tool, {**DB_TOOL_ARGS[tool], "connection_id": "my"})
    assert ok.get("error") is not True, ok
    assert ok["connection_id"] == "my"
    assert h.factory_calls == ["my"]  # the other connection's pool is never opened


async def test_concurrent_calls_share_one_lazily_created_adapter(harness_factory: Any) -> None:
    h = await harness_factory(_single())
    results = await asyncio.gather(*(h.call("list_tables") for _ in range(15)))
    # `billing_tokens` is automatically hidden by v2.0 default credential table denylist (*token*)
    assert all(r["count"] == 2 for r in results)
    assert h.factory_calls == ["db"]


async def test_list_connections_exposes_only_safe_metadata(harness_factory: Any) -> None:
    cfg = _cfg({
        "pg": {"engine": "postgres", "dsn_env": "KACASQL_FLOW_DSN", "environment": "prod", "description": "replica"},
        "my": {"engine": "mysql", "dsn_env": "KACASQL_FLOW_DSN_2"},
    })
    h = await harness_factory(cfg)
    res = await h.call("list_connections")
    assert res["count"] == 2
    for conn in res["connections"]:
        # `owner` is omitted when None (compact JSON in v2.0)
        assert set(conn) == {
            "connection_id",
            "engine",
            "environment",
            "access_mode",
            "description",
            "tags",
        }
        assert conn["access_mode"] == "read_only"
    assert "KACASQL_FLOW_DSN" not in json.dumps(res)  # not even the env var name


# ---------------------------------------------------------------------------
# 3. Discovery & inspection flows with access control
# ---------------------------------------------------------------------------

GUARDED = {
    "allowed_schemas": ["public"],
    "blocked_tables": ["billing_tokens"],
}


async def test_discovery_flow_filters_schemas_tables_and_search(harness_factory: Any) -> None:
    h = await harness_factory(_single(guardrails=GUARDED))

    schemas = await h.call("list_schemas")
    assert [s["name"] for s in schemas["schemas"]] == ["public"]

    tables = await h.call("list_tables")
    assert [t["name"] for t in tables["tables"]] == ["orders", "users"]

    private = await h.call("list_tables", {"schema": "private"})
    assert private["error_type"] == "access_control_rejected"

    found = await h.call("search_schema", {"query": "  order  ", "limit": 999})
    assert [(m["schema_name"], m["table"]) for m in found["matches"]] == [("public", "orders")]
    assert h.adapter().called("search_schema")[0] == {"query": "order", "schema": None, "limit": 100}

    empty = await h.call("search_schema", {"query": "   "})
    assert empty["error_type"] == "invalid_input"


async def test_inspection_flow_blocks_before_db_and_filters_relationships(harness_factory: Any) -> None:
    h = await harness_factory(_single(guardrails=GUARDED))

    for tool in ("describe_table", "get_table_relationships", "sample_rows"):
        blocked = await h.call(tool, {"table": "billing_tokens"})
        assert blocked["error_type"] == "access_control_rejected", tool
        other_schema = await h.call(tool, {"table": "orders", "schema": "private"})
        assert other_schema["error_type"] == "access_control_rejected", tool
    assert h.adapter().calls == []  # rejected without touching the database

    rel = await h.call("get_table_relationships", {"table": "orders"})
    assert [fk["ref_table"] for fk in rel["outbound"]] == ["users"]

    detail = await h.call("describe_table", {"table": "orders"})
    assert detail["table"] == "orders"
    status = next(c for c in detail["columns"] if c["name"] == "status")
    assert status["enum_values"] == ["PENDING", "PAID"]

    missing = await h.call("describe_table", {"table": "ghost"})
    assert missing["error_type"] == "database_error"
    assert "list_tables" in missing["hint"]


async def test_sampling_tools_mask_pii_columns_and_values(harness_factory: Any) -> None:
    h = await harness_factory(_single(guardrails={"pii_value_presets": ["email"]}))
    for tool in ("sample_rows",):
        res = await h.call(tool, {"table": "orders", "limit": 500})
        row = res["rows"][0]
        assert row["password_hash"] == "***MASKED***", tool
        assert row["notes"] == "contact [REDACTED:email]", tool
        assert res["value_pii_redactions"] == 1
        assert "password_hash" in res["masked_columns_applied"]
    assert h.adapter().called("get_table_sample")[0]["limit"] == 20  # limit clamped to 20


# ---------------------------------------------------------------------------
# 4. Query execution flow: AST guard -> EXPLAIN guard -> READ ONLY execution -> masking/caps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sql", UNSAFE_SQL)
@pytest.mark.parametrize("tool", ["execute_read_query", "explain_query"])
async def test_unsafe_sql_never_reaches_the_adapter(harness_factory: Any, tool: str, sql: str) -> None:
    h = await harness_factory(_single())
    res = await h.call(tool, {"sql": sql})
    assert res["error"] is True
    assert res["error_type"] == "sql_guard_rejected", res
    assert res.get("hint")
    adapter = h.adapters.get("db")
    if adapter is not None:
        assert adapter.called("execute_read_query") == []
        assert adapter.called("explain_query") == []


async def test_sql_access_control_blocks_hidden_tables_in_joins_ctes_and_subqueries(harness_factory: Any) -> None:
    h = await harness_factory(_single(guardrails=GUARDED))
    for sql in (
        "SELECT * FROM orders o JOIN billing_tokens b ON b.id = o.token_id",
        "WITH t AS (SELECT * FROM billing_tokens) SELECT * FROM t",
        "SELECT * FROM orders WHERE token_id IN (SELECT id FROM billing_tokens)",
        "SELECT * FROM private.order_secrets",
        "SELECT * FROM information_schema.tables",
    ):
        res = await h.call("execute_read_query", {"sql": sql})
        assert res["error_type"] == "access_control_rejected", sql
    assert not h.adapter().called("execute_read_query")


async def test_row_caps_are_clamped_to_configured_limits(harness_factory: Any) -> None:
    h = await harness_factory(_single(default_max_rows=2, hard_max_rows=3))
    await h.call("execute_read_query", {"sql": "SELECT id FROM orders"})
    await h.call("execute_read_query", {"sql": "SELECT id FROM orders", "max_rows": 999})
    await h.call("execute_read_query", {"sql": "SELECT id FROM orders", "max_rows": 0})
    assert [c["max_rows"] for c in h.adapter().called("execute_read_query")] == [2, 3, 1]

    h.adapter().query_result = RawQueryResult(columns=["id"], rows=[[1], [2]], truncated=True)
    res = await h.call("execute_read_query", {"sql": "SELECT id FROM orders"})
    assert res["truncated"] is True
    assert res["_meta"]["truncation_reason"] == "max_rows"


async def test_payload_byte_budget_truncates_with_meta(harness_factory: Any) -> None:
    h = await harness_factory(_single(guardrails={"max_payload_bytes": 1024}))
    await h.call("list_tables")  # create adapter
    h.adapter().query_result = RawQueryResult(
        columns=["id", "blob"], rows=[[i, "x" * 400] for i in range(20)], truncated=False
    )
    res = await h.call("execute_read_query", {"sql": "SELECT id, blob FROM orders"})
    assert 1 <= res["row_count"] < 20
    assert res["_meta"]["truncation_reason"] == "max_payload_bytes"
    assert "fewer columns" in res["_meta"]["hint"]


async def test_explain_first_guard_is_environment_aware(harness_factory: Any) -> None:
    seq_scan = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Plan Rows": 900_000,
                          "Filter": "(amount_cents > 5)"}}]
    sql = "SELECT id FROM orders WHERE amount_cents > 5"

    prod = await harness_factory(_single(environment="prod"))
    await prod.call("list_tables")
    prod.adapter().explain_plan = seq_scan
    blocked = await prod.call("execute_read_query", {"sql": sql})
    assert blocked["error_type"] == "plan_guard_rejected"
    assert blocked["offending_scans"][0]["table"] == "orders"
    # EXPLAIN, then catalog row estimates for the scanned relation — the query itself never runs.
    assert [n for n, _ in prod.adapter().calls if n != "list_tables"] == [
        "explain_query",
        "get_relation_row_estimates",
    ]

    local = await harness_factory(_single(environment="local"))
    await local.call("list_tables")
    local.adapter().explain_plan = seq_scan
    ok = await local.call("execute_read_query", {"sql": sql})
    assert ok["row_count"] == 1
    assert not local.adapter().called("explain_query")  # guard off outside prod by default


async def test_plan_guard_blocks_selective_filter_over_large_table(harness_factory: Any) -> None:
    """A Seq Scan returning few rows still reads the whole table: compare scanned rows, not output rows."""
    selective = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Plan Rows": 40,
                           "Filter": "(amount_cents = 5)"}}]
    sql = "SELECT id FROM public.orders o WHERE o.amount_cents = 5"

    h = await harness_factory(_single(environment="prod"))
    await h.call("list_tables")
    adapter = h.adapter()
    adapter.explain_plan = selective
    adapter.relation_rows = {"orders": 500_000}

    blocked = await h.call("execute_read_query", {"sql": sql})
    assert blocked["error_type"] == "plan_guard_rejected"
    scan = blocked["offending_scans"][0]
    assert (scan["estimated_rows"], scan["estimated_output_rows"]) == (500_000, 40)
    assert adapter.called("get_relation_row_estimates") == [{"relations": ["orders"], "schemas": ["public"]}]
    assert adapter.called("execute_read_query") == []

    # Small table per catalog statistics -> allowed.
    adapter.relation_rows = {"orders": 900}
    assert (await h.call("execute_read_query", {"sql": sql}))["row_count"] == 1

    # Lookup failure degrades to v1.1 plan-only estimates instead of breaking the query.
    adapter.relation_rows = {"orders": 500_000}
    adapter.raise_on["get_relation_row_estimates"] = RuntimeError("catalog unavailable")
    assert (await h.call("execute_read_query", {"sql": sql}))["row_count"] == 1


async def test_plan_guard_warn_mode_executes_and_attaches_warning(harness_factory: Any, tmp_path: Path) -> None:
    configure_audit_writer(AuditConfig(audit_log_path=str(tmp_path / "audit.jsonl")))
    selective = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Plan Rows": 40,
                           "Filter": "(amount_cents = 5)"}}]
    h = await harness_factory(_single(environment="prod", guardrails={"full_scan_guard_mode": "warn"}))
    await h.call("list_tables")
    adapter = h.adapter()
    adapter.explain_plan = selective
    adapter.relation_rows = {"orders": 500_000}

    res = await h.call("execute_read_query", {"sql": "SELECT id FROM orders WHERE amount_cents = 5"})
    assert res["row_count"] == 1  # executed despite the full scan
    warning = res["plan_guard_warning"]
    assert warning["offending_scans"][0]["estimated_rows"] == 500_000
    assert "would be blocked" in warning["message"]
    assert [n for n, _ in adapter.calls if n != "list_tables"] == [
        "explain_query", "get_relation_row_estimates", "execute_read_query",
    ]
    records = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    query_rec = [r for r in records if r["tool"] == "execute_read_query"][-1]
    assert (query_rec["status"], query_rec.get("detail")) == ("ok", "plan_guard_warning")

    # A clean plan in warn mode carries no warning field.
    adapter.explain_plan = [{"Plan": {"Node Type": "Index Scan", "Relation Name": "orders", "Plan Rows": 1}}]
    clean = await h.call("execute_read_query", {"sql": "SELECT id FROM orders WHERE id = 1"})
    assert "plan_guard_warning" not in clean


async def test_plan_guard_off_mode_skips_preflight_explain_even_on_prod(harness_factory: Any) -> None:
    h = await harness_factory(_single(environment="prod", guardrails={"full_scan_guard_mode": "off"}))
    await h.call("list_tables")
    h.adapter().explain_plan = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders",
                                          "Plan Rows": 900_000}}]
    res = await h.call("execute_read_query", {"sql": "SELECT id FROM orders"})
    assert res["row_count"] == 1 and "plan_guard_warning" not in res
    assert h.adapter().called("explain_query") == []


async def test_plan_guard_row_lookup_only_for_postgres_seq_scans(harness_factory: Any) -> None:
    cfg = _cfg({
        "pg": {"engine": "postgres", "dsn_env": "KACASQL_FLOW_DSN", "environment": "prod"},
        "my": {"engine": "mysql", "dsn_env": "KACASQL_FLOW_DSN_2", "environment": "prod"},
    })
    h = await harness_factory(cfg)
    await h.call("execute_read_query", {"sql": "SELECT id FROM orders WHERE id = 1", "connection_id": "pg"})
    await h.call("execute_read_query", {"sql": "SELECT id FROM orders WHERE id = 1", "connection_id": "my"})
    # Index Scan plan (no Seq Scan) and MySQL: no catalog lookup at all.
    assert h.adapter("pg").called("get_relation_row_estimates") == []
    assert h.adapter("my").called("get_relation_row_estimates") == []


async def test_database_errors_become_llm_friendly_and_credential_free(harness_factory: Any) -> None:
    h = await harness_factory(_single())
    await h.call("list_tables")
    adapter = h.adapter()

    adapter.raise_on["execute_read_query"] = QueryTimeoutError(
        "Query exceeded statement_timeout (15000 ms).", hint="Add selective WHERE filters."
    )
    timeout = await h.call("execute_read_query", {"sql": "SELECT id FROM orders"})
    assert timeout["error_type"] == "query_timeout" and timeout["hint"]

    adapter.raise_on["execute_read_query"] = RuntimeError(f"driver exploded connecting to {SECRET_DSN}")
    crash = await h.call("execute_read_query", {"sql": "SELECT id FROM orders"})
    assert crash["error_type"] == "internal_error"
    assert not any(s in json.dumps(crash) for s in SECRET_FRAGMENTS)

    adapter.raise_on["describe_table"] = RuntimeError(f"password=S3cr3t-P4ss host {SECRET_DSN}")
    crash2 = await h.call("describe_table", {"table": "orders"})
    assert not any(s in json.dumps(crash2) for s in SECRET_FRAGMENTS)


async def test_explain_query_flow_returns_plan_warnings_and_advice(harness_factory: Any) -> None:
    h = await harness_factory(_single())
    await h.call("list_tables")
    h.adapter().explain_plan = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders",
                                          "Plan Rows": 600_000, "Filter": "(amount_cents > 5)"}}]
    res = await h.call("explain_query", {"sql": "SELECT id FROM orders WHERE amount_cents > 5", "analyze": True})
    assert res["plan"][0]["Plan"]["Node Type"] == "Seq Scan"
    assert res["advice"][0]["category"] == "missing_index"
    assert h.adapter().called("explain_query")[-1]["analyze"] is True


# ---------------------------------------------------------------------------
# 5. v1.2 context engineering flows
# ---------------------------------------------------------------------------


async def test_schema_subgraph_and_annotations_flow(harness_factory: Any) -> None:
    h = await harness_factory(_single(
        guardrails=GUARDED,
        annotations={
            "tables": {"orders": "Primary orders table.", "users": "Customers."},
            "columns": {"orders.amount_cents": "Minor units."},
        },
    ))
    sub = await h.call("get_schema_subgraph", {"target_tables": ["public.orders"], "depth": 5})
    assert sub["depth"] == 2  # clamped
    assert {t["table"] for t in sub["tables"]} == {"orders", "users"}
    assert sub["relationships"] == ["public.orders.user_id -> public.users.id"]
    assert "billing_tokens" not in json.dumps(sub)
    orders_ddl = next(t["ddl"] for t in sub["tables"] if t["table"] == "orders")
    assert "-- NOTE: Primary orders table." in orders_ddl and "Minor units." in orders_ddl

    described = await h.call("describe_table", {"table": "orders"})
    assert described["annotation"] == "Primary orders table."

    listed = await h.call("list_tables")
    assert {t["name"]: t.get("annotation") for t in listed["tables"]} == {
        "orders": "Primary orders table.",
        "users": "Customers.",
    }


# ---------------------------------------------------------------------------
# 6. Resource & prompts
# ---------------------------------------------------------------------------


async def test_overview_resource_respects_allowed_schemas(harness_factory: Any) -> None:
    h = await harness_factory(_single(guardrails=GUARDED))
    assert h.client is not None
    result = await h.client.read_resource("db://db/overview")
    overview = json.loads(result.contents[0].text)
    assert overview.get("error") is not True, overview
    assert [s["name"] for s in overview["schemas"]] == ["public"]
    assert overview["version"] == "16.4"

    unknown = json.loads((await h.client.read_resource("db://missing/overview")).contents[0].text)
    assert unknown["error_type"] == "connection_not_found"


async def test_prompts_render_with_arguments(harness_factory: Any) -> None:
    h = await harness_factory(_single())
    assert h.client is not None
    slow = await h.client.get_prompt("debug-slow-query", {"sql": "SELECT * FROM orders", "connection_id": "db"})
    text = slow.messages[0].content.text
    assert "`db`" in text and "SELECT * FROM orders" in text and "explain_query" in text and "advice" in text

    explore = await h.client.get_prompt("explore-table-context", {"table": "orders"})
    text = explore.messages[0].content.text
    assert "list_connections" in text  # no connection given -> told to discover it first
    assert "get_schema_subgraph" in text and "sample_rows" in text


# ---------------------------------------------------------------------------
# 7. Cross-cutting guarantees: audit trail, stdout hygiene, credential safety, lifecycle
# ---------------------------------------------------------------------------


async def test_audit_trail_records_every_flow_with_redacted_sql(harness_factory: Any, tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    configure_audit_writer(AuditConfig(audit_log_path=str(audit_file), redact_sql_literals=True))
    h = await harness_factory(_single(guardrails=GUARDED))

    await h.call("list_connections")
    await h.call("execute_read_query", {"sql": "SELECT id FROM orders WHERE notes = 'NIK 3201123456789012'"})
    await h.call("execute_read_query", {"sql": "DELETE FROM orders WHERE id = 7"})
    await h.call("describe_table", {"table": "billing_tokens"})
    await h.call("sample_rows", {"table": "orders"})
    await h.call("get_schema_subgraph", {"target_tables": ["orders"]})

    records = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    summary = [(r["tool"], r["status"]) for r in records]
    assert summary == [
        ("list_connections", "ok"),
        ("execute_read_query", "ok"),
        ("execute_read_query", "blocked"),
        ("describe_table", "blocked"),
        ("sample_rows", "ok"),
        ("get_schema_subgraph", "ok"),
    ]
    ok_query, blocked_query = records[1], records[2]
    assert ok_query["ast_status"] == "ALLOWED" and "3201123456789012" not in json.dumps(ok_query)
    assert ok_query["sql_template"] == "SELECT id FROM orders WHERE notes = ?"
    assert len(ok_query["sql_hash"]) >= 12
    assert blocked_query["sql_template"] == "DELETE FROM orders WHERE id = ?"
    assert blocked_query["ast_status"] == "BLOCKED" and blocked_query["block_reason"]
    assert not any(s in audit_file.read_text(encoding="utf-8") for s in SECRET_FRAGMENTS)


async def test_full_session_never_writes_to_stdout_or_leaks_credentials(
    harness_factory: Any, capfd: pytest.CaptureFixture[str]
) -> None:
    configure_logging(logging.DEBUG)
    h = await harness_factory(_single(environment="prod", guardrails={**GUARDED, "pii_value_presets": ["email"]}))
    assert h.client is not None

    await h.call("list_connections")
    for tool, args in DB_TOOL_ARGS.items():
        await h.call(tool, args)
    for sql in UNSAFE_SQL[:4]:
        await h.call("execute_read_query", {"sql": sql})
    await h.client.read_resource("db://db/overview")
    await h.client.get_prompt("debug-slow-query", {"sql": "SELECT 1"})

    captured = capfd.readouterr()
    assert captured.out == "", "MCP stdio transport would be corrupted by stdout writes"
    # Audit records go to stderr (one per tool call), never to stdout.
    for tool in ("list_connections", *DB_TOOL_ARGS):
        assert f'"tool": "{tool}"' in captured.err, tool
    everything = captured.err + json.dumps(h.responses)
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in everything


async def test_client_disconnect_closes_adapter_pools(harness_factory: Any) -> None:
    cfg = _single()
    h = Harness(cfg)
    async with Client(h.mcp, mode="legacy") as client:
        h.client = client
        await h.call("list_tables")
        assert h.adapter().closed is False
    assert h.adapter().closed is True
