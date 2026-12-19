"""Unit tests for v1.2 AI Context Engineering & Smart Schema Discovery.

Covers: semantic annotations (config + resolution + injection), `get_schema_subgraph`
FK traversal & compact DDL, masked `sample_rows`, and the structured `explain_query`
linter / index advisor.
"""

from __future__ import annotations

from typing import Any

import pytest

from kacasql.adapters.base import (
    BaseDatabaseAdapter,
    ColumnInfo,
    DatabaseOverview,
    ExplainResult,
    ForeignKeyInfo,
    InboundForeignKeyInfo,
    IndexInfo,
    RawQueryResult,
    RelationshipInfo,
    SchemaInfo,
    SchemaSearchMatch,
    TableDetail,
    TableInfo,
    resolve_requested_columns,
)
from kacasql.adapters.mysql import _parse_mysql_enum_values
from pydantic import ValidationError

from kacasql.core.access_control import AccessPolicy
from kacasql.core.annotations import (
    annotate_table_payload,
    get_column_annotations,
    get_table_annotation,
)
from kacasql.core.config import AnnotationsConfig, KacaSQLConfig
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import ConfigError, DatabaseExecutionError
from kacasql.core.plan_advisor import analyze_query_plan
from kacasql.core.schema_graph import (
    build_schema_subgraph,
    parse_table_ref,
    render_compact_ddl,
    serialize_subgraph,
)
from kacasql.server import create_server

# ---------------------------------------------------------------------------
# Fixtures: a tiny e-commerce FK graph
#   users <- orders <- order_items -> products ; orders -> billing_tokens (blocked)
#   audit_events -> users (2 hops from orders via users)
# ---------------------------------------------------------------------------


def _col(name: str, dtype: str = "integer", **kw: Any) -> ColumnInfo:
    return ColumnInfo(name=name, data_type=dtype, is_nullable=kw.pop("nullable", False), **kw)


def _idx(name: str, cols: list[str], *, primary: bool = False, unique: bool = False) -> IndexInfo:
    return IndexInfo(
        name=name, is_unique=unique or primary, is_primary=primary, columns=cols, definition=name
    )


def _fk(name: str, col: str, ref_table: str, ref_col: str = "id") -> ForeignKeyInfo:
    return ForeignKeyInfo(
        constraint_name=name, column=col, ref_schema="public", ref_table=ref_table, ref_column=ref_col
    )


TABLES: dict[str, TableDetail] = {
    "users": TableDetail(
        schema_name="public",
        table="users",
        table_type="table",
        estimated_rows=50_000,
        columns=[_col("id", is_primary_key=True), _col("email", "text"), _col("tenant_id")],
        indexes=[_idx("users_pkey", ["id"], primary=True), _idx("idx_users_tenant", ["tenant_id", "id"])],
    ),
    "orders": TableDetail(
        schema_name="public",
        table="orders",
        table_type="table",
        estimated_rows=500_000,
        comment="Customer orders",
        columns=[
            _col("id", is_primary_key=True, default="nextval('orders_id_seq'::regclass)"),
            _col("user_id"),
            _col("token_id", nullable=True),
            _col("status", "order_status", enum_values=["PENDING", "PAID", "CANCELLED"]),
            _col("amount_cents", "bigint"),
            _col("created_at", "timestamp with time zone"),
        ],
        indexes=[_idx("orders_pkey", ["id"], primary=True), _idx("idx_orders_user_status", ["user_id", "status"])],
        foreign_keys=[_fk("fk_orders_user", "user_id", "users"), _fk("fk_orders_token", "token_id", "billing_tokens")],
    ),
    "order_items": TableDetail(
        schema_name="public",
        table="order_items",
        table_type="table",
        estimated_rows=2_000_000,
        columns=[_col("id", is_primary_key=True), _col("order_id"), _col("product_id")],
        indexes=[_idx("order_items_pkey", ["id"], primary=True)],
        foreign_keys=[_fk("fk_items_order", "order_id", "orders"), _fk("fk_items_product", "product_id", "products")],
    ),
    "products": TableDetail(
        schema_name="public",
        table="products",
        table_type="table",
        estimated_rows=800,
        columns=[_col("id", is_primary_key=True), _col("sku", "text")],
        indexes=[_idx("products_pkey", ["id"], primary=True)],
    ),
    "billing_tokens": TableDetail(
        schema_name="public",
        table="billing_tokens",
        table_type="table",
        columns=[_col("id", is_primary_key=True), _col("secret", "text")],
    ),
    "audit_events": TableDetail(
        schema_name="public",
        table="audit_events",
        table_type="table",
        columns=[_col("id", is_primary_key=True), _col("user_id")],
        foreign_keys=[_fk("fk_audit_user", "user_id", "users")],
    ),
}


def _relationships(table: str) -> RelationshipInfo:
    detail = TABLES[table]
    inbound = [
        InboundForeignKeyInfo(
            constraint_name=fk.constraint_name,
            from_schema=other.schema_name,
            from_table=other.table,
            from_column=fk.column,
            to_column=fk.ref_column,
        )
        for other in TABLES.values()
        for fk in other.foreign_keys
        if fk.ref_table == table
    ]
    return RelationshipInfo(schema_name="public", table=table, outbound=list(detail.foreign_keys), inbound=inbound)


class _GraphAdapter(BaseDatabaseAdapter):
    dialect = "postgres"

    def __init__(self, config: Any, *, plan: Any = None) -> None:
        super().__init__(config)
        self.plan = plan
        self.describe_calls: list[str] = []
        self.sample_rows_raw = RawQueryResult(
            columns=["id", "email", "notes", "status"],
            rows=[[1, "a@b.co", "card 4111111111111111", "PAID"]],
            execution_time_ms=1.0,
        )

    async def close(self) -> None:
        return None

    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        return [SchemaInfo(name="public")]

    async def list_tables(self, *, schema: str = "public", include_views: bool = True) -> list[TableInfo]:
        return [TableInfo(schema_name=schema, name=n, table_type="table") for n in ("orders", "orders_legacy")]

    async def search_schema(self, *, query: str, schema: str | None = None, limit: int = 30) -> list[SchemaSearchMatch]:
        return []

    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        self.describe_calls.append(table)
        if table not in TABLES:
            raise DatabaseExecutionError(f"Table or view '{schema}.{table}' does not exist.", hint="check name")
        return TABLES[table].model_copy(deep=True)

    async def get_table_relationships(self, *, table: str, schema: str = "public") -> RelationshipInfo:
        return _relationships(table)

    async def get_table_sample(self, *, table: str, schema: str = "public", limit: int = 5) -> RawQueryResult:
        return self.sample_rows_raw

    async def execute_read_query(self, *, sql: str, max_rows: int = 50) -> RawQueryResult:
        return RawQueryResult()

    async def explain_query(self, *, sql: str, analyze: bool = False, buffers: bool = False) -> ExplainResult:
        return ExplainResult(plan=self.plan, execution_time_ms=1.0, warnings=["legacy warning"])

    async def get_overview(self) -> DatabaseOverview:  # pragma: no cover - unused
        raise NotImplementedError


ANNOTATIONS = {
    "tables": {
        "orders_legacy": "DEPRECATED. Do not query; use orders instead.",
        "orders": "Primary transactional table.",
        "public.orders": "Primary transactional table (qualified).",
    },
    "columns": {
        "orders.amount_cents": "Stored in minor units (divide by 100).",
        "orders.status": "unqualified status note",
        "public.orders.status": "1=PENDING, 2=PAID, 3=CANCELLED",
        "sample_t.email": "Login email.",
    },
}


def _config(guardrails: dict[str, Any] | None = None, annotations: dict[str, Any] | None = None) -> KacaSQLConfig:
    conn: dict[str, Any] = {"engine": "postgres", "dsn_env": "X_DSN", "environment": "local"}
    if guardrails:
        conn["guardrails"] = guardrails
    if annotations is not None:
        conn["annotations"] = annotations
    return KacaSQLConfig.model_validate({"connections": {"db": conn}})


def _server(cfg: KacaSQLConfig, **adapter_kw: Any) -> tuple[Any, list[_GraphAdapter]]:
    created: list[_GraphAdapter] = []

    def factory(effective_cfg: Any) -> BaseDatabaseAdapter:
        adapter = _GraphAdapter(effective_cfg, **adapter_kw)
        created.append(adapter)
        return adapter

    return create_server(ConnectionManager(cfg, adapter_factory=factory)), created


def _tool(mcp: Any, name: str) -> Any:
    return mcp._tool_manager.get_tool(name).fn


# ---------------------------------------------------------------------------
# 1. Semantic annotations: config validation & resolution
# ---------------------------------------------------------------------------


def test_annotations_config_normalizes_and_flows_into_effective_config() -> None:
    cfg = _config(annotations={"tables": {"Public.Orders": "  note  "}, "columns": {"Orders.Amount": "x"}})
    eff = cfg.get_effective_connection("db")
    assert eff.annotations.tables == {"public.orders": "note"}
    assert eff.annotations.columns == {"orders.amount": "x"}


def test_annotations_default_empty_and_backward_compatible() -> None:
    eff = _config().get_effective_connection("db")
    assert eff.annotations.is_empty


@pytest.mark.parametrize(
    ("annotations", "expected_error"),
    [
        ({"tables": {"a.b.c": "too many parts"}}, "Invalid annotation table key 'a.b.c'"),
        ({"tables": {"bad name": "space"}}, "Invalid annotation table key 'bad name'"),
        ({"columns": {"onlytable": "missing column part"}}, "Invalid annotation column key 'onlytable'"),
        ({"columns": {"a.b.c.d": "too many parts"}}, "Invalid annotation column key 'a.b.c.d'"),
        ({"tables": {"orders": "   "}}, "must be a non-empty string"),
        ({"tables": {"orders": "x" * 2001}}, "exceeds 2000 characters"),
        ({"tables": {"orders": 123}}, "Input should be a valid string"),
    ],
)
def test_annotations_config_rejects_invalid_entries(
    annotations: dict[str, Any], expected_error: str
) -> None:
    with pytest.raises(ValidationError, match=expected_error):
        _config(annotations=annotations)


def test_annotations_invalid_yaml_raises_config_error(tmp_path: Any) -> None:
    from kacasql.core.config import load_config

    path = tmp_path / "c.yaml"
    path.write_text(
        "connections:\n  db:\n    dsn_env: X\n    annotations:\n      columns:\n        bad: note\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_annotation_resolution_prefers_schema_qualified_keys() -> None:
    ann = AnnotationsConfig.model_validate(ANNOTATIONS)
    assert get_table_annotation(ann, table="orders", schema="public") == "Primary transactional table (qualified)."
    assert get_table_annotation(ann, table="ORDERS", schema="sales") == "Primary transactional table."
    assert get_table_annotation(ann, table="unknown", schema="public") is None

    cols = get_column_annotations(ann, table="orders", schema="public")
    assert cols["status"] == "1=PENDING, 2=PAID, 3=CANCELLED"
    assert cols["amount_cents"] == "Stored in minor units (divide by 100)."
    assert get_column_annotations(ann, table="orders", schema="other")["status"] == "unqualified status note"


def test_annotate_payload_is_noop_without_annotations() -> None:
    payload = {"columns": [{"name": "id"}]}
    annotate_table_payload(payload, AnnotationsConfig(), table="orders", schema="public")
    assert payload == {"columns": [{"name": "id"}]}


# ---------------------------------------------------------------------------
# 2. Enum parsing & column projection helpers
# ---------------------------------------------------------------------------


def test_mysql_enum_parsing() -> None:
    assert _parse_mysql_enum_values("enum('PENDING','PAID')") == ["PENDING", "PAID"]
    assert _parse_mysql_enum_values("set('a','it''s')") == ["a", "it's"]
    assert _parse_mysql_enum_values("varchar(255)") is None


def test_resolve_requested_columns_case_insensitive_dedup_and_errors() -> None:
    assert resolve_requested_columns(["ID", "email", "id"], ["id", "email"], "t") == ["id", "email"]
    with pytest.raises(DatabaseExecutionError) as exc:
        resolve_requested_columns(["nope"], ["id"], "public.t")
    assert "nope" in exc.value.message and "Available columns: id" in (exc.value.hint or "")


# ---------------------------------------------------------------------------
# 3. Schema subgraph traversal & compact DDL
# ---------------------------------------------------------------------------


def _policy(cfg: KacaSQLConfig) -> AccessPolicy:
    return AccessPolicy.from_config(cfg.get_effective_connection("db"))


async def test_subgraph_depth_traversal_and_blocked_tables_hidden() -> None:
    cfg = _config(guardrails={"blocked_tables": ["billing_tokens"]})
    adapter = _GraphAdapter(cfg.get_effective_connection("db"))
    policy = _policy(cfg)

    d0 = await build_schema_subgraph(adapter, policy, targets=[("public", "orders")], depth=0)
    assert [n.table for n in d0.nodes] == ["orders"]

    d1 = await build_schema_subgraph(adapter, policy, targets=[("public", "orders")], depth=1)
    assert {n.table for n in d1.nodes} == {"orders", "users", "order_items"}
    assert "billing_tokens" not in adapter.describe_calls

    d2 = await build_schema_subgraph(adapter, policy, targets=[("public", "orders")], depth=2)
    assert {n.table for n in d2.nodes} == {"orders", "users", "order_items", "products", "audit_events"}
    assert {n.table: n.depth for n in d2.nodes}["products"] == 2
    edge_texts = [e[2] for e in d2.edges]
    assert "public.orders.user_id -> public.users.id" in edge_texts
    assert not any("billing_tokens" in e for e in edge_texts)


async def test_subgraph_max_tables_cap_reports_omitted() -> None:
    cfg = _config(guardrails={"block_credential_tables": False})
    adapter = _GraphAdapter(cfg.get_effective_connection("db"))
    res = await build_schema_subgraph(adapter, _policy(cfg), targets=[("public", "orders")], depth=2, max_tables=2)
    # BFS keeps the target, then the first neighbor in FK order (outbound users first).
    assert [n.table for n in res.nodes] == ["orders", "users"]
    assert res.truncated_by_table_cap is True
    # Every discovered-but-dropped neighbor is reported (sorted): orders' other neighbors at hop 1
    # and users' neighbor at hop 2 — so the agent can request them explicitly.
    assert res.omitted_tables == ["public.audit_events", "public.billing_tokens", "public.order_items"]


def test_compact_ddl_renders_types_keys_enums_and_annotations() -> None:
    cfg = _config(guardrails={"blocked_tables": ["billing_tokens"]}, annotations=ANNOTATIONS)
    eff = cfg.get_effective_connection("db")
    ddl = render_compact_ddl(TABLES["orders"], policy=_policy(cfg), annotations=eff.annotations)
    assert "-- public.orders (table, ~500,000 rows)" in ddl
    assert "-- NOTE: Primary transactional table (qualified)." in ddl
    assert "-- COMMENT: Customer orders" in ddl
    assert "id integer PK NOT NULL DEFAULT nextval('orders_id_seq'::regclass)" in ddl
    assert "user_id integer NOT NULL FK -> public.users.id" in ddl
    assert "status order_status ENUM('PENDING', 'PAID', 'CANCELLED') NOT NULL,  -- 1=PENDING" in ddl
    assert "amount_cents bigint NOT NULL,  -- Stored in minor units" in ddl
    assert "billing_tokens" not in ddl  # FK to blocked table never leaks
    assert "-- indexes: idx_orders_user_status(user_id, status)" in ddl


def test_serialize_subgraph_respects_payload_budget() -> None:
    from kacasql.core.schema_graph import SubgraphNode, SubgraphResult

    cfg = _config()
    eff = cfg.get_effective_connection("db")
    nodes = [SubgraphNode("public", t, 0, TABLES[t]) for t in ("orders", "users", "order_items")]
    payload = serialize_subgraph(
        SubgraphResult(nodes=nodes), policy=_policy(cfg), annotations=eff.annotations, max_payload_bytes=600
    )
    assert payload["table_count"] == 1  # always keeps at least one table
    assert payload["_meta"]["truncation_reason"] == "max_payload_bytes"
    assert payload["omitted_tables"] == ["public.users", "public.order_items"]


def test_parse_table_ref() -> None:
    assert parse_table_ref("orders", "public") == ("public", "orders")
    assert parse_table_ref('"sales"."Orders"', "public") == ("sales", "Orders")


async def test_get_schema_subgraph_tool_end_to_end() -> None:
    cfg = _config(guardrails={"blocked_tables": ["billing_tokens"]}, annotations=ANNOTATIONS)
    mcp, _ = _server(cfg)
    fn = _tool(mcp, "get_schema_subgraph")

    res = await fn(target_tables=["orders"], depth=1)
    assert res["connection_id"] == "db"
    assert res["depth"] == 1
    assert {t["table"] for t in res["tables"]} == {"orders", "users", "order_items"}
    assert "public.order_items.order_id -> public.orders.id" in res["relationships"]
    assert "_meta" not in res

    blocked = await fn(target_tables=["billing_tokens"])
    assert blocked["error_type"] == "access_control_rejected"

    missing = await fn(target_tables=["nope"])
    assert missing["error"] is True and "does not exist" in missing["message"]

    empty = await fn(target_tables=[])
    assert empty["error"] is True

    too_many = await fn(target_tables=[f"t{i}" for i in range(11)])
    assert "maximum is 10" in too_many["message"]


# ---------------------------------------------------------------------------
# 4. Masked sample_rows tool
# ---------------------------------------------------------------------------


async def test_sample_rows_masks_columns_and_values_and_projects_columns() -> None:
    cfg = _config(
        guardrails={"custom_pii_columns": ["email"], "pii_value_presets": ["credit_card"]},
        annotations=ANNOTATIONS,
    )
    mcp, _ = _server(cfg)
    fn = _tool(mcp, "sample_rows")

    res = await fn(table="sample_t", limit=3)
    row = res["rows"][0]
    assert row["email"] == "***MASKED***"
    assert row["notes"] == "card [REDACTED:credit_card]"
    assert res["value_pii_redactions"] == 1
    assert res["sampling_method"] == "limit"  # base-class fallback
    assert res["column_annotations"] == {"email": "Login email."}

    projected = await fn(table="sample_t", columns=["STATUS", "id"])
    assert projected["columns"] == ["status", "id"]
    assert projected["rows"] == [{"status": "PAID", "id": 1}]

    unknown = await fn(table="sample_t", columns=["ghost"])
    assert unknown["error"] is True and "ghost" in unknown["message"]


async def test_sample_rows_blocks_disallowed_tables() -> None:
    cfg = _config(guardrails={"blocked_tables": ["secret_*"], "allowed_schemas": ["public"]})
    mcp, _ = _server(cfg)
    fn = _tool(mcp, "sample_rows")
    assert (await fn(table="secret_keys"))["error_type"] == "access_control_rejected"
    assert (await fn(table="t", schema="private"))["error_type"] == "access_control_rejected"


# ---------------------------------------------------------------------------
# 5. Annotation injection into describe_table / list_tables
# ---------------------------------------------------------------------------


async def test_describe_table_injects_annotations_and_enum_values_only_when_present() -> None:
    mcp, _ = _server(_config(annotations=ANNOTATIONS))
    res = await _tool(mcp, "describe_table")(table="orders")
    assert res["annotation"] == "Primary transactional table (qualified)."
    cols = {c["name"]: c for c in res["columns"]}
    assert cols["status"]["enum_values"] == ["PENDING", "PAID", "CANCELLED"]
    assert cols["status"]["annotation"] == "1=PENDING, 2=PAID, 3=CANCELLED"
    assert "enum_values" not in cols["id"]
    assert "annotation" not in cols["id"]


async def test_describe_table_payload_unchanged_without_annotations() -> None:
    mcp, _ = _server(_config())
    res = await _tool(mcp, "describe_table")(table="users")
    assert "annotation" not in res
    assert all("annotation" not in c and "enum_values" not in c for c in res["columns"])


async def test_list_tables_surfaces_deprecation_annotations() -> None:
    mcp, _ = _server(_config(annotations=ANNOTATIONS))
    res = await _tool(mcp, "list_tables")()
    notes = {t["name"]: t.get("annotation") for t in res["tables"]}
    assert notes["orders_legacy"].startswith("DEPRECATED")


# ---------------------------------------------------------------------------
# 6. Structured query linter & index advisor
# ---------------------------------------------------------------------------

DETAILS = {k: TABLES[k] for k in ("orders", "users", "order_items")}


def _categories(advice: list[dict[str, Any]]) -> list[str]:
    return [a["category"] for a in advice]


def test_advisor_flags_missing_index_on_seq_scanned_filter_column() -> None:
    plan = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Alias": "o", "Plan Rows": 400_000,
                      "Filter": "(amount_cents > 1000)"}}]
    advice = analyze_query_plan(
        sql="SELECT id FROM orders o WHERE o.amount_cents > 1000",
        plan=plan, engine="postgres", dialect="postgres", table_details=DETAILS, scan_row_threshold=100_000,
    )
    missing = [a for a in advice if a["category"] == "missing_index"]
    assert len(missing) == 1
    assert missing[0]["severity"] == "high"
    assert missing[0]["table"] == "public.orders"
    assert "CREATE INDEX idx_orders_amount_cents ON public.orders (amount_cents)" in missing[0]["suggestion"]


def test_advisor_no_missing_index_when_leading_index_exists_or_no_full_scan() -> None:
    seq = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Plan Rows": 400_000}}]
    advice = analyze_query_plan(
        sql="SELECT id FROM orders WHERE user_id = 5", plan=seq, engine="postgres", dialect="postgres",
        table_details=DETAILS,
    )
    assert "missing_index" not in _categories(advice)

    idx = [{"Plan": {"Node Type": "Index Scan", "Relation Name": "orders", "Plan Rows": 3}}]
    advice = analyze_query_plan(
        sql="SELECT id FROM orders WHERE amount_cents = 5", plan=idx, engine="postgres", dialect="postgres",
        table_details=DETAILS,
    )
    assert "missing_index" not in _categories(advice)


def test_advisor_reports_non_leading_composite_and_join_columns() -> None:
    plan = [{"Plan": {"Node Type": "Hash Join", "Plans": [
        {"Node Type": "Seq Scan", "Relation Name": "order_items", "Alias": "oi", "Plan Rows": 2_000_000},
        {"Node Type": "Hash", "Plans": [{"Node Type": "Seq Scan", "Relation Name": "orders", "Alias": "o",
                                          "Plan Rows": 500_000, "Filter": "(status = 'PAID')"}]},
    ]}}]
    advice = analyze_query_plan(
        sql=("SELECT o.id FROM orders o JOIN order_items oi ON oi.order_id = o.id "
             "WHERE o.status = 'PAID'"),
        plan=plan, engine="postgres", dialect="postgres", table_details=DETAILS,
    )
    by_table = {a["table"]: a for a in advice if a["category"] == "missing_index"}
    assert "order_id" in by_table["public.order_items"]["message"]
    assert "join" in by_table["public.order_items"]["message"]
    assert "non-leading" in by_table["public.orders"]["message"]  # status is 2nd col of idx_orders_user_status


def test_advisor_ast_lint_non_sargable_and_leading_wildcard() -> None:
    advice = analyze_query_plan(
        sql="SELECT id FROM users WHERE LOWER(email) = 'a@b.co' OR email LIKE '%@corp.com'",
        plan=None, engine="postgres", dialect="postgres", table_details=DETAILS,
    )
    cats = _categories(advice)
    assert "non_sargable_predicate" in cats
    assert "leading_wildcard_like" in cats


def test_advisor_plan_findings_cast_sort_nested_loop_hash_misestimate() -> None:
    plan = [{"Plan": {"Node Type": "Sort", "Plan Rows": 50_000, "Sort Key": ["o.created_at"],
                      "Sort Space Type": "Disk", "Sort Space Used": 9000, "Plans": [
        {"Node Type": "Nested Loop", "Plan Rows": 50_000, "Plans": [
            {"Node Type": "Seq Scan", "Relation Name": "users", "Plan Rows": 1_000,
             "Filter": "((tenant_id)::numeric = '7'::numeric)"},
            {"Node Type": "Seq Scan", "Relation Name": "orders", "Plan Rows": 500},
        ]},
        {"Node Type": "Hash", "Hash Batches": 4, "Plan Rows": 10},
        {"Node Type": "Index Scan", "Relation Name": "products", "Plan Rows": 10,
         "Actual Rows": 90_000, "Actual Loops": 1},
    ]}}]
    advice = analyze_query_plan(
        sql="SELECT 1 FROM users u JOIN orders o ON o.user_id = u.id ORDER BY o.created_at",
        plan=plan, engine="postgres", dialect="postgres",
    )
    cats = _categories(advice)
    for expected in ("expensive_sort", "nested_loop_full_scan", "implicit_cast", "hash_spill", "row_misestimate"):
        assert expected in cats
    assert advice[0]["severity"] == "high"  # sorted by severity


def test_advisor_mysql_full_scan_in_nested_loop_filesort_and_temp_table() -> None:
    plan = {"query_block": {"ordering_operation": {"using_filesort": True, "grouping_operation": {
        "using_temporary_table": True, "nested_loop": [
            {"table": {"table_name": "o", "access_type": "ALL", "rows_examined_per_scan": 500_000}},
            {"table": {"table_name": "oi", "access_type": "ALL", "rows_examined_per_scan": 2_000_000}},
        ]}}}}
    advice = analyze_query_plan(
        sql=("SELECT o.status, COUNT(*) FROM orders o JOIN order_items oi ON oi.order_id = o.id "
             "WHERE o.amount_cents > 10 GROUP BY o.status ORDER BY o.status"),
        plan=plan, engine="mysql", dialect="mysql", table_details=DETAILS,
    )
    cats = _categories(advice)
    assert "nested_loop_full_scan" in cats
    assert "expensive_sort" in cats
    assert "temporary_table" in cats
    tables = {a.get("table") for a in advice if a["category"] == "missing_index"}
    assert {"public.orders", "public.order_items"} <= tables


def test_advisor_is_fail_safe_on_unparseable_input() -> None:
    assert analyze_query_plan(sql="SELEC broken", plan="not json", engine="postgres", dialect="postgres") == []


async def test_explain_query_tool_returns_advice_and_keeps_legacy_fields() -> None:
    plan = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Plan Rows": 500_000,
                      "Filter": "(amount_cents > 10)"}}]
    mcp, adapters = _server(_config(), plan=plan)
    res = await _tool(mcp, "explain_query")(sql="SELECT id FROM orders WHERE amount_cents > 10")
    assert res["warnings"] == ["legacy warning"]
    assert res["plan"] == plan
    assert any(a["category"] == "missing_index" for a in res["advice"])
    assert adapters[0].describe_calls == ["orders"]

    # Advisor metadata lookups for blocked tables never happen (SQL guard rejects first).
    mcp2, _ = _server(_config(guardrails={"blocked_tables": ["orders"]}), plan=plan)
    blocked = await _tool(mcp2, "explain_query")(sql="SELECT id FROM orders")
    assert blocked["error_type"] == "access_control_rejected"


def test_advisor_ignores_binary_coercible_varchar_to_text_casts() -> None:
    # PostgreSQL renders `varchar_col = 'x'` as `((col)::text = 'x'::text)`; the index stays usable.
    plan = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "users", "Plan Rows": 50,
                      "Filter": "(((email)::text = 'a@b.co'::text) AND ((name)::character varying = 'x'::character varying))"}}]
    # Without metadata and with metadata showing `email` is text: no false positive either way.
    for details in (None, DETAILS):
        advice = analyze_query_plan(
            sql="SELECT id FROM users WHERE email = 'a@b.co'", plan=plan, engine="postgres",
            dialect="postgres", table_details=details,
        )
        assert "implicit_cast" not in _categories(advice)


def test_advisor_flags_real_casts_using_column_types() -> None:
    plan = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Plan Rows": 50,
                      "Filter": "(((id)::text = '42'::text) AND ((status)::text = 'PAID'::text) "
                                "AND ((created_at)::date = '2026-01-01'::date))"}}]

    def flagged_columns(details: dict[str, TableDetail] | None) -> list[str]:
        advice = analyze_query_plan(
            sql="SELECT 1 FROM orders", plan=plan, engine="postgres", dialect="postgres", table_details=details,
        )
        return sorted(
            a["message"].split("'")[1] for a in advice if a["category"] == "implicit_cast"
        )

    # Known types: integer->text and enum->text are real casts; ::date on a timestamptz always is.
    assert flagged_columns(DETAILS) == ["created_at", "id", "status"]
    # Unknown types: only the non-text cast is reported (no false positives on varchar columns).
    assert flagged_columns(None) == ["created_at"]
