"""Comprehensive unit tests for KacaSQL v1.1 Production Guardrails & Performance Protection."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from kacasql.adapters.base import (
    BaseDatabaseAdapter,
    DatabaseOverview,
    ExplainResult,
    ForeignKeyInfo,
    InboundForeignKeyInfo,
    RawQueryResult,
    RelationshipInfo,
    SchemaInfo,
    SchemaSearchMatch,
    TableDetail,
    TableInfo,
)
from kacasql.core.access_control import AccessPolicy
from kacasql.core.audit import (
    LocalAuditWriter,
    configure_audit_writer,
    redact_sql_literals,
)
from kacasql.core.config import (
    AuditConfig,
    KacaSQLConfig,
    PIIValuePatternConfig,
    load_config,
)
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import AccessControlError, ConfigError, PlanGuardError
from kacasql.core.formatter import build_truncation_meta, format_query_rows
from kacasql.core.plan_guard import (
    enforce_explain_plan_guard,
    inspect_explain_plan,
    pg_seq_scan_relations,
)
from kacasql.core.sql_guard import validate_read_only_sql
from kacasql.server import create_server


# ---------------------------------------------------------------------------
# 1. Config Schema & Backward Compatibility
# ---------------------------------------------------------------------------


def test_config_v1_1_guardrails_block_and_env_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = tmp_path / "connections.yaml"
    cfg_file.write_text(
        """
defaults:
  audit_log_path: ~/.kacasql/audit.jsonl
  audit_redact_sql_literals: true
  guardrails:
    timeout_ms: 12000
    max_rows: 150
    max_payload_bytes: 40960
    scan_row_threshold: 50000
    pii_value_presets: ["credit_card"]
    blocked_tables: ["global_secret"]

connections:
  dev_pg:
    engine: postgres
    dsn_env: DEV_DSN
    environment: dev
  prod_pg:
    engine: postgres
    dsn_env: PROD_DSN
    environment: prod
    guardrails:
      timeout_ms: 4500
      max_rows: 100
      allowed_schemas: ["public", "analytics"]
      blocked_tables: ["billing_tokens", "private.*"]
      custom_pii_columns: ["npwp", "mother_maiden_name"]
      pii_value_presets: ["jwt", "id_nik"]
      custom_pii_value_patterns:
        - name: "kaca_key"
          pattern: "kaca_live_[A-Za-z0-9]{16,}"
  legacy_pg:
    engine: postgres
    dsn_env: LEGACY_DSN
    environment: staging
    query_timeout_sec: 9
    hard_max_rows: 80
    masked_columns: ["custom_secret"]
""",
        encoding="utf-8",
    )

    monkeypatch.delenv("KACASQL_AUDIT_LOG", raising=False)
    cfg = load_config(cfg_file)

    dev = cfg.get_effective_connection("dev_pg")
    assert dev.timeout_ms == 12000
    assert dev.query_timeout_sec == 12
    assert dev.hard_max_rows == 150
    assert dev.max_payload_bytes == 40960
    assert dev.scan_row_threshold == 50000
    assert dev.block_full_table_scan is False  # non-prod default
    assert dev.blocked_tables == [
        "*token*",
        "*credential*",
        "*signing_key*",
        "password_*",
        "global_secret",
    ]
    assert dev.pii_value_presets == ["credit_card"]

    prod = cfg.get_effective_connection("prod_pg")
    assert prod.timeout_ms == 4500
    assert prod.query_timeout_sec == 5
    assert prod.hard_max_rows == 100
    assert prod.block_full_table_scan is True  # environment: prod safe default
    assert prod.allowed_schemas == ["public", "analytics"]
    assert prod.blocked_tables == [
        "*token*",
        "*credential*",
        "*signing_key*",
        "password_*",
        "global_secret",
        "billing_tokens",
        "private.*",
    ]
    assert "npwp" in prod.masked_columns
    assert "mother_maiden_name" in prod.masked_columns
    assert prod.pii_value_presets == ["credit_card", "jwt", "id_nik"]
    assert [p.name for p in prod.custom_pii_value_patterns] == ["kaca_key"]

    legacy = cfg.get_effective_connection("legacy_pg")
    assert legacy.timeout_ms == 9000
    assert legacy.query_timeout_sec == 9
    assert legacy.hard_max_rows == 80
    assert legacy.block_full_table_scan is False
    assert "custom_secret" in legacy.masked_columns

    audit_cfg = cfg.get_audit_config()
    assert audit_cfg.audit_log_path == "~/.kacasql/audit.jsonl"
    assert audit_cfg.redact_sql_literals is True


def test_config_rejects_invalid_pii_preset_and_redos_regex(tmp_path: Path) -> None:
    bad_preset = tmp_path / "bad_preset.yaml"
    bad_preset.write_text(
        """
connections:
  db:
    engine: postgres
    dsn_env: DB_DSN
    guardrails:
      pii_value_presets: ["nonexistent_preset"]
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Unknown pii_value_presets"):
        load_config(bad_preset)

    bad_redos = tmp_path / "bad_redos.yaml"
    bad_redos.write_text(
        """
connections:
  db:
    engine: postgres
    dsn_env: DB_DSN
    guardrails:
      custom_pii_value_patterns:
        - name: "evil"
          pattern: "(a+)+$"
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="nested quantifiers"):
        load_config(bad_redos)


# ---------------------------------------------------------------------------
# 2. Granular Access Control (Allowlist / Blocklist) & AST Bypass Prevention
# ---------------------------------------------------------------------------


def test_sql_guard_access_control_blocks_tables_schemas_and_ctes() -> None:
    policy = AccessPolicy(
        allowed_schemas=frozenset({"public", "analytics"}),
        blocked_tables=("billing_tokens", "audit_*", "analytics.secret_*"),
        default_schema="public",
    )

    # Permitted queries (including CTE whose alias is NOT a real table)
    assert validate_read_only_sql(
        "WITH billing_tokens AS (SELECT id FROM public.orders) SELECT * FROM billing_tokens",
        dialect="postgres",
        access_policy=policy,
    )
    assert validate_read_only_sql(
        "SELECT o.id FROM orders o JOIN analytics.daily_metrics m ON o.id = m.order_id",
        dialect="postgres",
        access_policy=policy,
    )

    # Blocked table directly, case-folded / quoted, in subquery, in CTE body, or glob match
    blocked_queries = [
        "SELECT * FROM billing_tokens",
        'SELECT * FROM "Billing_Tokens"',
        "SELECT * FROM public.audit_logs",
        "SELECT * FROM analytics.secret_keys",
        "WITH cte AS (SELECT * FROM billing_tokens) SELECT * FROM cte",
        "SELECT * FROM orders WHERE id IN (SELECT order_id FROM audit_events)",
        "SELECT * FROM private.users",  # disallowed schema
        "SELECT * FROM pg_catalog.pg_tables",  # catalog bypass blocked when allowed_schemas set
        "SELECT * FROM information_schema.tables",
    ]
    for q in blocked_queries:
        with pytest.raises(AccessControlError):
            validate_read_only_sql(q, dialect="postgres", access_policy=policy)


def test_mysql_unqualified_table_requires_schema_when_allowed_schemas_set() -> None:
    policy = AccessPolicy(
        allowed_schemas=frozenset({"app_db"}),
        blocked_tables=("payment_secrets",),
        default_schema="",
    )
    with pytest.raises(AccessControlError, match="schema-qualified"):
        validate_read_only_sql("SELECT * FROM users", dialect="mysql", access_policy=policy)

    assert validate_read_only_sql("SELECT * FROM `app_db`.`users`", dialect="mysql", access_policy=policy)

    with pytest.raises(AccessControlError):
        validate_read_only_sql("SELECT * FROM `app_db`.`payment_secrets`", dialect="mysql", access_policy=policy)


def test_access_policy_filters_discovery_and_relationships() -> None:
    policy = AccessPolicy(
        allowed_schemas=frozenset({"public"}),
        blocked_tables=("audit_*",),
        default_schema="public",
    )
    schemas = [SchemaInfo(name="public"), SchemaInfo(name="private")]
    assert [s.name for s in policy.filter_schemas(schemas)] == ["public"]

    tables = [
        TableInfo(schema_name="public", name="users", table_type="table"),
        TableInfo(schema_name="public", name="audit_logs", table_type="table"),
        TableInfo(schema_name="private", name="orders", table_type="table"),
    ]
    assert [t.name for t in policy.filter_tables(tables)] == ["users"]

    matches = [
        SchemaSearchMatch(schema_name="public", table="users", match_type="table"),
        SchemaSearchMatch(schema_name="public", table="audit_logs", match_type="table"),
    ]
    assert [m.table for m in policy.filter_search_matches(matches)] == ["users"]

    rel = RelationshipInfo(
        schema_name="public",
        table="users",
        outbound=[
            ForeignKeyInfo(
                constraint_name="fk1",
                column="a",
                ref_schema="private",
                ref_table="tenants",
                ref_column="id",
            )
        ],
        inbound=[
            InboundForeignKeyInfo(
                constraint_name="fk2",
                from_schema="public",
                from_table="audit_logs",
                from_column="user_id",
                to_column="id",
            )
        ],
    )
    filtered = policy.filter_relationships(rel)
    assert filtered.outbound == []
    assert filtered.inbound == []


# ---------------------------------------------------------------------------
# 3. Value-Level PII Redaction & Payload Byte Truncation
# ---------------------------------------------------------------------------


def test_value_level_pii_redaction_presets_and_custom_regex() -> None:
    fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    rows = [
        [
            "Customer NIK 3201123456789012 NPWP 01.234.567.8-901.000",
            {
                "note": f"Token {fake_jwt} card 4111-2222-3333-4444 email budi@example.com",
                "api_key": "kaca_live_AbCdEfGhIjKlMnOpQrStUvWx",
            },
        ]
    ]
    res = format_query_rows(
        ["notes", "metadata"],
        rows,
        masked_patterns=[],
        pii_value_presets=["credit_card", "jwt", "id_nik", "id_npwp", "email"],
        custom_pii_value_patterns=[
            PIIValuePatternConfig(name="kaca_key", pattern=r"kaca_live_[A-Za-z0-9]{16,}")
        ],
    )
    assert res.value_pii_redactions == 6
    assert "[REDACTED:id_nik]" in res.rows[0]["notes"]
    assert "[REDACTED:id_npwp]" in res.rows[0]["notes"]
    assert "3201123456789012" not in res.rows[0]["notes"]
    meta_col = res.rows[0]["metadata"]
    assert "[REDACTED:jwt]" in meta_col["note"]
    assert "[REDACTED:credit_card]" in meta_col["note"]
    assert "[REDACTED:email]" in meta_col["note"]
    assert meta_col["api_key"] == "[REDACTED:kaca_key]"


def test_payload_byte_budget_truncation_and_meta() -> None:
    rows = [[i, "x" * 300] for i in range(20)]
    res = format_query_rows(
        ["id", "payload"],
        rows,
        masked_patterns=[],
        max_cell_chars=1000,
        max_payload_bytes=1200,
    )
    assert res.truncated_by_payload is True
    assert 1 <= len(res.rows) < 20
    assert res.payload_bytes <= 1200

    meta = build_truncation_meta(
        truncated_by_rows=False,
        truncated_by_payload=res.truncated_by_payload,
        returned_rows=len(res.rows),
        payload_bytes=res.payload_bytes,
        max_rows_applied=50,
        max_payload_bytes=1200,
    )
    assert meta is not None
    assert meta["truncated"] is True
    assert meta["truncation_reason"] == "max_payload_bytes"
    assert "max_payload_bytes" in meta["hint"]


# ---------------------------------------------------------------------------
# 4. EXPLAIN-First Plan Guard (PostgreSQL & MySQL)
# ---------------------------------------------------------------------------


def test_plan_guard_postgres_seq_scan_parallel_and_limit_aware() -> None:
    # 1. Plain Seq Scan above threshold -> blocked
    pg_seq_plan = [
        {
            "Plan": {
                "Node Type": "Seq Scan",
                "Relation Name": "events",
                "Schema": "public",
                "Plan Rows": 250000,
                "Filter": "(lower(email) = 'a@b.com')",
            }
        }
    ]
    with pytest.raises(PlanGuardError) as exc_info:
        enforce_explain_plan_guard(pg_seq_plan, engine="postgres", scan_row_threshold=100_000)
    assert exc_info.value.offending_scans[0]["table"] == "events"
    assert exc_info.value.offending_scans[0]["estimated_rows"] == 250000

    # 2. Parallel Seq Scan under Gather (40k per worker * 4 total = 160k >= 100k) -> blocked
    pg_parallel_plan = [
        {
            "Plan": {
                "Node Type": "Gather",
                "Workers Planned": 3,
                "Plan Rows": 160000,
                "Plans": [
                    {
                        "Node Type": "Seq Scan",
                        "Parallel Aware": True,
                        "Relation Name": "logs",
                        "Plan Rows": 40000,
                    }
                ],
            }
        }
    ]
    findings = inspect_explain_plan(pg_parallel_plan, engine="postgres", scan_row_threshold=100_000)
    assert len(findings) == 1
    assert findings[0].scan_type == "Parallel Seq Scan"
    assert findings[0].estimated_rows == 160000

    # 3. Limit-aware safe exception: `SELECT * FROM events LIMIT 5` (no Filter, no Sort) -> allowed!
    pg_safe_limit_plan = [
        {
            "Plan": {
                "Node Type": "Limit",
                "Plan Rows": 5,
                "Plans": [
                    {
                        "Node Type": "Seq Scan",
                        "Relation Name": "events",
                        "Plan Rows": 500000,
                    }
                ],
            }
        }
    ]
    assert inspect_explain_plan(pg_safe_limit_plan, engine="postgres", scan_row_threshold=100_000) == []

    # 4. Limit + Filter on Seq Scan -> still scans potentially all rows -> blocked!
    pg_limit_filter_plan = [
        {
            "Plan": {
                "Node Type": "Limit",
                "Plan Rows": 5,
                "Plans": [
                    {
                        "Node Type": "Seq Scan",
                        "Relation Name": "events",
                        "Plan Rows": 500000,
                        "Filter": "(status = 'rare')",
                    }
                ],
            }
        }
    ]
    assert len(inspect_explain_plan(pg_limit_filter_plan, engine="postgres", scan_row_threshold=100_000)) == 1

    # 5. Limit + Sort + Seq Scan -> blocking Sort invalidates Limit exception -> blocked!
    pg_limit_sort_plan = [
        {
            "Plan": {
                "Node Type": "Limit",
                "Plan Rows": 5,
                "Plans": [
                    {
                        "Node Type": "Sort",
                        "Plan Rows": 500000,
                        "Plans": [
                            {
                                "Node Type": "Seq Scan",
                                "Relation Name": "events",
                                "Plan Rows": 500000,
                            }
                        ],
                    }
                ],
            }
        }
    ]
    assert len(inspect_explain_plan(pg_limit_sort_plan, engine="postgres", scan_row_threshold=100_000)) == 1


def test_plan_guard_postgres_uses_scanned_rows_not_post_filter_rows() -> None:
    # Selective filter: the Seq Scan READS 200k rows but only ~40k survive the Filter.
    selective = [{"Plan": {"Node Type": "Seq Scan", "Relation Name": "user_events", "Plan Rows": 40_000,
                           "Filter": "((event_type)::text = 'checkout'::text)"}}]

    # v1.1 behavior is unchanged when no catalog estimates are supplied.
    assert inspect_explain_plan(selective, engine="postgres", scan_row_threshold=100_000) == []

    findings = inspect_explain_plan(
        selective, engine="postgres", scan_row_threshold=100_000, relation_rows={"USER_EVENTS": 200_000}
    )
    assert len(findings) == 1
    scan = findings[0].to_dict()
    assert scan["estimated_rows"] == 200_000
    assert scan["estimated_output_rows"] == 40_000
    assert scan["filter"] == "((event_type)::text = 'checkout'::text)"

    with pytest.raises(PlanGuardError) as exc:
        enforce_explain_plan_guard(
            selective, engine="postgres", scan_row_threshold=100_000, relation_rows={"user_events": 200_000}
        )
    assert "~200,000 rows" in exc.value.message
    assert exc.value.offending_scans[0]["estimated_output_rows"] == 40_000

    # Small tables, unknown (-1/0) statistics and unrelated relations never block.
    for rows in ({"user_events": 5_000}, {"user_events": -1}, {"user_events": 0}, {"orders": 9_999_999}):
        assert inspect_explain_plan(
            selective, engine="postgres", scan_row_threshold=100_000, relation_rows=rows
        ) == [], rows

    # Limit-aware exception still applies to unfiltered peeks on huge tables.
    peek = [{"Plan": {"Node Type": "Limit", "Plan Rows": 5, "Plans": [
        {"Node Type": "Seq Scan", "Relation Name": "user_events", "Plan Rows": 200_000}]}}]
    assert inspect_explain_plan(
        peek, engine="postgres", scan_row_threshold=100_000, relation_rows={"user_events": 200_000}
    ) == []

    # v1.2: a filtered scan under a small LIMIT is exempt when the rows read before the LIMIT is
    # satisfied (limit / selectivity = 5 * 200k / 40k = 25) stay under the threshold.
    filtered_peek = [{"Plan": {"Node Type": "Limit", "Plan Rows": 5, "Plans": [
        {"Node Type": "Seq Scan", "Relation Name": "user_events", "Plan Rows": 40_000,
         "Filter": "(event_type = 'checkout')"}]}}]
    assert inspect_explain_plan(
        filtered_peek, engine="postgres", scan_row_threshold=100_000, relation_rows={"user_events": 200_000}
    ) == []
    # ...but without catalog estimates the selectivity is unknown: not exempt (v1.1 behaviour).
    assert len(inspect_explain_plan(
        filtered_peek, engine="postgres", scan_row_threshold=30_000, relation_rows=None
    )) == 1

    # MySQL ignores relation_rows (its plans already report rows examined per scan).
    mysql_ref = {"query_block": {"table": {"table_name": "user_events", "access_type": "ref",
                                           "rows_examined_per_scan": 3}}}
    assert inspect_explain_plan(
        mysql_ref, engine="mysql", scan_row_threshold=100_000, relation_rows={"user_events": 200_000}
    ) == []


def test_pg_seq_scan_relations_collects_distinct_scanned_tables() -> None:
    plan = [{"Plan": {"Node Type": "Hash Join", "Plans": [
        {"Node Type": "Seq Scan", "Relation Name": "orders"},
        {"Node Type": "Hash", "Plans": [
            {"Node Type": "Seq Scan", "Relation Name": "users"},
            {"Node Type": "Index Scan", "Relation Name": "products"},
            {"Node Type": "Seq Scan", "Relation Name": "orders"},
        ]},
    ]}}]
    assert pg_seq_scan_relations(plan) == ["orders", "users"]
    assert pg_seq_scan_relations(None) == []


def test_plan_guard_mysql_all_and_index_scans() -> None:
    mysql_all_plan = {
        "query_block": {
            "table": {
                "table_name": "transactions",
                "access_type": "ALL",
                "rows_examined_per_scan": 300000,
                "attached_condition": "(`transactions`.`amount` > 100)",
            }
        }
    }
    with pytest.raises(PlanGuardError) as exc_info:
        enforce_explain_plan_guard(mysql_all_plan, engine="mysql", scan_row_threshold=100_000)
    assert exc_info.value.offending_scans[0]["table"] == "transactions"
    assert exc_info.value.offending_scans[0]["scan_type"] == "MySQL ALL scan"

    mysql_ref_plan = {
        "query_block": {
            "table": {
                "table_name": "transactions",
                "access_type": "ref",
                "rows_examined_per_scan": 10,
            }
        }
    }
    assert inspect_explain_plan(mysql_ref_plan, engine="mysql", scan_row_threshold=100_000) == []


# ---------------------------------------------------------------------------
# 5. Privacy-First Local JSONL Audit Trail
# ---------------------------------------------------------------------------


def test_redact_sql_literals_and_local_jsonl_audit_writer(tmp_path: Path) -> None:
    redacted = redact_sql_literals(
        "SELECT id, email FROM users WHERE nik = '3201123456789012' AND age > 25 LIMIT 10",
        dialect="postgres",
    )
    assert "3201123456789012" not in redacted
    assert "25" not in redacted
    assert redacted == "SELECT id, email FROM users WHERE nik = ? AND age > ? LIMIT ?"
    # Same template (and therefore same sql_hash) regardless of engine dialect.
    assert redact_sql_literals(
        "SELECT id, email FROM users WHERE nik = '3201123456789012' AND age > 25 LIMIT 10",
        dialect="mysql",
    ) == redacted

    # Malformed SQL fallback still strips string literals & long numbers
    malformed = redact_sql_literals("SELECT * FROM ??? WHERE secret = 'my_super_secret' AND pin = 123456")
    assert "my_super_secret" not in malformed
    assert "123456" not in malformed

    audit_file = tmp_path / "nested" / "audit.jsonl"
    writer = LocalAuditWriter(
        AuditConfig(audit_log_path=str(audit_file), redact_sql_literals=True, max_bytes=10_240)
    )
    writer.write_record({"tool": "execute_read_query", "status": "ok", "sql_template": redacted})

    assert audit_file.exists()
    if os.name == "posix":
        mode = stat.S_IMODE(audit_file.stat().st_mode)
        assert mode == 0o600

    lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["tool"] == "execute_read_query"
    assert "3201123456789012" not in parsed["sql_template"]


# ---------------------------------------------------------------------------
# 6. End-to-End Tool Integration with Mock Adapter
# ---------------------------------------------------------------------------


class _FakeAdapter(BaseDatabaseAdapter):
    dialect = "postgres"

    def __init__(self, config: Any, *, explain_plan: Any = None, raw_result: RawQueryResult | None = None) -> None:
        super().__init__(config)
        self._explain_plan = explain_plan
        self._raw_result = raw_result or RawQueryResult(
            columns=["id", "notes"],
            rows=[[1, "NIK 3201123456789012"]],
            truncated=False,
            execution_time_ms=2.5,
        )

    async def close(self) -> None:
        return None

    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        return [SchemaInfo(name="public"), SchemaInfo(name="private")]

    async def list_tables(self, *, schema: str = "public", include_views: bool = True) -> list[TableInfo]:
        return [
            TableInfo(schema_name=schema, name="orders", table_type="table"),
            TableInfo(schema_name=schema, name="billing_tokens", table_type="table"),
        ]

    async def search_schema(self, *, query: str, schema: str | None = None, limit: int = 30) -> list[SchemaSearchMatch]:
        return []

    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        return TableDetail(schema_name=schema, table=table, columns=[])

    async def get_table_relationships(self, *, table: str, schema: str = "public") -> RelationshipInfo:
        return RelationshipInfo(schema_name=schema, table=table)

    async def get_table_sample(self, *, table: str, schema: str = "public", limit: int = 5) -> RawQueryResult:
        return self._raw_result

    async def execute_read_query(self, *, sql: str, max_rows: int = 50) -> RawQueryResult:
        return self._raw_result

    async def explain_query(self, *, sql: str, analyze: bool = False, buffers: bool = False) -> ExplainResult:
        return ExplainResult(plan=self._explain_plan, execution_time_ms=1.1, warnings=[])

    async def get_overview(self) -> DatabaseOverview:
        return DatabaseOverview(
            connection_id=self.config.connection_id,
            engine="postgres",
            version="PostgreSQL 16",
            database_name="app",
            timezone="UTC",
            schemas=[SchemaInfo(name="public"), SchemaInfo(name="private")],
        )


@pytest.mark.asyncio
async def test_mcp_tools_enforce_v1_1_guardrails_end_to_end(tmp_path: Path) -> None:
    audit_path = tmp_path / "e2e_audit.jsonl"
    cfg = KacaSQLConfig.model_validate(
        {
            "defaults": {"audit_log_path": str(audit_path), "audit_redact_sql_literals": True},
            "connections": {
                "prod_db": {
                    "engine": "postgres",
                    "dsn_env": "PROD_DSN",
                    "environment": "prod",
                    "guardrails": {
                        "allowed_schemas": ["public"],
                        "blocked_tables": ["billing_tokens"],
                        "scan_row_threshold": 1000,
                        "pii_value_presets": ["id_nik"],
                    },
                }
            },
        }
    )
    configure_audit_writer(cfg.get_audit_config())

    plan_holder: dict[str, Any] = {
        "plan": [{"Plan": {"Node Type": "Index Scan", "Relation Name": "orders", "Plan Rows": 10}}]
    }

    def factory(effective_cfg: Any) -> BaseDatabaseAdapter:
        adapter = _FakeAdapter(effective_cfg, explain_plan=plan_holder["plan"])
        # Dynamic plan lookup so we can switch plan between calls
        async def _dynamic_explain(*, sql: str, analyze: bool = False, buffers: bool = False) -> ExplainResult:
            return ExplainResult(plan=plan_holder["plan"], execution_time_ms=1.0, warnings=[])

        adapter.explain_query = _dynamic_explain  # type: ignore[method-assign]
        return adapter

    manager = ConnectionManager(cfg, adapter_factory=factory)
    mcp = create_server(manager)

    try:
        # 1. list_tables hides blocked table `billing_tokens`
        list_tables_fn = mcp._tool_manager.get_tool("list_tables").fn
        tables_res = await list_tables_fn(connection_id="prod_db", schema="public")
        assert [t["name"] for t in tables_res["tables"]] == ["orders"]

        # 2. describe_table rejects blocked table
        describe_fn = mcp._tool_manager.get_tool("describe_table").fn
        blocked_desc = await describe_fn(table="billing_tokens", connection_id="prod_db", schema="public")
        assert blocked_desc["error"] is True
        assert blocked_desc["error_type"] == "access_control_rejected"

        # 3. execute_read_query succeeds on indexed plan & masks value-level NIK
        exec_fn = mcp._tool_manager.get_tool("execute_read_query").fn
        ok_res = await exec_fn(
            sql="SELECT id, notes FROM public.orders WHERE id = 42",
            connection_id="prod_db",
        )
        assert ok_res["row_count"] == 1
        assert ok_res["rows"][0]["notes"] == "NIK [REDACTED:id_nik]"
        assert ok_res["value_pii_redactions"] == 1

        # 4. execute_read_query blocks when EXPLAIN returns large Seq Scan
        plan_holder["plan"] = [
            {"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Plan Rows": 50000}}
        ]
        plan_blocked = await exec_fn(
            sql="SELECT id, notes FROM public.orders WHERE notes LIKE '%abc%'",
            connection_id="prod_db",
        )
        assert plan_blocked["error"] is True
        assert plan_blocked["error_type"] == "plan_guard_rejected"
        assert plan_blocked["offending_scans"][0]["table"] == "orders"

        # 5. Audit JSONL file recorded redacted SQL (no literal '42' or '%abc%')
        entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        assert len(entries) >= 4
        query_entries = [e for e in entries if e["tool"] == "execute_read_query"]
        assert len(query_entries) == 2
        assert "sql_template" in query_entries[0]
        assert "42" not in query_entries[0]["sql_template"]
        assert query_entries[1]["status"] == "blocked"
        assert query_entries[1]["ast_status"] == "ALLOWED"
    finally:
        configure_audit_writer(None)


def _filtered_limit_plan(limit: int, matched: int) -> list[dict[str, Any]]:
    return [{"Plan": {"Node Type": "Limit", "Plan Rows": limit, "Plans": [
        {"Node Type": "Seq Scan", "Relation Name": "user_events", "Plan Rows": matched,
         "Filter": "(event_type = 'x')"}]}}]


@pytest.mark.parametrize(
    ("limit", "matched", "allowed"),
    [
        (5, 40_000, True),       # reads ~25 rows
        (50, 40_000, True),      # reads ~250 rows
        (5, 5, False),           # rare value: ~all 200k rows read before 5 matches
        (5, 0, False),           # planner expects no match: whole table read
        (30_000, 40_000, False), # reads ~150k rows > threshold
    ],
)
def test_filtered_limit_exemption_uses_selectivity(limit: int, matched: int, allowed: bool) -> None:
    found = inspect_explain_plan(
        _filtered_limit_plan(limit, matched),
        engine="postgres",
        scan_row_threshold=100_000,
        relation_rows={"user_events": 200_000},
    )
    assert (found == []) is allowed


def test_filtered_limit_exemption_requires_limit_to_cut_the_scan_short() -> None:
    """Real PG 16 plan for a rare value: Limit/Gather `Plan Rows` = 1 = min(LIMIT 5, expected matches)."""
    rare_parallel = [{"Plan": {"Node Type": "Limit", "Plan Rows": 1, "Plans": [
        {"Node Type": "Gather", "Plan Rows": 1, "Workers Planned": 2, "Plans": [
            {"Node Type": "Seq Scan", "Parallel Aware": True, "Relation Name": "user_events",
             "Plan Rows": 1, "Filter": "((event_type)::text = 'refund'::text)"}]}]}}]
    found = inspect_explain_plan(
        rare_parallel, engine="postgres", scan_row_threshold=100_000, relation_rows={"user_events": 200_000}
    )
    assert [f.estimated_rows for f in found] == [200_000]


def test_filtered_limit_exemption_does_not_cross_blocking_operators() -> None:
    sorted_plan = [{"Plan": {"Node Type": "Limit", "Plan Rows": 5, "Plans": [
        {"Node Type": "Sort", "Plan Rows": 40_000, "Plans": [
            {"Node Type": "Seq Scan", "Relation Name": "user_events", "Plan Rows": 40_000,
             "Filter": "(event_type = 'x')"}]}]}}]
    assert len(inspect_explain_plan(
        sorted_plan, engine="postgres", scan_row_threshold=100_000, relation_rows={"user_events": 200_000}
    )) == 1


def test_build_plan_guard_warning_mirrors_block_detection() -> None:
    from kacasql.core.plan_guard import build_plan_guard_warning

    rare = _filtered_limit_plan(5, 5)
    warning = build_plan_guard_warning(
        rare, engine="postgres", scan_row_threshold=100_000, relation_rows={"user_events": 200_000}
    )
    assert warning is not None
    assert "would be blocked in `block` mode" in warning["message"]
    assert warning["offending_scans"][0]["table"] == "user_events"
    assert warning["offending_scans"][0]["estimated_rows"] == 200_000
    assert "describe_table" in warning["hint"]
    with pytest.raises(PlanGuardError) as exc:
        enforce_explain_plan_guard(
            rare, engine="postgres", scan_row_threshold=100_000, relation_rows={"user_events": 200_000}
        )
    assert exc.value.offending_scans == warning["offending_scans"]

    assert build_plan_guard_warning(
        _filtered_limit_plan(5, 40_000), engine="postgres", scan_row_threshold=100_000,
        relation_rows={"user_events": 200_000},
    ) is None


def _mode_cfg(conn_guardrails: dict[str, Any] | None = None, *, environment: str = "prod",
              default_guardrails: dict[str, Any] | None = None) -> KacaSQLConfig:
    conn: dict[str, Any] = {"engine": "postgres", "dsn_env": "X_DSN", "environment": environment}
    if conn_guardrails is not None:
        conn["guardrails"] = conn_guardrails
    defaults: dict[str, Any] = {}
    if default_guardrails is not None:
        defaults["guardrails"] = default_guardrails
    return KacaSQLConfig.model_validate({"defaults": defaults, "connections": {"db": conn}})


@pytest.mark.parametrize(
    ("environment", "conn_guardrails", "default_guardrails", "mode"),
    [
        ("prod", None, None, "block"),
        ("staging", None, None, "off"),
        ("local", None, None, "off"),
        ("prod", {"block_full_table_scan": False}, None, "off"),      # legacy bool still works
        ("local", {"block_full_table_scan": True}, None, "block"),
        ("prod", {"full_scan_guard_mode": "warn"}, None, "warn"),
        ("local", {"full_scan_guard_mode": "warn"}, None, "warn"),
        ("prod", None, {"full_scan_guard_mode": "warn"}, "warn"),     # defaults level
        ("prod", None, {"block_full_table_scan": False}, "off"),
        ("prod", {"full_scan_guard_mode": "block"}, {"full_scan_guard_mode": "off"}, "block"),  # conn wins
        ("prod", {"block_full_table_scan": True}, {"full_scan_guard_mode": "warn"}, "block"),
    ],
)
def test_full_scan_guard_mode_resolution(
    environment: str, conn_guardrails: Any, default_guardrails: Any, mode: str
) -> None:
    eff = _mode_cfg(conn_guardrails, environment=environment,
                    default_guardrails=default_guardrails).get_effective_connection("db")
    assert eff.full_scan_guard_mode == mode
    assert eff.block_full_table_scan is (mode == "block")  # legacy field kept in sync


def test_full_scan_guard_mode_rejects_conflicting_and_invalid_values() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="full_scan_guard_mode"):
        _mode_cfg({"full_scan_guard_mode": "warn", "block_full_table_scan": True})
    with pytest.raises(ValidationError):
        _mode_cfg({"full_scan_guard_mode": "audit"})
