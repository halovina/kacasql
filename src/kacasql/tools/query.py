"""Query execution & EXPLAIN MCP tools with v1.1 multi-layer strict read-only guardrails."""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Any

import sqlglot
from mcp.server.mcpserver import MCPServer

from kacasql.core.access_control import AccessPolicy, extract_referenced_tables
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import (
    AccessControlError,
    PlanGuardError,
    SQLGuardError,
    format_error_for_llm,
)
from kacasql.core.formatter import build_truncation_meta, format_query_rows
from kacasql.core.logging_utils import audit_log
from kacasql.core.plan_advisor import analyze_query_plan, referenced_tables_for_advisor
from kacasql.core.plan_guard import (
    build_plan_guard_warning,
    enforce_explain_plan_guard,
    pg_seq_scan_relations,
)
from kacasql.core.sql_guard import validate_read_only_sql

if TYPE_CHECKING:
    from kacasql.adapters.base import BaseDatabaseAdapter, TableDetail

logger = logging.getLogger("kacasql.tools.query")


async def _relation_row_estimates(
    adapter: BaseDatabaseAdapter,
    *,
    plan: Any,
    sql: str,
    dialect: str,
) -> dict[str, int]:
    """Catalog row estimates for every relation a PostgreSQL Seq Scan reads (empty for other engines).

    On lookup failure the guard falls back to plan-only estimates (the v1.1 behavior) and logs a warning.
    """
    if adapter.config.engine == "postgres":
        relations = pg_seq_scan_relations(plan)
    elif adapter.config.engine == "sqlite":
        try:
            relations = sorted(
                {table for _, table in extract_referenced_tables(sqlglot.parse_one(sql, read=dialect)) if table}
            )
        except Exception:
            relations = []
    else:
        return {}
    if not relations:
        return {}
    try:
        # Uncapped: every explicitly qualified schema in the SQL must be considered.
        schemas = sorted(
            {schema for schema, _ in extract_referenced_tables(sqlglot.parse_one(sql, read=dialect)) if schema}
        )
        return await adapter.get_relation_row_estimates(relations, schemas=schemas)
    except Exception as exc:
        logger.warning(
            "Plan guard row-estimate lookup failed (%s); falling back to plan estimates.",
            exc.__class__.__name__,
        )
        return {}


async def _build_advice(
    adapter: BaseDatabaseAdapter,
    policy: AccessPolicy,
    *,
    sql: str,
    plan: Any,
    dialect: str,
) -> list[dict[str, Any]]:
    """Collect index metadata for referenced tables and run the plan advisor (fail-safe)."""
    try:
        # MySQL adapters resolve the "public" placeholder to the active database.
        default_schema = "public"
        details: dict[str, TableDetail] = {}
        for schema_name, table_name in referenced_tables_for_advisor(sql, dialect=dialect):
            try:
                detail = await adapter.describe_table(
                    table=table_name, schema=schema_name or default_schema
                )
                policy.check_table_access(detail.table, schema=detail.schema_name)
            except Exception:
                continue
            details.setdefault(detail.table.lower(), detail)
        return analyze_query_plan(
            sql=sql,
            plan=plan,
            engine=adapter.config.engine,
            dialect=dialect,
            table_details=details,
            scan_row_threshold=adapter.config.scan_row_threshold,
        )
    except Exception as exc:  # advisor must never break explain_query
        logger.warning("Plan advisor failed: %s", exc.__class__.__name__)
        return []


def register_query_tools(mcp: MCPServer, manager: ConnectionManager) -> None:
    """Register strict read-only query and EXPLAIN tools on the FastMCP server."""

    @mcp.tool()
    async def execute_read_query(
        sql: str,
        connection_id: str | None = None,
        max_rows: int | None = None,
    ) -> dict[str, Any]:
        """Execute a single read-only SELECT query with AST validation, access control, EXPLAIN-first guard, READ ONLY transaction, timeout, row/payload caps, and PII masking.

        Args:
            sql: A single read-only SELECT / WITH query.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            max_rows: Maximum number of rows to return (capped at the connection's configured hard_max_rows).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        dialect = "postgres"
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            dialect = adapter.dialect
            policy = AccessPolicy.from_config(adapter.config)

            # Layer 1: AST read-only & access control validation
            validated_sql = validate_read_only_sql(
                sql,
                dialect=dialect,
                access_policy=policy,
                allowed_paths=adapter.config.allowed_paths,
            )

            # Layer 1.5: EXPLAIN-first full table scan guard.
            # Mode `block` (default on prod) rejects; `warn` executes and attaches `plan_guard_warning`;
            # `off` (default elsewhere) skips the pre-flight EXPLAIN entirely.
            guard_mode = adapter.config.full_scan_guard_mode
            plan_guard_warning: dict[str, Any] | None = None
            if guard_mode in ("block", "warn"):
                plan_result = await adapter.explain_query(
                    sql=validated_sql,
                    analyze=False,
                    buffers=False,
                )
                relation_rows = await _relation_row_estimates(
                    adapter, plan=plan_result.plan, sql=validated_sql, dialect=dialect
                )
                if guard_mode == "block":
                    enforce_explain_plan_guard(
                        plan_result.plan,
                        engine=adapter.config.engine,
                        scan_row_threshold=adapter.config.scan_row_threshold,
                        relation_rows=relation_rows,
                    )
                else:
                    plan_guard_warning = build_plan_guard_warning(
                        plan_result.plan,
                        engine=adapter.config.engine,
                        scan_row_threshold=adapter.config.scan_row_threshold,
                        relation_rows=relation_rows,
                    )

            effective_limit = (
                adapter.config.default_max_rows
                if max_rows is None
                else max(1, min(int(max_rows), adapter.config.hard_max_rows))
            )

            # Layer 2: Database READ ONLY transaction + statement_timeout + fetch cap
            raw = await adapter.execute_read_query(sql=validated_sql, max_rows=effective_limit)

            # Layer 3: Column & value PII masking + cell truncation + payload byte budget
            formatted = format_query_rows(
                raw.columns,
                raw.rows,
                masked_patterns=adapter.config.masked_columns,
                max_cell_chars=adapter.config.max_cell_chars,
                max_payload_bytes=adapter.config.max_payload_bytes,
                pii_value_presets=adapter.config.pii_value_presets,
                custom_pii_value_patterns=adapter.config.custom_pii_value_patterns,
            )

            is_truncated = raw.truncated or formatted.truncated_by_payload
            meta = build_truncation_meta(
                truncated_by_rows=raw.truncated,
                truncated_by_payload=formatted.truncated_by_payload,
                returned_rows=len(formatted.rows),
                payload_bytes=formatted.payload_bytes,
                max_rows_applied=effective_limit,
                max_payload_bytes=adapter.config.max_payload_bytes,
            )

            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(formatted.rows),
                detail="plan_guard_warning" if plan_guard_warning else None,
                raw_sql=sql,
                dialect=dialect,
                ast_status="ALLOWED",
                truncated=is_truncated,
                truncation_reason=meta["truncation_reason"] if meta else None,
            )

            response: dict[str, Any] = {
                "connection_id": resolved_id,
                "columns": raw.columns,
                "rows": formatted.rows,
                "row_count": len(formatted.rows),
                "truncated": is_truncated,
                "execution_time_ms": raw.execution_time_ms,
                "masked_columns_applied": formatted.masked_columns_applied,
            }
            if formatted.value_pii_redactions > 0:
                response["value_pii_redactions"] = formatted.value_pii_redactions
            if meta is not None:
                response["_meta"] = meta
            if plan_guard_warning is not None:
                response["plan_guard_warning"] = plan_guard_warning
            return response
        except (SQLGuardError, AccessControlError) as exc:
            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                ast_status="BLOCKED",
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except PlanGuardError as exc:
            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                ast_status="ALLOWED",
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="execute_read_query",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)

    @mcp.tool()
    async def explain_query(
        sql: str,
        connection_id: str | None = None,
        analyze: bool = False,
        buffers: bool = False,
    ) -> dict[str, Any]:
        """Inspect the execution plan of a read-only SELECT query to diagnose slow queries.

        Runs inside a strict READ ONLY transaction with statement_timeout and always rolls back.
        Returns the raw plan, legacy `warnings`, and structured `advice` items (severity, category,
        table, message, suggestion) flagging missing indexes on WHERE/JOIN columns, non-sargable
        predicates, implicit casts, expensive sorts, nested loops over full scans, and spills.

        Args:
            sql: A single read-only SELECT / WITH query (without the EXPLAIN keyword).
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            analyze: Execute the query to gather actual timing and row counts (default False).
            buffers: Include buffer usage statistics (requires analyze=True in PostgreSQL; default False).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        dialect = "postgres"
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            dialect = adapter.dialect
            policy = AccessPolicy.from_config(adapter.config)

            # Layer 1: AST read-only & access control validation
            validated_sql = validate_read_only_sql(
                sql,
                dialect=dialect,
                access_policy=policy,
                allowed_paths=adapter.config.allowed_paths,
            )

            # Layer 2: EXPLAIN inside READ ONLY transaction + ROLLBACK
            result = await adapter.explain_query(
                sql=validated_sql,
                analyze=analyze,
                buffers=buffers,
            )
            audit_log(
                tool="explain_query",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                ast_status="ALLOWED",
            )
            payload = result.model_dump()
            # v1.2: structured query linter & index advisor (additive; never fails the call).
            payload["advice"] = await _build_advice(
                adapter,
                policy,
                sql=validated_sql,
                plan=result.plan,
                dialect=dialect,
            )
            payload["connection_id"] = resolved_id
            return payload
        except (SQLGuardError, AccessControlError) as exc:
            audit_log(
                tool="explain_query",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                ast_status="BLOCKED",
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="explain_query",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                raw_sql=sql,
                dialect=dialect,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)
