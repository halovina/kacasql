"""Data Analyst MCP tools (`analytics` toolset, v2.0): profile_table, check_freshness, compare_schemas."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

from kacasql.core.access_control import AccessPolicy
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import AccessControlError, format_error_for_llm
from kacasql.core.formatter import (
    MASKED_VALUE,
    compile_value_pii_patterns,
    is_column_masked,
    redact_value_pii,
    serialize_value,
    strip_nulls,
    truncate_cell,
)
from kacasql.core.logging_utils import audit_log
from kacasql.core.schema_diff import MAX_COMPARE_TABLES, compare_schemas as run_schema_diff

MAX_PROFILE_TOP_N = 20


def _sanitize_profile_value(
    value: Any,
    *,
    is_masked_col: bool,
    compiled_value_patterns: list[Any],
    max_cell_chars: int,
) -> Any:
    """Apply column-level masking, value-level PII redaction, JSON serialization, and truncation."""
    if value is None:
        return None
    if is_masked_col:
        return MASKED_VALUE
    serialized = serialize_value(value)
    redacted, _ = redact_value_pii(serialized, compiled_value_patterns)
    return truncate_cell(redacted, max_cell_chars)


def register_analytics_tools(mcp: MCPServer, manager: ConnectionManager) -> None:
    """Register v2.0 Data Analyst tools on the MCPServer."""

    @mcp.tool()
    async def profile_table(
        table: str,
        connection_id: str | None = None,
        schema: str = "public",
        columns: list[str] | None = None,
        top_n: int = 5,
    ) -> dict[str, Any]:
        """Profile a table's columns: null %, distinct count, min/max, and top-N frequent values.

        Uses fast catalog statistics on PostgreSQL (`pg_stats`, zero full-table scan) and bounded
        sampling on other engines. Automatically masks PII columns and redacts inline PII values.

        Args:
            table: Table or view name to profile.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            schema: Schema name (default 'public').
            columns: Optional subset of column names to profile (default: all columns).
            top_n: Maximum number of most-frequent values per column (1-20, default 5).
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            safe_top_n = max(1, min(int(top_n), MAX_PROFILE_TOP_N))
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            cfg = adapter.config
            policy = AccessPolicy.from_config(cfg)
            policy.precheck_table_access(table, schema=schema, engine=cfg.engine)

            profile = await adapter.profile_table(
                table=table,
                schema=schema,
                columns=columns or None,
                top_n=safe_top_n,
            )
            policy.check_table_access(profile.table, schema=profile.schema_name)

            compiled_value_patterns = compile_value_pii_patterns(
                cfg.pii_value_presets,
                cfg.custom_pii_value_patterns,
            )

            sanitized_columns: list[dict[str, Any]] = []
            masked_columns_applied: list[str] = []
            for col in profile.profiled_columns:
                masked_col = is_column_masked(col.column, cfg.masked_columns)
                if masked_col:
                    masked_columns_applied.append(col.column)

                sanitized_top: list[dict[str, Any]] = []
                for item in col.top_values[:safe_top_n]:
                    entry = dict(item)
                    if "value" in entry:
                        entry["value"] = _sanitize_profile_value(
                            entry["value"],
                            is_masked_col=masked_col,
                            compiled_value_patterns=compiled_value_patterns,
                            max_cell_chars=cfg.max_cell_chars,
                        )
                    sanitized_top.append(entry)

                col_dict: dict[str, Any] = {
                    "column": col.column,
                    "data_type": col.data_type,
                    "null_fraction": col.null_fraction,
                    "null_percent": col.null_percent,
                    "distinct_count": col.distinct_count,
                    "min_value": _sanitize_profile_value(
                        col.min_value,
                        is_masked_col=masked_col,
                        compiled_value_patterns=compiled_value_patterns,
                        max_cell_chars=cfg.max_cell_chars,
                    ),
                    "max_value": _sanitize_profile_value(
                        col.max_value,
                        is_masked_col=masked_col,
                        compiled_value_patterns=compiled_value_patterns,
                        max_cell_chars=cfg.max_cell_chars,
                    ),
                    "top_values": sanitized_top,
                    "source": col.source,
                }
                if masked_col:
                    col_dict["masked"] = True
                sanitized_columns.append(col_dict)

            audit_log(
                tool="profile_table",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=len(sanitized_columns),
            )
            payload: dict[str, Any] = {
                "connection_id": resolved_id,
                "schema_name": profile.schema_name,
                "table": profile.table,
                "estimated_rows": profile.estimated_rows,
                "stats_last_analyzed": profile.stats_last_analyzed,
                "sample_size": profile.sample_size,
                "source": profile.source,
                "columns": sanitized_columns,
                "masked_columns_applied": masked_columns_applied,
            }
            return strip_nulls(payload)
        except AccessControlError as exc:
            audit_log(
                tool="profile_table",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="profile_table",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)

    @mcp.tool()
    async def check_freshness(
        table: str,
        connection_id: str | None = None,
        schema: str = "public",
        timestamp_column: str | None = None,
    ) -> dict[str, Any]:
        """Check data freshness for a table via MAX(timestamp_column) and last ANALYZE timestamp.

        Automatically detects common timestamp columns (`updated_at`, `modified_at`, `created_at`,
        etc.) when `timestamp_column` is omitted.

        Args:
            table: Table or view name to inspect.
            connection_id: Target connection ID (optional only if exactly 1 connection is configured).
            schema: Schema name (default 'public').
            timestamp_column: Optional explicit timestamp/date column name.
        """
        start = time.perf_counter()
        resolved_id: str | None = connection_id
        try:
            resolved_id = manager.resolve_connection_id(connection_id)
            adapter = await manager.get_adapter(resolved_id)
            cfg = adapter.config
            policy = AccessPolicy.from_config(cfg)
            policy.precheck_table_access(table, schema=schema, engine=cfg.engine)

            result = await adapter.check_freshness(
                table=table,
                schema=schema,
                timestamp_column=timestamp_column,
            )
            policy.check_table_access(result.table, schema=result.schema_name)

            audit_log(
                tool="check_freshness",
                connection_id=resolved_id,
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=1,
            )
            payload = result.model_dump()
            payload["connection_id"] = resolved_id
            return strip_nulls(payload)
        except AccessControlError as exc:
            audit_log(
                tool="check_freshness",
                connection_id=resolved_id,
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="check_freshness",
                connection_id=resolved_id,
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)

    @mcp.tool()
    async def compare_schemas(
        connection_a: str,
        connection_b: str,
        schema_a: str = "public",
        schema_b: str = "public",
        include_views: bool = False,
        max_tables: int = MAX_COMPARE_TABLES,
    ) -> dict[str, Any]:
        """Compare tables, columns, data types, indexes, and row estimates across two connections.

        Ideal for detecting schema drift between environments (e.g., `local_pg` vs `staging_pg`
        or `staging_pg` vs `prod_replica_pg`). Enforces `allowed_schemas` and `blocked_tables`
        independently on both connections.

        Args:
            connection_a: First connection ID (baseline).
            connection_b: Second connection ID (target).
            schema_a: Schema name on connection_a (default 'public').
            schema_b: Schema name on connection_b (default 'public').
            include_views: Include views in comparison (default False).
            max_tables: Maximum common tables to deep-compare (1-50, default 50).
        """
        start = time.perf_counter()
        resolved_a: str | None = connection_a
        resolved_b: str | None = connection_b
        try:
            resolved_a = manager.resolve_connection_id(connection_a)
            resolved_b = manager.resolve_connection_id(connection_b)
            adapter_a = await manager.get_adapter(resolved_a)
            adapter_b = await manager.get_adapter(resolved_b)
            policy_a = AccessPolicy.from_config(adapter_a.config)
            policy_b = AccessPolicy.from_config(adapter_b.config)

            diff = await run_schema_diff(
                adapter_a=adapter_a,
                policy_a=policy_a,
                adapter_b=adapter_b,
                policy_b=policy_b,
                schema_a=schema_a,
                schema_b=schema_b,
                include_views=include_views,
                max_tables=max_tables,
            )
            audit_log(
                tool="compare_schemas",
                connection_id=f"{resolved_a}..{resolved_b}",
                status="ok",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                row_count=diff["common_tables_inspected"],
            )
            return strip_nulls(diff)
        except AccessControlError as exc:
            audit_log(
                tool="compare_schemas",
                connection_id=f"{resolved_a}..{resolved_b}",
                status="blocked",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                block_reason=exc.message,
                detail=exc.message,
            )
            return format_error_for_llm(exc)
        except Exception as exc:
            audit_log(
                tool="compare_schemas",
                connection_id=f"{resolved_a}..{resolved_b}",
                status="error",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                detail=exc.__class__.__name__,
            )
            return format_error_for_llm(exc)
