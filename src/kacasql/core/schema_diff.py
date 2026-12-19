"""Engine-agnostic schema comparison across two KacaSQL connections (v2.0)."""

from __future__ import annotations

import asyncio
from typing import Any

from kacasql.adapters.base import BaseDatabaseAdapter, TableDetail, TableInfo
from kacasql.core.access_control import AccessPolicy

MAX_COMPARE_TABLES = 50


def _diff_table_details(detail_a: TableDetail, detail_b: TableDetail) -> dict[str, Any] | None:
    """Compare two TableDetail snapshots and return a diff dict, or None if identical."""
    cols_a = {c.name.lower(): c for c in detail_a.columns}
    cols_b = {c.name.lower(): c for c in detail_b.columns}

    cols_only_a = sorted(cols_a[k].name for k in cols_a.keys() - cols_b.keys())
    cols_only_b = sorted(cols_b[k].name for k in cols_b.keys() - cols_a.keys())

    col_changes: list[dict[str, Any]] = []
    for key in sorted(cols_a.keys() & cols_b.keys()):
        ca, cb = cols_a[key], cols_b[key]
        type_diff = ca.data_type.lower() != cb.data_type.lower()
        null_diff = ca.is_nullable != cb.is_nullable
        if type_diff or null_diff:
            entry: dict[str, Any] = {"column": ca.name}
            if type_diff:
                entry["type_a"] = ca.data_type
                entry["type_b"] = cb.data_type
            if null_diff:
                entry["nullable_a"] = ca.is_nullable
                entry["nullable_b"] = cb.is_nullable
            col_changes.append(entry)

    idx_a = {i.name.lower(): i.name for i in detail_a.indexes}
    idx_b = {i.name.lower(): i.name for i in detail_b.indexes}
    idx_only_a = sorted(idx_a[k] for k in idx_a.keys() - idx_b.keys())
    idx_only_b = sorted(idx_b[k] for k in idx_b.keys() - idx_a.keys())

    rows_a = detail_a.estimated_rows
    rows_b = detail_b.estimated_rows
    row_delta = (rows_b - rows_a) if (rows_a is not None and rows_b is not None) else None
    has_row_diff = row_delta is not None and row_delta != 0

    if not (cols_only_a or cols_only_b or col_changes or idx_only_a or idx_only_b or has_row_diff):
        return None

    diff: dict[str, Any] = {"table": detail_a.table}
    if cols_only_a:
        diff["columns_only_in_a"] = cols_only_a
    if cols_only_b:
        diff["columns_only_in_b"] = cols_only_b
    if col_changes:
        diff["column_changes"] = col_changes
    if idx_only_a:
        diff["indexes_only_in_a"] = idx_only_a
    if idx_only_b:
        diff["indexes_only_in_b"] = idx_only_b
    if has_row_diff:
        diff["estimated_rows_a"] = rows_a
        diff["estimated_rows_b"] = rows_b
        diff["row_delta"] = row_delta
    return diff


async def _fetch_permitted_tables(
    adapter: BaseDatabaseAdapter,
    policy: AccessPolicy,
    *,
    schema: str,
    include_views: bool,
) -> list[TableInfo]:
    if adapter.config.engine == "postgres" or schema != "public":
        policy.check_schema_access(schema)
    raw = await adapter.list_tables(schema=schema, include_views=include_views)
    if raw:
        policy.check_schema_access(raw[0].schema_name)
    return policy.filter_tables(raw)


async def compare_schemas(
    *,
    adapter_a: BaseDatabaseAdapter,
    policy_a: AccessPolicy,
    adapter_b: BaseDatabaseAdapter,
    policy_b: AccessPolicy,
    schema_a: str = "public",
    schema_b: str = "public",
    include_views: bool = False,
    max_tables: int = MAX_COMPARE_TABLES,
) -> dict[str, Any]:
    """Compare permitted tables, columns, indexes, and row estimates across two connections."""
    safe_max = max(1, min(int(max_tables), MAX_COMPARE_TABLES))
    tables_a, tables_b = await asyncio.gather(
        _fetch_permitted_tables(adapter_a, policy_a, schema=schema_a, include_views=include_views),
        _fetch_permitted_tables(adapter_b, policy_b, schema=schema_b, include_views=include_views),
    )

    map_a = {t.name.lower(): t for t in tables_a}
    map_b = {t.name.lower(): t for t in tables_b}

    only_in_a = sorted(map_a[k].name for k in map_a.keys() - map_b.keys())
    only_in_b = sorted(map_b[k].name for k in map_b.keys() - map_a.keys())
    common_keys = sorted(map_a.keys() & map_b.keys())

    truncated_common = len(common_keys) > safe_max
    inspected_keys = common_keys[:safe_max]

    async def _inspect_pair(key: str) -> tuple[TableDetail, TableDetail]:
        ta, tb = map_a[key], map_b[key]
        da, db = await asyncio.gather(
            adapter_a.describe_table(table=ta.name, schema=ta.schema_name),
            adapter_b.describe_table(table=tb.name, schema=tb.schema_name),
        )
        return da, db

    pairs = await asyncio.gather(*(_inspect_pair(k) for k in inspected_keys))

    table_diffs: list[dict[str, Any]] = []
    identical_count = 0
    for detail_a, detail_b in pairs:
        diff = _diff_table_details(detail_a, detail_b)
        if diff is None:
            identical_count += 1
        else:
            table_diffs.append(diff)

    result: dict[str, Any] = {
        "connection_a": adapter_a.config.connection_id,
        "schema_a": schema_a,
        "connection_b": adapter_b.config.connection_id,
        "schema_b": schema_b,
        "tables_in_a": len(tables_a),
        "tables_in_b": len(tables_b),
        "only_in_a": only_in_a,
        "only_in_b": only_in_b,
        "common_tables_inspected": len(inspected_keys),
        "identical_tables_count": identical_count,
        "table_diffs": table_diffs,
        "has_drift": bool(only_in_a or only_in_b or table_diffs),
    }
    if truncated_common:
        result["omitted_common_tables"] = [map_a[k].name for k in common_keys[safe_max:]]
    return result
