"""Engine-agnostic foreign-key subgraph traversal & compact DDL rendering (v1.2).

Large databases (200+ tables) overwhelm LLM context windows when dumping full schemas.
This module walks FK relationships up to `depth` hops from a set of target tables and
renders each table as a compact, DDL-like summary (columns, PKs, FKs, indexes, enum
values, comments and semantic annotations) under a strict payload byte budget.

All database access goes through `BaseDatabaseAdapter`; no engine-specific SQL lives here.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from kacasql.core.annotations import get_column_annotations, get_table_annotation
from kacasql.core.errors import AccessControlError, KacaSQLError

if TYPE_CHECKING:
    from kacasql.adapters.base import BaseDatabaseAdapter, TableDetail
    from kacasql.core.access_control import AccessPolicy
    from kacasql.core.config import AnnotationsConfig

logger = logging.getLogger("kacasql.schema_graph")

MAX_SUBGRAPH_DEPTH = 2
MAX_TARGET_TABLES = 10
DEFAULT_MAX_TABLES = 25
HARD_MAX_TABLES = 50
_MAX_ENUM_LABELS = 30
_MAX_DEFAULT_CHARS = 60
_MAX_OMITTED_LISTED = 20


def parse_table_ref(ref: str, default_schema: str) -> tuple[str, str]:
    """Split `table` or `schema.table` into `(schema, table)` (quotes stripped)."""
    cleaned = ref.strip()
    if "." in cleaned:
        schema, table = cleaned.split(".", 1)
    else:
        schema, table = default_schema, cleaned
    schema = schema.strip().strip('"`')
    table = table.strip().strip('"`')
    if not table or not schema:
        raise KacaSQLError(
            f"Invalid table reference '{ref}'.",
            hint="Use 'table' or 'schema.table' (e.g. 'orders' or 'public.orders').",
        )
    return schema, table


def _key(schema: str, table: str) -> tuple[str, str]:
    return schema.lower(), table.lower()


@dataclass
class SubgraphNode:
    schema: str
    table: str
    depth: int
    detail: TableDetail


@dataclass
class SubgraphResult:
    nodes: list[SubgraphNode] = field(default_factory=list)
    # (from "schema.table", to "schema.table", rendered edge text)
    edges: list[tuple[str, str, str]] = field(default_factory=list)
    omitted_tables: list[str] = field(default_factory=list)
    truncated_by_table_cap: bool = False
    warnings: list[str] = field(default_factory=list)


async def build_schema_subgraph(
    adapter: BaseDatabaseAdapter,
    policy: AccessPolicy,
    *,
    targets: list[tuple[str, str]],
    depth: int = 1,
    max_tables: int = DEFAULT_MAX_TABLES,
) -> SubgraphResult:
    """BFS over FK relationships (outbound + inbound) starting at `targets`.

    Target tables must exist and be accessible (errors propagate with LLM hints). Neighbor
    tables hidden by `allowed_schemas`/`blocked_tables` are silently skipped, and neighbor
    lookup failures degrade to `warnings` instead of failing the whole call.
    """
    engine = adapter.config.engine
    safe_depth = max(0, min(int(depth), MAX_SUBGRAPH_DEPTH))
    safe_max = max(1, min(int(max_tables), HARD_MAX_TABLES))
    concurrency = asyncio.Semaphore(max(1, int(adapter.config.pool_max_size)))
    result = SubgraphResult()

    async def _describe(schema: str, table: str) -> TableDetail:
        async with concurrency:
            return await adapter.describe_table(table=table, schema=schema)

    # Level 0: targets (strict — surface errors to the agent so it can fix names).
    visited: dict[tuple[str, str], SubgraphNode] = {}
    for schema, table in targets:
        policy.precheck_table_access(table, schema=schema, engine=engine)
    details = await asyncio.gather(*(_describe(s, t) for s, t in targets))
    for detail in details:
        policy.check_table_access(detail.table, schema=detail.schema_name)
        k = _key(detail.schema_name, detail.table)
        if k not in visited:
            node = SubgraphNode(detail.schema_name, detail.table, 0, detail)
            visited[k] = node
            result.nodes.append(node)

    frontier = list(result.nodes)
    omitted: dict[tuple[str, str], str] = {}

    for level in range(1, safe_depth + 1):
        if not frontier:
            break

        async def _neighbors(node: SubgraphNode) -> list[tuple[str, str]]:
            try:
                async with concurrency:
                    raw = await adapter.get_table_relationships(table=node.table, schema=node.schema)
            except KacaSQLError as exc:
                result.warnings.append(
                    f"Could not load relationships for '{node.schema}.{node.table}': {exc.message}"
                )
                return []
            rel = policy.filter_relationships(raw)
            found = [(fk.ref_schema, fk.ref_table) for fk in rel.outbound]
            found += [(fk.from_schema, fk.from_table) for fk in rel.inbound]
            return found

        neighbor_lists = await asyncio.gather(*(_neighbors(n) for n in frontier))

        candidates: list[tuple[str, str]] = []
        seen_level: set[tuple[str, str]] = set()
        for neighbors in neighbor_lists:
            for schema, table in neighbors:
                k = _key(schema, table)
                if k in visited or k in seen_level:
                    continue
                seen_level.add(k)
                if len(visited) + len(candidates) >= safe_max:
                    omitted.setdefault(k, f"{schema}.{table}")
                    result.truncated_by_table_cap = True
                    continue
                candidates.append((schema, table))

        async def _safe_describe(schema: str, table: str) -> TableDetail | None:
            try:
                return await _describe(schema, table)
            except AccessControlError:
                return None
            except KacaSQLError as exc:
                result.warnings.append(f"Could not describe '{schema}.{table}': {exc.message}")
                return None

        described = await asyncio.gather(*(_safe_describe(s, t) for s, t in candidates))
        next_frontier: list[SubgraphNode] = []
        for detail in described:
            if detail is None:
                continue
            k = _key(detail.schema_name, detail.table)
            if k in visited:
                continue
            node = SubgraphNode(detail.schema_name, detail.table, level, detail)
            visited[k] = node
            result.nodes.append(node)
            next_frontier.append(node)
        frontier = next_frontier

    for k in list(omitted):
        if k in visited:
            omitted.pop(k)
    result.omitted_tables = sorted(omitted.values())[:_MAX_OMITTED_LISTED]

    # FK edges strictly inside the subgraph (FKs to blocked/hidden tables are never exposed).
    for node in result.nodes:
        for fk in node.detail.foreign_keys:
            if _key(fk.ref_schema, fk.ref_table) in visited:
                result.edges.append(
                    (
                        f"{node.schema}.{node.table}",
                        f"{fk.ref_schema}.{fk.ref_table}",
                        f"{node.schema}.{node.table}.{fk.column} -> "
                        f"{fk.ref_schema}.{fk.ref_table}.{fk.ref_column}",
                    )
                )
    return result


def _strip_ident_quotes(name: str) -> str:
    return name.strip().strip('"`').lower()


def render_compact_ddl(
    detail: TableDetail,
    *,
    policy: AccessPolicy,
    annotations: AnnotationsConfig,
) -> str:
    """Render a token-efficient, DDL-like summary of one table for LLM consumption."""
    schema, table = detail.schema_name, detail.table
    header_bits = [detail.table_type]
    if detail.estimated_rows is not None:
        header_bits.append(f"~{detail.estimated_rows:,} rows")
    lines: list[str] = [f"-- {schema}.{table} ({', '.join(header_bits)})"]

    table_note = get_table_annotation(annotations, table=table, schema=schema)
    if table_note:
        lines.append(f"-- NOTE: {table_note}")
    if detail.comment:
        lines.append(f"-- COMMENT: {detail.comment}")

    fk_by_column: dict[str, list[str]] = {}
    for fk in detail.foreign_keys:
        if not policy.is_schema_allowed(fk.ref_schema) or policy.is_table_blocked(
            fk.ref_table, schema=fk.ref_schema
        ):
            continue
        fk_by_column.setdefault(fk.column, []).append(f"{fk.ref_schema}.{fk.ref_table}.{fk.ref_column}")

    column_notes = get_column_annotations(annotations, table=table, schema=schema)
    col_entries: list[tuple[str, str]] = []  # (definition, trailing comment)
    for col in detail.columns:
        parts = [col.name, col.data_type]
        lowered_type = col.data_type.strip().lower()
        if col.enum_values and not lowered_type.startswith(("enum(", "set(")):
            labels = col.enum_values[:_MAX_ENUM_LABELS]
            rendered = ", ".join("'" + v.replace("'", "''") + "'" for v in labels)
            if len(col.enum_values) > _MAX_ENUM_LABELS:
                rendered += ", ..."
            parts.append(f"ENUM({rendered})")
        if col.is_primary_key:
            parts.append("PK")
        if not col.is_nullable:
            parts.append("NOT NULL")
        if col.default is not None:
            default = col.default
            if len(default) > _MAX_DEFAULT_CHARS:
                default = default[: _MAX_DEFAULT_CHARS - 3] + "..."
            parts.append(f"DEFAULT {default}")
        for ref in fk_by_column.get(col.name, ()):
            parts.append(f"FK -> {ref}")
        notes = [n for n in (col.comment, column_notes.get(col.name.lower())) if n]
        col_entries.append(("  " + " ".join(parts), " | ".join(notes)))

    lines.append(f"CREATE TABLE {schema}.{table} (")
    for i, (definition, note) in enumerate(col_entries):
        # Comma goes before the `--` comment so the DDL stays syntactically readable.
        line = definition + ("," if i < len(col_entries) - 1 else "")
        lines.append(f"{line}  -- {note}" if note else line)
    lines.append(");")

    idx_parts: list[str] = []
    for idx in detail.indexes:
        if idx.is_primary:
            continue
        cols = ", ".join(_strip_ident_quotes(c) for c in idx.columns) or idx.definition
        idx_parts.append(f"{'UNIQUE ' if idx.is_unique else ''}{idx.name}({cols})")
    if idx_parts:
        lines.append("-- indexes: " + "; ".join(idx_parts))
    return "\n".join(lines)


def serialize_subgraph(
    result: SubgraphResult,
    *,
    policy: AccessPolicy,
    annotations: AnnotationsConfig,
    max_payload_bytes: int,
) -> dict[str, Any]:
    """Render nodes into compact DDL entries under a byte budget (always keeps >= 1 table)."""
    tables: list[dict[str, Any]] = []
    used_bytes = 0
    dropped: list[str] = []
    for node in result.nodes:
        ddl = render_compact_ddl(node.detail, policy=policy, annotations=annotations)
        size = len(ddl.encode("utf-8")) + 64  # rough JSON envelope overhead per entry
        if tables and used_bytes + size > max_payload_bytes:
            dropped.append(f"{node.schema}.{node.table}")
            continue
        used_bytes += size
        tables.append(
            {"schema": node.schema, "table": node.table, "depth": node.depth, "ddl": ddl}
        )

    included = {f"{t['schema']}.{t['table']}" for t in tables}
    edges = [text for src, dst, text in result.edges if src in included and dst in included]

    payload: dict[str, Any] = {
        "tables": tables,
        "relationships": edges,
        "table_count": len(tables),
    }
    omitted = [*dropped, *result.omitted_tables]
    if omitted:
        payload["omitted_tables"] = omitted[:_MAX_OMITTED_LISTED]
    if result.warnings:
        payload["warnings"] = result.warnings

    if dropped or result.truncated_by_table_cap:
        reason = "max_payload_bytes" if dropped else "max_tables"
        payload["_meta"] = {
            "truncated": True,
            "truncation_reason": reason,
            "returned_tables": len(tables),
            "payload_bytes": used_bytes,
            "hint": (
                "Subgraph truncated. Call `get_schema_subgraph` again with the omitted tables as "
                "`target_tables`, reduce `depth`, or narrow the starting tables."
            ),
        }
    return payload
