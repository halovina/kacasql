"""EXPLAIN-first query plan guardrail to block expensive full table scans (v1.1)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from kacasql.core.errors import PlanGuardError

# PostgreSQL operators that must consume full child input before yielding rows,
# invalidating any outer LIMIT short-circuit optimization.
_PG_BLOCKING_OPERATORS: frozenset[str] = frozenset(
    {
        "Sort",
        "Aggregate",
        "GroupAggregate",
        "HashAggregate",
        "MixedAggregate",
        "Hash",
        "Materialize",
        "WindowAgg",
        "Unique",
        "SetOp",
        "Hash Join",
        "Merge Join",
        "Nested Loop",
    }
)


@dataclass(frozen=True)
class OffendingScan:
    """Compact summary of a full scan node exceeding `scan_row_threshold`."""

    table: str
    schema: str | None
    scan_type: str
    estimated_rows: int
    threshold: int
    filter: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "table": self.table,
            "scan_type": self.scan_type,
            "estimated_rows": self.estimated_rows,
            "threshold": self.threshold,
        }
        if self.schema:
            payload["schema"] = self.schema
        if self.filter:
            payload["filter"] = self.filter
        return payload


def _inspect_pg_node(
    node: dict[str, Any],
    *,
    threshold: int,
    findings: list[OffendingScan],
    under_direct_limit_rows: int | None = None,
    workers_planned: int = 0,
) -> None:
    node_type = str(node.get("Node Type", ""))
    child_limit_rows = under_direct_limit_rows
    child_workers = workers_planned

    if node_type == "Limit":
        plan_rows = node.get("Plan Rows")
        if isinstance(plan_rows, (int, float)):
            child_limit_rows = int(plan_rows)
    elif node_type in ("Gather", "Gather Merge"):
        wp = node.get("Workers Planned")
        if isinstance(wp, (int, float)) and wp > 0:
            child_workers = int(wp)
    elif node_type in _PG_BLOCKING_OPERATORS:
        child_limit_rows = None

    if node_type == "Seq Scan":
        raw_rows = int(node.get("Plan Rows") or 0)
        is_parallel = bool(node.get("Parallel Aware"))
        estimated_rows = raw_rows * (workers_planned + 1) if (is_parallel and workers_planned > 0) else raw_rows
        filter_expr = node.get("Filter")
        has_filter = bool(filter_expr)

        # Limit-aware exception: `SELECT * FROM large_table LIMIT 5` without Filter or blocking ops
        # stops after reading a handful of tuples and does not perform a full table scan.
        is_safe_short_circuit = (
            under_direct_limit_rows is not None
            and not has_filter
            and under_direct_limit_rows < threshold
        )

        if not is_safe_short_circuit and estimated_rows >= threshold:
            findings.append(
                OffendingScan(
                    table=str(node.get("Relation Name") or "<unknown>"),
                    schema=str(node["Schema"]) if node.get("Schema") else None,
                    scan_type="Parallel Seq Scan" if is_parallel else "Seq Scan",
                    estimated_rows=estimated_rows,
                    threshold=threshold,
                    filter=str(filter_expr) if has_filter else None,
                )
            )

    for child in node.get("Plans") or ():
        if isinstance(child, dict):
            _inspect_pg_node(
                child,
                threshold=threshold,
                findings=findings,
                under_direct_limit_rows=child_limit_rows,
                workers_planned=child_workers,
            )


def _inspect_mysql_node(
    node: Any,
    *,
    threshold: int,
    findings: list[OffendingScan],
) -> None:
    if isinstance(node, list):
        for item in node:
            _inspect_mysql_node(item, threshold=threshold, findings=findings)
        return

    if not isinstance(node, dict):
        return

    access_type = node.get("access_type")
    if isinstance(access_type, str) and access_type.lower() in ("all", "index"):
        raw_rows = node.get("rows_examined_per_scan")
        if raw_rows is None:
            raw_rows = node.get("rows_produced_per_join")
        estimated_rows = int(raw_rows or 0)
        if estimated_rows >= threshold:
            attached_cond = node.get("attached_condition")
            findings.append(
                OffendingScan(
                    table=str(node.get("table_name") or "<unknown>"),
                    schema=None,
                    scan_type=f"MySQL {access_type.upper()} scan",
                    estimated_rows=estimated_rows,
                    threshold=threshold,
                    filter=str(attached_cond) if attached_cond else None,
                )
            )

    for val in node.values():
        if isinstance(val, (dict, list)):
            _inspect_mysql_node(val, threshold=threshold, findings=findings)


def inspect_explain_plan(
    plan: Any,
    *,
    engine: str,
    scan_row_threshold: int,
) -> list[OffendingScan]:
    """Inspect a JSON EXPLAIN plan and return any full table scans exceeding `scan_row_threshold`."""
    findings: list[OffendingScan] = []
    if plan is None:
        return findings

    if engine == "postgres":
        if isinstance(plan, list):
            for entry in plan:
                if isinstance(entry, dict) and isinstance(entry.get("Plan"), dict):
                    _inspect_pg_node(entry["Plan"], threshold=scan_row_threshold, findings=findings)
        elif isinstance(plan, dict):
            root = plan.get("Plan") if isinstance(plan.get("Plan"), dict) else plan
            _inspect_pg_node(root, threshold=scan_row_threshold, findings=findings)
    elif engine == "mysql":
        _inspect_mysql_node(plan, threshold=scan_row_threshold, findings=findings)

    return findings


def enforce_explain_plan_guard(
    plan: Any,
    *,
    engine: str,
    scan_row_threshold: int,
) -> None:
    """Raise `PlanGuardError` if the EXPLAIN plan contains a full scan exceeding `scan_row_threshold`."""
    offending = inspect_explain_plan(plan, engine=engine, scan_row_threshold=scan_row_threshold)
    if not offending:
        return

    summary_parts = [
        f"{s.scan_type} on '{f'{s.schema}.{s.table}' if s.schema else s.table}' (~{s.estimated_rows:,} rows)"
        for s in offending
    ]
    raise PlanGuardError(
        f"Query blocked by EXPLAIN-first guardrail (threshold={scan_row_threshold:,} rows): "
        + "; ".join(summary_parts)
        + ".",
        hint=(
            "Call `describe_table` to inspect available indexes, then rewrite the query with an indexed "
            "WHERE predicate (avoid wrapping indexed columns in functions like LOWER() or ::date casts)."
        ),
        offending_scans=[s.to_dict() for s in offending],
    )
