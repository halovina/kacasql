"""EXPLAIN-first query plan guardrail to block expensive full table scans (v1.1)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

from kacasql.core.errors import PlanGuardError

_SQLITE_SCAN_RE = re.compile(
    r"^\s*SCAN\s+(?:TABLE\s+)?(?:\"([^\"]+)\"|`([^`]+)`|([A-Za-z0-9_$]+))(?:\s+AS\s+\S+)?(.*)$",
    re.IGNORECASE,
)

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
    estimated_rows: int  # rows the scan is expected to READ (what the threshold is compared with)
    threshold: int
    filter: str | None = None
    estimated_output_rows: int | None = None  # rows left after the filter, when it differs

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
        if self.estimated_output_rows is not None and self.estimated_output_rows != self.estimated_rows:
            payload["estimated_output_rows"] = self.estimated_output_rows
        return payload


def _inspect_pg_node(
    node: dict[str, Any],
    *,
    threshold: int,
    findings: list[OffendingScan],
    under_direct_limit_rows: int | None = None,
    workers_planned: int = 0,
    relation_rows: dict[str, int] | None = None,
) -> None:
    node_type = str(node.get("Node Type", ""))
    child_limit_rows = under_direct_limit_rows
    child_workers = workers_planned

    if node_type == "Limit":
        plan_rows = node.get("Plan Rows")
        children = [c for c in node.get("Plans") or () if isinstance(c, dict)]
        child_rows = children[0].get("Plan Rows") if children else None
        if isinstance(plan_rows, (int, float)):
            child_limit_rows = int(plan_rows)
            # A Limit's `Plan Rows` is min(LIMIT, rows its input produces). When the input is not expected
            # to produce MORE rows than that, the LIMIT never cuts the scan short (e.g. a filter value the
            # planner expects to be rare): the whole input is read, so nothing below is exempt.
            if isinstance(child_rows, (int, float)) and child_rows <= plan_rows:
                child_limit_rows = None
    elif node_type in ("Gather", "Gather Merge"):
        wp = node.get("Workers Planned")
        if isinstance(wp, (int, float)) and wp > 0:
            child_workers = int(wp)
    elif node_type in _PG_BLOCKING_OPERATORS:
        child_limit_rows = None

    if node_type == "Seq Scan":
        raw_rows = int(node.get("Plan Rows") or 0)
        is_parallel = bool(node.get("Parallel Aware"))
        output_rows = raw_rows * (workers_planned + 1) if (is_parallel and workers_planned > 0) else raw_rows
        # `Plan Rows` is the estimate AFTER the Filter; a Seq Scan still reads every row of the table.
        # Use the table's catalog row estimate (reltuples) when known so selective filters cannot hide
        # a full scan of a large table.
        relation_name = str(node.get("Relation Name") or "")
        table_rows = (relation_rows or {}).get(relation_name.lower(), 0)
        estimated_rows = max(output_rows, table_rows)
        filter_expr = node.get("Filter")
        has_filter = bool(filter_expr)

        # Limit-aware exception: a Seq Scan feeding a small LIMIT (no blocking operator in between)
        # stops as soon as the LIMIT is satisfied instead of reading the whole table.
        is_safe_short_circuit = False
        if under_direct_limit_rows is not None and under_direct_limit_rows < threshold:
            if not has_filter:
                # `SELECT * FROM large_table LIMIT 5`: reads ~5 tuples.
                is_safe_short_circuit = True
            elif table_rows > 0:
                # `... WHERE <filter> LIMIT n`: with the planner's selectivity (output / table rows),
                # the scan reads about n / selectivity rows before n matches are found. Allowed only
                # when that estimate stays under the threshold. Like the planner, this assumes matches
                # are spread evenly; statement_timeout still bounds clustered/rare-match worst cases.
                # Without catalog row estimates the selectivity is unknown and the scan is not exempt.
                rows_read_before_limit = (
                    table_rows
                    if output_rows <= 0
                    else min(table_rows, math.ceil(under_direct_limit_rows * table_rows / output_rows))
                )
                is_safe_short_circuit = rows_read_before_limit < threshold

        if not is_safe_short_circuit and estimated_rows >= threshold:
            findings.append(
                OffendingScan(
                    table=str(node.get("Relation Name") or "<unknown>"),
                    schema=str(node["Schema"]) if node.get("Schema") else None,
                    scan_type="Parallel Seq Scan" if is_parallel else "Seq Scan",
                    estimated_rows=estimated_rows,
                    threshold=threshold,
                    filter=str(filter_expr) if has_filter else None,
                    estimated_output_rows=output_rows,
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
                relation_rows=relation_rows,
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


def _pg_plan_roots(plan: Any) -> list[dict[str, Any]]:
    if isinstance(plan, list):
        return [e["Plan"] for e in plan if isinstance(e, dict) and isinstance(e.get("Plan"), dict)]
    if isinstance(plan, dict):
        return [plan["Plan"] if isinstance(plan.get("Plan"), dict) else plan]
    return []


def pg_seq_scan_relations(plan: Any) -> list[str]:
    """Return the distinct relation names read by `Seq Scan` nodes in a PostgreSQL JSON plan."""
    names: list[str] = []

    def _walk(node: dict[str, Any]) -> None:
        if node.get("Node Type") == "Seq Scan" and node.get("Relation Name"):
            name = str(node["Relation Name"])
            if name not in names:
                names.append(name)
        for child in node.get("Plans") or ():
            if isinstance(child, dict):
                _walk(child)

    for root in _pg_plan_roots(plan):
        _walk(root)
    return names


def inspect_explain_plan(
    plan: Any,
    *,
    engine: str,
    scan_row_threshold: int,
    relation_rows: dict[str, int] | None = None,
) -> list[OffendingScan]:
    """Inspect a JSON EXPLAIN plan and return any full table scans exceeding `scan_row_threshold`.

    `relation_rows` maps lower-case PostgreSQL relation names to catalog row estimates
    (`pg_class.reltuples`). It lets the guard compare the rows a Seq Scan READS — not just the rows
    left after its Filter — with the threshold. MySQL plans already report rows examined per scan.
    """
    findings: list[OffendingScan] = []
    if plan is None:
        return findings

    if engine == "postgres":
        normalized_rows = {k.lower(): int(v) for k, v in (relation_rows or {}).items() if v and v > 0}
        for root in _pg_plan_roots(plan):
            _inspect_pg_node(
                root,
                threshold=scan_row_threshold,
                findings=findings,
                relation_rows=normalized_rows,
            )
    elif engine == "mysql":
        _inspect_mysql_node(plan, threshold=scan_row_threshold, findings=findings)
    elif engine == "sqlite" and isinstance(plan, list):
        normalized_rows = {k.lower(): int(v) for k, v in (relation_rows or {}).items() if v and v > 0}
        _inspect_sqlite_plan(
            plan,
            threshold=scan_row_threshold,
            findings=findings,
            relation_rows=normalized_rows,
        )

    return findings


def _inspect_sqlite_plan(
    plan_rows: list[Any],
    *,
    threshold: int,
    findings: list[OffendingScan],
    relation_rows: dict[str, int],
) -> None:
    """Inspect SQLite EXPLAIN QUERY PLAN rows for full table scans exceeding `threshold`."""
    for item in plan_rows:
        if not isinstance(item, dict):
            continue
        detail = str(item.get("detail") or "")
        match = _SQLITE_SCAN_RE.match(detail)
        if not match:
            continue
        table = match.group(1) or match.group(2) or match.group(3) or "unknown"
        rest = (match.group(4) or "").upper()
        if (
            "USING INDEX" in rest
            or "USING COVERING INDEX" in rest
            or "USING INTEGER PRIMARY KEY" in rest
        ):
            continue
        estimated_rows = relation_rows.get(table.lower(), 0)
        if estimated_rows >= threshold:
            findings.append(
                OffendingScan(
                    table=table,
                    schema="main",
                    scan_type="SCAN",
                    estimated_rows=estimated_rows,
                    threshold=threshold,
                )
            )


def enforce_explain_plan_guard(
    plan: Any,
    *,
    engine: str,
    scan_row_threshold: int,
    relation_rows: dict[str, int] | None = None,
) -> None:
    """Raise `PlanGuardError` if the EXPLAIN plan contains a full scan exceeding `scan_row_threshold`."""
    offending = inspect_explain_plan(
        plan,
        engine=engine,
        scan_row_threshold=scan_row_threshold,
        relation_rows=relation_rows,
    )
    if not offending:
        return

    raise PlanGuardError(
        f"Query blocked by EXPLAIN-first guardrail (threshold={scan_row_threshold:,} rows): "
        + _summarize(offending)
        + ".",
        hint=_PLAN_GUARD_HINT,
        offending_scans=[s.to_dict() for s in offending],
    )


_PLAN_GUARD_HINT = (
    "Call `describe_table` to inspect available indexes, then rewrite the query with an indexed "
    "WHERE predicate (avoid wrapping indexed columns in functions like LOWER() or ::date casts)."
)


def _summarize(offending: list[OffendingScan]) -> str:
    return "; ".join(
        f"{s.scan_type} on '{f'{s.schema}.{s.table}' if s.schema else s.table}' (~{s.estimated_rows:,} rows)"
        for s in offending
    )


def build_plan_guard_warning(
    plan: Any,
    *,
    engine: str,
    scan_row_threshold: int,
    relation_rows: dict[str, int] | None = None,
) -> dict[str, Any] | None:
    """`warn` mode: same detection as `enforce_explain_plan_guard`, returned as a payload instead of raised.

    Returns `None` when the plan has no offending full scans.
    """
    offending = inspect_explain_plan(
        plan,
        engine=engine,
        scan_row_threshold=scan_row_threshold,
        relation_rows=relation_rows,
    )
    if not offending:
        return None
    return {
        "message": (
            f"Query executed, but the EXPLAIN-first guardrail detected a full scan above the threshold "
            f"({scan_row_threshold:,} rows): {_summarize(offending)}. It would be blocked in `block` mode."
        ),
        "hint": _PLAN_GUARD_HINT,
        "offending_scans": [s.to_dict() for s in offending],
    }
