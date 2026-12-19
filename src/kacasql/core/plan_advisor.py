"""Structured query linter & index advisor for `explain_query` (v1.2).

Combines three engine-agnostic signals into compact, actionable `advice` items for AI agents:

1. **SQL AST lint** (`sqlglot`): non-sargable predicates (functions/casts wrapping columns),
   leading-wildcard `LIKE`, and predicate/join/order-by column extraction with alias resolution.
2. **Plan analysis** (PostgreSQL `EXPLAIN (FORMAT JSON)` / MySQL `EXPLAIN FORMAT=JSON`):
   full scans, large or disk-spilling sorts, nested loops over full scans, hash spills,
   implicit casts in filters, filesort/temporary tables, and row misestimates (ANALYZE).
3. **Index cross-check**: predicate columns on fully-scanned tables that are not the leading
   column of any existing index are reported as `missing_index` with a suggested `CREATE INDEX`
   statement (as text only — KacaSQL never executes DDL).

All functions are pure; table metadata is supplied by the caller via `BaseDatabaseAdapter`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import sqlglot
from sqlglot import exp

if TYPE_CHECKING:
    from kacasql.adapters.base import TableDetail

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
MAX_ADVICE_ITEMS = 20
MAX_ADVISOR_TABLES = 8
MIN_ROWS_FOR_INDEX_ADVICE = 1_000
LARGE_SORT_ROWS = 10_000
NESTED_LOOP_WORK_THRESHOLD = 100_000
MISESTIMATE_FACTOR = 10

_FUNC_WRAPPED_TYPES: tuple[type[exp.Expression], ...] = (exp.Func, exp.Cast, exp.TryCast)
_COMPARISON_TYPES: tuple[type[exp.Expression], ...] = (
    exp.EQ,
    exp.NEQ,
    exp.GT,
    exp.GTE,
    exp.LT,
    exp.LTE,
    exp.Like,
    exp.ILike,
    exp.In,
    exp.Between,
)
# e.g. `((phone)::bigint = 123)` or `((o.id)::text = '5'::text)` in PostgreSQL plan filters.
_PG_COLUMN_CAST_RE = re.compile(r"\(\(?([A-Za-z_][\w.]*)\)?::([a-z][a-z0-9 _]*)\b")
# Casts PostgreSQL prints for binary-coercible string types (e.g. `varchar` compared with a text
# literal renders as `(col)::text`). They do NOT prevent B-tree index usage, so never flag them.
_PG_HARMLESS_CAST_TYPES: frozenset[str] = frozenset(
    {"text", "character varying", "varchar", "bpchar", "name"}
)
_PG_STRING_TYPE_PREFIXES: tuple[str, ...] = (
    "text",
    "character varying",
    "varchar",
    "character",
    "char",
    "bpchar",
    "citext",
    "name",
)


def _is_harmful_pg_cast(column: str, target_type: str, column_types: dict[str, str] | None) -> bool:
    """Decide whether a `(column)::type` cast in a plan filter defeats index usage.

    Casts to a text type are only harmless when the column itself is a string type (PostgreSQL
    prints `(varchar_col)::text` for plain comparisons). When the column's real type is known and
    is not a string (e.g. `(id)::text` on an integer, or an enum cast to text), the cast is real.
    Without metadata, text casts are given the benefit of the doubt to avoid false positives.
    """
    target = target_type.strip().lower()
    if target not in _PG_HARMLESS_CAST_TYPES:
        return True
    if not column_types:
        return False
    real_type = column_types.get(column.split(".")[-1].strip('"').lower())
    if real_type is None:
        return False
    return not real_type.strip().lower().startswith(_PG_STRING_TYPE_PREFIXES)


@dataclass
class Advice:
    severity: str
    category: str
    message: str
    suggestion: str
    table: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "suggestion": self.suggestion,
        }
        if self.table:
            payload["table"] = self.table
        return payload


@dataclass
class _TableRef:
    schema: str | None
    name: str


@dataclass
class _PredicateColumns:
    """Columns per table (keyed by lower-case real table name) by usage kind."""

    filter: dict[str, list[str]] = field(default_factory=dict)
    join: dict[str, list[str]] = field(default_factory=dict)
    order_by: dict[str, list[str]] = field(default_factory=dict)

    def add(self, kind: str, table: str, column: str) -> None:
        bucket: dict[str, list[str]] = getattr(self, kind)
        cols = bucket.setdefault(table, [])
        if column not in cols:
            cols.append(column)


@dataclass
class _ScanFinding:
    table: str  # real relation name or alias as reported by the plan
    alias: str | None
    scan_type: str
    estimated_rows: int


# --------------------------------------------------------------------------------------
# SQL AST analysis
# --------------------------------------------------------------------------------------


def _parse(sql: str, dialect: str) -> exp.Expression | None:
    try:
        return sqlglot.parse_one(sql, read=dialect)
    except Exception:
        return None


def _alias_map(root: exp.Expression) -> dict[str, _TableRef]:
    cte_names = {
        (cte.alias_or_name or "").lower() for cte in root.find_all(exp.CTE) if cte.alias_or_name
    }
    mapping: dict[str, _TableRef] = {}
    for t in root.find_all(exp.Table):
        name = (t.name or "").strip()
        if not name:
            continue
        schema = (t.db or "").strip() or None
        if schema is None and name.lower() in cte_names:
            continue
        ref = _TableRef(schema=schema, name=name)
        mapping.setdefault(name.lower(), ref)
        alias = (t.alias or "").strip()
        if alias:
            mapping[alias.lower()] = ref
    return mapping


def _real_tables(aliases: dict[str, _TableRef]) -> list[_TableRef]:
    seen: dict[tuple[str | None, str], _TableRef] = {}
    for ref in aliases.values():
        seen.setdefault(((ref.schema or "").lower() or None, ref.name.lower()), ref)
    return list(seen.values())


def _resolve_column_table(
    column: exp.Column,
    aliases: dict[str, _TableRef],
    real_tables: list[_TableRef],
    columns_by_table: dict[str, set[str]],
) -> str | None:
    qualifier = (column.table or "").strip().lower()
    if qualifier:
        ref = aliases.get(qualifier)
        return ref.name.lower() if ref else None
    if len(real_tables) == 1:
        return real_tables[0].name.lower()
    col = column.name.lower()
    owners = [t for t, cols in columns_by_table.items() if col in cols]
    return owners[0] if len(owners) == 1 else None


def _bare_column(node: exp.Expression | None) -> exp.Column | None:
    if isinstance(node, exp.Paren):
        node = node.this
    return node if isinstance(node, exp.Column) else None


def _wrapped_column(node: exp.Expression | None) -> exp.Column | None:
    if isinstance(node, _FUNC_WRAPPED_TYPES):
        col = node.find(exp.Column)
        return col
    return None


def _comparison_sides(cmp: exp.Expression) -> list[exp.Expression | None]:
    if isinstance(cmp, (exp.In, exp.Between)):
        return [cmp.this]
    return [cmp.this, cmp.expression]


def lint_sql(
    sql: str,
    *,
    dialect: str,
    columns_by_table: dict[str, set[str]] | None = None,
) -> tuple[list[Advice], _PredicateColumns, list[_TableRef]]:
    """Lint SQL AST and extract predicate/join/order-by columns per real table."""
    advice: list[Advice] = []
    preds = _PredicateColumns()
    root = _parse(sql, dialect)
    if root is None:
        return advice, preds, []

    aliases = _alias_map(root)
    real_tables = _real_tables(aliases)
    cols_by_table = columns_by_table or {}

    def _resolve(col: exp.Column) -> str | None:
        return _resolve_column_table(col, aliases, real_tables, cols_by_table)

    # WHERE / HAVING-free predicate scanning (JOIN ON handled separately)
    for where in root.find_all(exp.Where):
        for cmp in where.find_all(*_COMPARISON_TYPES):
            for side in _comparison_sides(cmp):
                bare = _bare_column(side)
                if bare is not None:
                    table = _resolve(bare)
                    if table:
                        preds.add("filter", table, bare.name)
                    continue
                wrapped = _wrapped_column(side)
                if wrapped is not None:
                    table = _resolve(wrapped)
                    func_sql = side.sql(dialect=dialect) if side is not None else ""
                    advice.append(
                        Advice(
                            severity="medium",
                            category="non_sargable_predicate",
                            table=table,
                            message=(
                                f"Predicate wraps column '{wrapped.name}' in a function/cast "
                                f"(`{func_sql[:80]}`), which prevents normal index usage."
                            ),
                            suggestion=(
                                "Compare the raw column against a transformed constant instead (e.g. a "
                                "date range instead of `col::date = ...`), or use an expression index "
                                "matching the exact expression."
                            ),
                        )
                    )
            if isinstance(cmp, (exp.Like, exp.ILike)):
                pattern = cmp.expression
                if isinstance(pattern, exp.Literal) and pattern.is_string and pattern.this.startswith("%"):
                    col = _bare_column(cmp.this) or _wrapped_column(cmp.this)
                    advice.append(
                        Advice(
                            severity="medium",
                            category="leading_wildcard_like",
                            table=_resolve(col) if col is not None else None,
                            message=(
                                f"LIKE pattern '{pattern.this[:40]}' starts with a wildcard, so a B-tree "
                                "index cannot be used."
                            ),
                            suggestion=(
                                "Use a prefix pattern ('abc%'), or a trigram/full-text index "
                                "(e.g. PostgreSQL pg_trgm GIN) for substring search."
                            ),
                        )
                    )

    for join in root.find_all(exp.Join):
        on = join.args.get("on")
        if isinstance(on, exp.Expression):
            for eq in on.find_all(exp.EQ):
                for side in (eq.this, eq.expression):
                    col = _bare_column(side)
                    if col is not None:
                        table = _resolve(col)
                        if table:
                            preds.add("join", table, col.name)
        for ident in join.args.get("using") or ():
            name = ident.name if isinstance(ident, exp.Expression) else str(ident)
            for ref in real_tables:
                cols = cols_by_table.get(ref.name.lower())
                if cols is None or name.lower() in cols:
                    preds.add("join", ref.name.lower(), name)

    for order in root.find_all(exp.Order):
        for ordered in order.expressions:
            col = _bare_column(ordered.this if isinstance(ordered, exp.Ordered) else ordered)
            if col is not None:
                table = _resolve(col)
                if table:
                    preds.add("order_by", table, col.name)

    return advice, preds, real_tables


def referenced_tables_for_advisor(sql: str, *, dialect: str) -> list[tuple[str | None, str]]:
    """Real `(schema, table)` references in `sql` (CTE names excluded), capped for metadata lookups."""
    root = _parse(sql, dialect)
    if root is None:
        return []
    refs = _real_tables(_alias_map(root))
    return [(r.schema, r.name) for r in refs][:MAX_ADVISOR_TABLES]


# --------------------------------------------------------------------------------------
# Plan analysis
# --------------------------------------------------------------------------------------


def _num(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _pg_first_scan(node: dict[str, Any]) -> dict[str, Any] | None:
    if "Scan" in str(node.get("Node Type", "")):
        return node
    for child in node.get("Plans") or ():
        if isinstance(child, dict):
            found = _pg_first_scan(child)
            if found is not None:
                return found
    return None


def _walk_pg(
    node: dict[str, Any],
    *,
    advice: list[Advice],
    scans: list[_ScanFinding],
    workers: int = 0,
    column_types: dict[str, dict[str, str]] | None = None,
) -> None:
    node_type = str(node.get("Node Type", ""))
    plan_rows = _num(node.get("Plan Rows"))
    child_workers = workers
    if node_type in ("Gather", "Gather Merge") and _num(node.get("Workers Planned")) > 0:
        child_workers = _num(node.get("Workers Planned"))

    if node_type == "Seq Scan":
        est = plan_rows * (workers + 1) if (node.get("Parallel Aware") and workers) else plan_rows
        relation = str(node.get("Relation Name") or "")
        scans.append(
            _ScanFinding(
                table=relation,
                alias=str(node.get("Alias")) if node.get("Alias") else None,
                scan_type="Parallel Seq Scan" if node.get("Parallel Aware") else "Seq Scan",
                estimated_rows=est,
            )
        )
        flt = str(node.get("Filter") or "")
        table_column_types = (column_types or {}).get(relation.lower())
        for match in _PG_COLUMN_CAST_RE.finditer(flt):
            if not _is_harmful_pg_cast(match.group(1), match.group(2), table_column_types):
                continue
            advice.append(
                Advice(
                    severity="medium",
                    category="implicit_cast",
                    table=relation or None,
                    message=(
                        f"Filter casts column '{match.group(1)}' to '{match.group(2).strip()}' "
                        f"(`{flt[:100]}`), disabling index usage on that column."
                    ),
                    suggestion=(
                        "Compare using a literal of the column's native type (e.g. quote/unquote the "
                        "constant) so the planner can use an index without casting the column."
                    ),
                )
            )

    if node_type == "Sort":
        sort_key = ", ".join(str(k) for k in node.get("Sort Key") or ())
        spilled = node.get("Sort Space Type") == "Disk"
        if spilled or plan_rows >= LARGE_SORT_ROWS:
            advice.append(
                Advice(
                    severity="high" if spilled else "medium",
                    category="expensive_sort",
                    message=(
                        f"Sort on [{sort_key or '?'}] over ~{plan_rows:,} rows"
                        + (f" spilled to disk ({node.get('Sort Space Used')} kB)" if spilled else "")
                        + " without a supporting index."
                    ),
                    suggestion=(
                        "Add an index whose column order matches the ORDER BY (after equality filter "
                        "columns), or add LIMIT / tighter filters before sorting."
                    ),
                )
            )

    if node_type == "Nested Loop":
        children = [c for c in node.get("Plans") or () if isinstance(c, dict)]
        if len(children) == 2:
            outer_rows = _num(children[0].get("Actual Rows")) or _num(children[0].get("Plan Rows"))
            inner_scan = _pg_first_scan(children[1])
            if inner_scan is not None and inner_scan.get("Node Type") == "Seq Scan":
                inner_rows = _num(inner_scan.get("Plan Rows"))
                if outer_rows * max(inner_rows, 1) >= NESTED_LOOP_WORK_THRESHOLD:
                    advice.append(
                        Advice(
                            severity="high",
                            category="nested_loop_full_scan",
                            table=str(inner_scan.get("Relation Name") or "") or None,
                            message=(
                                f"Nested Loop repeats a Seq Scan on '{inner_scan.get('Relation Name')}' "
                                f"(~{inner_rows:,} rows) for ~{outer_rows:,} outer rows."
                            ),
                            suggestion=(
                                "Index the inner table's join column so each loop uses an Index Scan, "
                                "or rewrite to allow a Hash Join."
                            ),
                        )
                    )

    if node_type == "Hash" and _num(node.get("Hash Batches")) > 1:
        advice.append(
            Advice(
                severity="medium",
                category="hash_spill",
                message=f"Hash spilled into {_num(node.get('Hash Batches'))} batches (exceeds work_mem).",
                suggestion="Reduce the hashed input with filters/fewer columns, or join on an indexed key.",
            )
        )

    if "Actual Rows" in node and _num(node.get("Actual Loops")) >= 1:
        actual = _num(node.get("Actual Rows"))
        estimated = max(plan_rows, 1)
        hi, lo = max(actual, estimated), max(min(actual, estimated), 1)
        if hi >= 1_000 and hi / lo >= MISESTIMATE_FACTOR:
            relation = node.get("Relation Name")
            advice.append(
                Advice(
                    severity="low",
                    category="row_misestimate",
                    table=str(relation) if relation else None,
                    message=(
                        f"{node_type} estimated ~{plan_rows:,} rows but produced {actual:,} "
                        "(>= 10x off), which can lead to a poor plan choice."
                    ),
                    suggestion=(
                        "Table statistics may be stale; ask a DBA to run ANALYZE on the table "
                        "or raise its statistics target for skewed columns."
                    ),
                )
            )

    for child in node.get("Plans") or ():
        if isinstance(child, dict):
            _walk_pg(child, advice=advice, scans=scans, workers=child_workers, column_types=column_types)


def _walk_mysql(
    node: Any,
    *,
    advice: list[Advice],
    scans: list[_ScanFinding],
    in_nested_loop_index: int | None = None,
) -> None:
    if isinstance(node, list):
        # Generic lists (e.g. UNION branches) carry no join position; `nested_loop` is handled below.
        for item in node:
            _walk_mysql(item, advice=advice, scans=scans, in_nested_loop_index=None)
        return
    if not isinstance(node, dict):
        return

    access_type = node.get("access_type")
    table_name = node.get("table_name")
    if isinstance(access_type, str) and access_type.upper() in ("ALL", "INDEX") and table_name:
        rows = _num(node.get("rows_examined_per_scan")) or _num(node.get("rows_produced_per_join"))
        scans.append(
            _ScanFinding(
                table=str(table_name),
                alias=str(table_name),
                scan_type=f"MySQL {access_type.upper()} scan",
                estimated_rows=rows,
            )
        )
        if in_nested_loop_index is not None and in_nested_loop_index > 0 and rows >= MIN_ROWS_FOR_INDEX_ADVICE:
            advice.append(
                Advice(
                    severity="high",
                    category="nested_loop_full_scan",
                    table=str(table_name),
                    message=(
                        f"Joined table '{table_name}' is fully scanned (access_type={access_type.upper()}, "
                        f"~{rows:,} rows per scan) for each row of the preceding tables."
                    ),
                    suggestion="Index the join column on this table so MySQL can use `ref`/`eq_ref` access.",
                )
            )

    if node.get("using_filesort"):
        advice.append(
            Advice(
                severity="medium",
                category="expensive_sort",
                message="Query requires a filesort (ORDER BY/GROUP BY not satisfied by an index).",
                suggestion="Add an index whose column order matches the ORDER BY after equality filter columns.",
            )
        )
    if node.get("using_temporary_table"):
        advice.append(
            Advice(
                severity="medium",
                category="temporary_table",
                message="Query materializes an internal temporary table (GROUP BY/DISTINCT/UNION).",
                suggestion="Index the GROUP BY columns or reduce the grouped row set with tighter filters.",
            )
        )

    for key, val in node.items():
        if key == "nested_loop" and isinstance(val, list):
            for i, item in enumerate(val):
                _walk_mysql(item, advice=advice, scans=scans, in_nested_loop_index=i)
        elif key == "table" and isinstance(val, dict):
            # `nested_loop: [{"table": {...}}, ...]` — keep the join position for the wrapped table.
            _walk_mysql(val, advice=advice, scans=scans, in_nested_loop_index=in_nested_loop_index)
        elif isinstance(val, (dict, list)):
            _walk_mysql(val, advice=advice, scans=scans, in_nested_loop_index=None)


def _pg_plan_roots(plan: Any) -> list[dict[str, Any]]:
    if isinstance(plan, list):
        return [e["Plan"] for e in plan if isinstance(e, dict) and isinstance(e.get("Plan"), dict)]
    if isinstance(plan, dict):
        return [plan["Plan"] if isinstance(plan.get("Plan"), dict) else plan]
    return []


# --------------------------------------------------------------------------------------
# Index cross-check
# --------------------------------------------------------------------------------------


def _norm_index_column(name: str) -> str:
    return name.strip().strip('"`').lower()


def _leading_index_columns(detail: TableDetail) -> set[str]:
    return {_norm_index_column(idx.columns[0]) for idx in detail.indexes if idx.columns}


def _any_index_columns(detail: TableDetail) -> set[str]:
    return {_norm_index_column(c) for idx in detail.indexes for c in idx.columns}


def _index_advice(
    *,
    preds: _PredicateColumns,
    scans: list[_ScanFinding],
    details: dict[str, TableDetail],
    aliases_to_table: dict[str, str],
    scan_row_threshold: int,
) -> list[Advice]:
    advice: list[Advice] = []
    scanned: dict[str, _ScanFinding] = {}
    for scan in scans:
        for ident in (scan.table, scan.alias):
            if not ident:
                continue
            real = aliases_to_table.get(ident.lower(), ident.lower())
            prev = scanned.get(real)
            if prev is None or scan.estimated_rows > prev.estimated_rows:
                scanned[real] = scan

    for table_key, scan in scanned.items():
        detail = details.get(table_key)
        if detail is None:
            continue
        rows = max(scan.estimated_rows, detail.estimated_rows or 0)
        if rows < MIN_ROWS_FOR_INDEX_ADVICE:
            continue
        leading = _leading_index_columns(detail)
        anywhere = _any_index_columns(detail)
        missing: list[tuple[str, str]] = []
        for kind in ("filter", "join"):
            for col in getattr(preds, kind).get(table_key, []):
                if col.lower() not in leading and all(col != m for m, _ in missing):
                    missing.append((col, kind))
        if not missing:
            continue
        qualified = f"{detail.schema_name}.{detail.table}"
        cols = [c for c, _ in missing]
        non_leading = [c for c in cols if c.lower() in anywhere]
        kinds = sorted({k for _, k in missing})
        idx_name = f"idx_{detail.table}_{'_'.join(c.lower() for c in cols)}"[:63]
        note = (
            f" Column(s) {', '.join(non_leading)} exist only as non-leading columns of a composite index."
            if non_leading
            else ""
        )
        advice.append(
            Advice(
                severity="high" if rows >= scan_row_threshold else "medium",
                category="missing_index",
                table=qualified,
                message=(
                    f"{scan.scan_type} on '{qualified}' (~{rows:,} rows) while {'/'.join(kinds)} "
                    f"predicate column(s) [{', '.join(cols)}] have no index starting with them.{note}"
                ),
                suggestion=(
                    f"Consider `CREATE INDEX {idx_name} ON {qualified} ({', '.join(cols)});` "
                    "(equality columns first, then range columns). Apply via your migration tooling — "
                    "KacaSQL is read-only."
                ),
            )
        )
    return advice


# --------------------------------------------------------------------------------------
# Public entrypoint
# --------------------------------------------------------------------------------------


def analyze_query_plan(
    *,
    sql: str,
    plan: Any,
    engine: str,
    dialect: str,
    table_details: dict[str, TableDetail] | None = None,
    scan_row_threshold: int = 100_000,
) -> list[dict[str, Any]]:
    """Return a severity-sorted list of structured optimization hints (max `MAX_ADVICE_ITEMS`).

    `table_details` maps lower-case real table names to their metadata (indexes, row estimates);
    when omitted, the advisor still returns AST-lint and plan-only findings.
    """
    details = table_details or {}
    columns_by_table = {k: {c.name.lower() for c in d.columns} for k, d in details.items()}
    column_types = {k: {c.name.lower(): c.data_type for c in d.columns} for k, d in details.items()}
    advice, preds, _ = lint_sql(sql, dialect=dialect, columns_by_table=columns_by_table)

    scans: list[_ScanFinding] = []
    if engine == "postgres":
        for root in _pg_plan_roots(plan):
            _walk_pg(root, advice=advice, scans=scans, column_types=column_types)
    elif engine == "mysql" and isinstance(plan, (dict, list)):
        _walk_mysql(plan, advice=advice, scans=scans)
    elif engine == "sqlite" and isinstance(plan, list):
        _walk_sqlite(plan, advice=advice, scans=scans, details=details)

    parsed = _parse(sql, dialect)
    aliases_to_table = (
        {alias: ref.name.lower() for alias, ref in _alias_map(parsed).items()} if parsed is not None else {}
    )
    advice.extend(
        _index_advice(
            preds=preds,
            scans=scans,
            details=details,
            aliases_to_table=aliases_to_table,
            scan_row_threshold=scan_row_threshold,
        )
    )

    # Deduplicate identical (category, table, message) findings, then sort by severity.
    unique: dict[tuple[str, str | None, str], Advice] = {}
    for item in advice:
        unique.setdefault((item.category, item.table, item.message), item)
    ordered = sorted(unique.values(), key=lambda a: SEVERITY_ORDER.get(a.severity, 9))
    return [a.to_dict() for a in ordered[:MAX_ADVICE_ITEMS]]


_SQLITE_ADVISOR_SCAN_RE = re.compile(
    r"^\s*SCAN\s+(?:TABLE\s+)?(?:\"([^\"]+)\"|`([^`]+)`|([A-Za-z0-9_$]+))(?:\s+AS\s+\S+)?(.*)$",
    re.IGNORECASE,
)


def _walk_sqlite(
    plan_rows: list[Any],
    *,
    advice: list[Advice],
    scans: list[_ScanFinding],
    details: dict[str, TableDetail],
) -> None:
    """Extract full-scan and temporary B-tree findings from SQLite EXPLAIN QUERY PLAN."""
    for item in plan_rows:
        if not isinstance(item, dict):
            continue
        detail = str(item.get("detail") or "")
        upper = detail.upper()
        match = _SQLITE_ADVISOR_SCAN_RE.match(detail)
        if match:
            table = match.group(1) or match.group(2) or match.group(3) or ""
            rest = (match.group(4) or "").upper()
            if (
                table
                and "USING INDEX" not in rest
                and "USING COVERING INDEX" not in rest
                and "USING INTEGER PRIMARY KEY" not in rest
            ):
                td = details.get(table.lower())
                est_rows = td.estimated_rows if td and td.estimated_rows is not None else 0
                scans.append(
                    _ScanFinding(
                        table=table,
                        alias=None,
                        scan_type="SCAN",
                        estimated_rows=est_rows,
                    )
                )
                advice.append(
                    Advice(
                        severity="warning" if est_rows >= 1000 else "info",
                        category="full_scan",
                        table=table,
                        message=f"Full table scan (SCAN {table}) in SQLite query plan.",
                        suggestion="Add an index on the WHERE/JOIN column(s) or narrow the query.",
                    )
                )
        if "USE TEMP B-TREE" in upper:
            advice.append(
                Advice(
                    severity="info",
                    category="expensive_sort",
                    table=None,
                    message=f"SQLite requires a temporary B-tree ({detail}).",
                    suggestion="Consider adding an index matching the ORDER BY / GROUP BY / DISTINCT columns.",
                )
            )
