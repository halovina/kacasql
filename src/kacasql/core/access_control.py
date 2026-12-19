"""Granular schema allowlist and table blocklist enforcement (v1.1)."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import TYPE_CHECKING, Sequence

from sqlglot import exp

from kacasql.core.errors import AccessControlError

if TYPE_CHECKING:
    from kacasql.adapters.base import (
        RelationshipInfo,
        SchemaInfo,
        SchemaSearchMatch,
        TableInfo,
    )
    from kacasql.core.config import EffectiveConnectionConfig


@dataclass(frozen=True)
class AccessPolicy:
    """Immutable access control policy for a database connection."""

    allowed_schemas: frozenset[str] | None = None
    blocked_tables: tuple[str, ...] = ()
    default_schema: str = "public"

    @classmethod
    def from_config(
        cls,
        config: EffectiveConnectionConfig,
        *,
        default_schema: str | None = None,
    ) -> AccessPolicy:
        if default_schema is not None:
            resolved_default = default_schema
        elif config.engine == "postgres":
            resolved_default = "public"
        elif config.engine in ("sqlite", "duckdb"):
            resolved_default = "main"
        else:
            resolved_default = ""
        allowed = (
            frozenset(s.lower() for s in config.allowed_schemas)
            if config.allowed_schemas is not None
            else None
        )
        blocked = tuple(t.lower() for t in config.blocked_tables)
        return cls(
            allowed_schemas=allowed,
            blocked_tables=blocked,
            default_schema=resolved_default.lower(),
        )

    @property
    def is_restricted(self) -> bool:
        return self.allowed_schemas is not None or bool(self.blocked_tables)

    def is_schema_allowed(self, schema: str) -> bool:
        if self.allowed_schemas is None:
            return True
        return schema.strip().lower() in self.allowed_schemas

    def is_table_blocked(self, table: str, schema: str | None = None) -> bool:
        if not self.blocked_tables:
            return False

        table_lower = table.strip().lower()
        schema_lower = (schema.strip().lower() if schema and schema.strip() else self.default_schema)
        qualified = f"{schema_lower}.{table_lower}" if schema_lower else table_lower

        for pattern in self.blocked_tables:
            if "." in pattern:
                if fnmatch.fnmatchcase(qualified, pattern):
                    return True
                # If schema is unknown (e.g. unqualified MySQL table), also check wildcard schema `*.table`
                if not schema_lower and pattern.startswith("*."):
                    if fnmatch.fnmatchcase(table_lower, pattern[2:]):
                        return True
            else:
                if fnmatch.fnmatchcase(table_lower, pattern):
                    return True
        return False

    def check_schema_access(self, schema: str) -> None:
        if not self.is_schema_allowed(schema):
            allowed_list = ", ".join(sorted(self.allowed_schemas or ()))
            raise AccessControlError(
                f"Access to schema '{schema}' is not allowed by connection guardrails.",
                hint=f"Allowed schemas for this connection: {allowed_list}.",
            )

    def check_table_access(self, table: str, schema: str | None = None) -> None:
        effective_schema = schema.strip() if schema and schema.strip() else None

        if self.allowed_schemas is not None:
            schema_to_check = effective_schema or self.default_schema
            if not schema_to_check:
                allowed_list = ", ".join(sorted(self.allowed_schemas))
                raise AccessControlError(
                    f"Table '{table}' must be schema-qualified when allowed_schemas is configured.",
                    hint=f"Qualify the table with an allowed schema ({allowed_list}), e.g. `schema.{table}`.",
                )
            if not self.is_schema_allowed(schema_to_check):
                allowed_list = ", ".join(sorted(self.allowed_schemas))
                raise AccessControlError(
                    f"Access to table '{table}' in schema '{schema_to_check}' is not allowed by connection guardrails.",
                    hint=f"Allowed schemas for this connection: {allowed_list}.",
                )

        if self.is_table_blocked(table, schema=effective_schema):
            label = f"{effective_schema}.{table}" if effective_schema else table
            raise AccessControlError(
                f"Access to table '{label}' is blocked by connection guardrails.",
                hint="This table is restricted by `blocked_tables` policy. Query another permitted table.",
            )

    def precheck_table_access(self, table: str, *, schema: str, engine: str) -> None:
        """Enforce table/schema access BEFORE hitting the DB.

        Handles MySQL's default `schema='public'` fallback (resolved by the adapter to the active
        database): only the table blocklist is checked up-front there, and callers must re-check
        with the adapter-resolved schema afterwards via `check_table_access`.
        """
        if engine == "postgres" or schema != "public":
            self.check_table_access(table, schema=schema)
        elif self.is_table_blocked(table, schema=None):
            raise AccessControlError(
                f"Access to table '{table}' is blocked by connection guardrails.",
                hint="This table is restricted by `blocked_tables` policy. Inspect another permitted table.",
            )

    def filter_schemas(self, schemas: Sequence[SchemaInfo]) -> list[SchemaInfo]:
        if self.allowed_schemas is None:
            return list(schemas)
        return [s for s in schemas if self.is_schema_allowed(s.name)]

    def filter_tables(self, tables: Sequence[TableInfo]) -> list[TableInfo]:
        return [
            t
            for t in tables
            if self.is_schema_allowed(t.schema_name)
            and not self.is_table_blocked(t.name, schema=t.schema_name)
        ]

    def filter_search_matches(self, matches: Sequence[SchemaSearchMatch]) -> list[SchemaSearchMatch]:
        return [
            m
            for m in matches
            if self.is_schema_allowed(m.schema_name)
            and not self.is_table_blocked(m.table, schema=m.schema_name)
        ]

    def filter_relationships(self, rel: RelationshipInfo) -> RelationshipInfo:
        from kacasql.adapters.base import RelationshipInfo as RelModel

        outbound = [
            fk
            for fk in rel.outbound
            if self.is_schema_allowed(fk.ref_schema)
            and not self.is_table_blocked(fk.ref_table, schema=fk.ref_schema)
        ]
        inbound = [
            fk
            for fk in rel.inbound
            if self.is_schema_allowed(fk.from_schema)
            and not self.is_table_blocked(fk.from_table, schema=fk.from_schema)
        ]
        return RelModel(
            schema_name=rel.schema_name,
            table=rel.table,
            outbound=outbound,
            inbound=inbound,
        )


def extract_referenced_tables(root: exp.Expression) -> list[tuple[str | None, str]]:
    """Extract all real `(schema_or_none, table_name)` references from a parsed SQL AST.

    Excludes CTE alias names defined in `WITH ... AS (...)`, while still inspecting
    all table references inside CTE bodies, subqueries, JOINs, and UNION branches.
    """
    cte_names: set[str] = set()
    for cte in root.find_all(exp.CTE):
        alias = cte.alias_or_name
        if alias:
            cte_names.add(alias.strip().lower())

    refs: list[tuple[str | None, str]] = []
    for table_node in root.find_all(exp.Table):
        table_name = (table_node.name or "").strip()
        if not table_name:
            continue
        schema_name = (table_node.db or "").strip() or None
        # Skip references to locally defined CTE names (unqualified).
        if schema_name is None and table_name.lower() in cte_names:
            continue
        refs.append((schema_name, table_name))

    return refs


def validate_sql_access(root: exp.Expression, policy: AccessPolicy) -> None:
    """Validate every table/schema referenced in a parsed SQL AST against `policy`."""
    if not policy.is_restricted:
        return

    for schema_name, table_name in extract_referenced_tables(root):
        policy.check_table_access(table_name, schema=schema_name)
