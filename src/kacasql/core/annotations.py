"""Semantic annotation (business data dictionary) resolution for schema discovery outputs (v1.2)."""

from __future__ import annotations

from typing import Any

from kacasql.core.config import AnnotationsConfig


def _norm(value: str | None) -> str:
    return (value or "").strip().lower()


def get_table_annotation(
    annotations: AnnotationsConfig,
    *,
    table: str,
    schema: str | None,
) -> str | None:
    """Return the annotation for `schema.table`, falling back to an unqualified `table` key."""
    if not annotations.tables:
        return None
    t = _norm(table)
    s = _norm(schema)
    if s:
        qualified = annotations.tables.get(f"{s}.{t}")
        if qualified is not None:
            return qualified
    return annotations.tables.get(t)


def get_column_annotations(
    annotations: AnnotationsConfig,
    *,
    table: str,
    schema: str | None,
) -> dict[str, str]:
    """Return `{lower_column_name: annotation}` for one table (qualified keys win over unqualified)."""
    if not annotations.columns:
        return {}
    t = _norm(table)
    s = _norm(schema)
    unqualified_prefix = f"{t}."
    qualified_prefix = f"{s}.{t}." if s else None

    result: dict[str, str] = {}
    for key, text in annotations.columns.items():
        parts = key.split(".")
        if len(parts) == 2 and key.startswith(unqualified_prefix):
            result.setdefault(parts[1], text)
    if qualified_prefix:
        for key, text in annotations.columns.items():
            parts = key.split(".")
            if len(parts) == 3 and key.startswith(qualified_prefix):
                result[parts[2]] = text
    return result


def annotate_table_payload(
    payload: dict[str, Any],
    annotations: AnnotationsConfig,
    *,
    table: str,
    schema: str | None,
) -> dict[str, Any]:
    """Inject `annotation` keys into a `describe_table`-shaped payload (in place) when configured.

    Only adds keys when an annotation exists, so payloads stay byte-identical for
    connections without a data dictionary (backward compatible with v1.1 output).
    """
    if annotations.is_empty:
        return payload

    table_note = get_table_annotation(annotations, table=table, schema=schema)
    if table_note:
        payload["annotation"] = table_note

    column_notes = get_column_annotations(annotations, table=table, schema=schema)
    if column_notes:
        for col in payload.get("columns") or ():
            if isinstance(col, dict):
                note = column_notes.get(_norm(str(col.get("name", ""))))
                if note:
                    col["annotation"] = note
    return payload
