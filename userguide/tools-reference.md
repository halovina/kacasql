# MCP Tools, Resources & Prompts Reference

KacaSQL organizes its tools into **modular toolsets** (`defaults.toolsets` in `connections.yaml`) so AI assistants see only the tools relevant to your workflow.

> **`connection_id` Rule:** All single-database tools accept `connection_id: str | None = None`. It auto-defaults **only** when exactly 1 connection is configured; with multiple connections, it must be passed explicitly to prevent cross-environment mistakes.

---

## 1. `core` Toolset (Enabled by Default — 11 Tools)

### Discovery & Health
| Tool | Parameters | Purpose |
| --- | --- | --- |
| `list_connections` | *(none)* | List configured connections (`connection_id`, `engine`, `environment`, `access_mode`, `owner`, `tags`, `description` — never credentials). |
| `check_connections` | `connection_ids?` | Run a concurrent health check across all (or selected) connections returning `status`, `latency_ms`, `server_version`, `database_name`, and sanitized errors. |
| `list_schemas` | `connection_id?`, `include_system=False` | List permitted schemas with table and view counts. |
| `list_tables` | `connection_id?`, `schema="public"`, `include_views=True` | List permitted tables/views with `estimated_rows` (aggregated for PG partitioned tables), `total_size`, `stats_last_analyzed`, comments, and annotations. Pass `schema="*"` to scan all permitted schemas in one call. |
| `search_schema` | `query`, `connection_id?`, `schema?`, `limit=30` | Case-insensitive substring search across permitted table and column names. |

### Schema Inspection & Sampling
| Tool | Parameters | Purpose |
| --- | --- | --- |
| `describe_table` | `table`, `connection_id?`, `schema="public"` | Full table metadata: columns, types, defaults, PKs, indexes, constraints, FKs, comments, `enum_values`, `stats_last_analyzed`, PII `masked` flags, and semantic annotations. |
| `get_table_relationships` | `table`, `connection_id?`, `schema="public"` | Map outbound and inbound foreign keys (automatically filters blocked tables/schemas). |
| `get_schema_subgraph` | `target_tables`, `connection_id?`, `depth=1`, `schema="public"`, `max_tables=20` | BFS over outbound + inbound FKs (depth 0–2) returning compact DDL-like summaries under the payload budget — ideal for 200+ table databases. |
| `sample_rows` | `table`, `connection_id?`, `schema="public"`, `columns?`, `limit=5` | Fast masked sampling (`TABLESAMPLE SYSTEM (1)` on large PG tables with `LIMIT` fallback; `LIMIT` on MySQL/SQLite/DuckDB) with optional catalog-validated column projection. |

### Query Execution & Performance Tuning
| Tool | Parameters | Purpose |
| --- | --- | --- |
| `execute_read_query` | `sql`, `connection_id?`, `max_rows?` | Run a single validated read-only `SELECT` query through AST guard, access control, EXPLAIN-first guard, read-only session, timeout, row/payload caps, and column + value PII masking. |
| `explain_query` | `sql`, `connection_id?`, `analyze=False`, `buffers=False` | Inspect `EXPLAIN` JSON plans safely inside a rolled-back read-only transaction, plus structured linter & index-advisor `advice` (copy-pasteable `CREATE INDEX` suggestions — text only, never executed). |

---

## 2. `analytics` Toolset (Opt-In via `defaults.toolsets: ["core", "analytics"]` — 3 Tools)

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `profile_table` | `table`, `connection_id?`, `schema="public"`, `columns?`, `top_n=5` | Per-column `null_percent`, `distinct_count`, `min_value`, `max_value`, and `top_values`. Uses `pg_catalog.pg_stats` on PostgreSQL (zero full scan), native `SUMMARIZE` on DuckDB, and bounded sampling on MySQL/SQLite. Applies full column + value PII masking. |
| `check_freshness` | `table`, `connection_id?`, `schema="public"`, `timestamp_column?` | Auto-detects primary timestamp columns (`updated_at`, `modified_at`, `created_at`, etc.) and returns `MAX(col)` alongside `stats_last_analyzed`. |
| `compare_schemas` | `connection_a`, `connection_b`, `schema_a="public"`, `schema_b="public"`, `include_views=False`, `max_tables=50` | Detects schema drift across two environments (`only_in_a`, `only_in_b`, column additions/removals, type/nullability changes, index diffs, and `row_delta`) while enforcing each connection's access policy independently. |

---

## 3. MCP Resource & Prompts

- **Resource**: `db://{connection_id}/overview` — Engine version, active extensions/plugins, server timezone, and permitted schemas.
- **Prompt `debug-slow-query`**: Guided workflow (`get_schema_subgraph` → `explain_query` + `advice` → concrete query/index recommendations).
- **Prompt `explore-table-context`**: Guided workflow (`describe_table` → `get_schema_subgraph` → `sample_rows` → domain summary).
