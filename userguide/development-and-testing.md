# Development, Testing & Migration Guide

---

## 1. Local Development Setup

```bash
git clone https://github.com/halovina/kacasql.git
cd kacasql
uv sync                      # core dependencies
# uv sync --extra duckdb     # include DuckDB optional extra
# uv sync --extra all        # include all optional extras
```

---

## 2. Running Tests

### Mock-First Unit Tests (No Database or Network Required)

Every feature in `core/`, `tools/`, and `adapters/` is covered by fast, deterministic mock unit tests under `tests/unit/`:

```bash
uv run pytest tests/unit/
```

### Live Integration Tests (Docker PostgreSQL 16 + MySQL 8.4)

Spin up the ephemeral test databases seeded with deterministic e-commerce + 200k-row telemetry data (see [docker/README.md](../docker/README.md)):

```bash
docker compose -f docker/docker-compose.yml up -d --wait
KACASQL_TEST_PG_DSN="postgresql://kacasql:kacasql_dev_password@127.0.0.1:5439/ecommerce" \
KACASQL_TEST_MYSQL_DSN="mysql://kacasql:kacasql_dev_password@127.0.0.1:3309/ecommerce" \
  uv run pytest -v -s
docker compose -f docker/docker-compose.yml down
```

### Deterministic DuckDB & Parquet Seed Fixtures

To generate local `.duckdb` and `.parquet` test fixtures (requires `duckdb` extra):

```bash
uv run --extra duckdb python docker/init-duckdb.py --output-dir ./docker/seed-duckdb
```

---

## 3. Migration Guide (`v1.x` → `v2.0.0`)

`v2.0.0` is backward-compatible with `v1.x` YAML configuration files (`query_timeout_sec`, `hard_max_rows`, `masked_columns`, `block_full_table_scan`), with three intentional breaking improvements:

1. **`get_table_sample` consolidated into `sample_rows`**:
   - The redundant `get_table_sample` MCP tool has been removed. Use `sample_rows` instead (supports optional `columns` projection and `TABLESAMPLE`).
2. **Compact JSON Responses**:
   - Tool response envelopes now omit keys whose value is `null` to save LLM context tokens. SQL `NULL` values inside query/sample `rows` are preserved verbatim.
3. **Default Credential Table Denylist (`block_credential_tables: true`)**:
   - Tables matching `*token*`, `*credential*`, `*signing_key*`, or `password_*` are now blocked by default.
   - To inspect such tables on a local/dev connection, explicitly opt out in `connections.yaml`:

     ```yaml
     connections:
       local_pg:
         engine: postgres
         dsn_env: LOCAL_PG_DSN
         guardrails:
           block_credential_tables: false
     ```
