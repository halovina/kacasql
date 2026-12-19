# KacaSQL

> **See through your database with AI — without ever breaking it.** Strict read-only, multi-connection Model Context Protocol (MCP) server for **PostgreSQL**, **MySQL**, and **SQLite**, purpose-built for backend developers.

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg) ![Version: 1.3.2](https://img.shields.io/badge/version-1.3.2-brightgreen.svg) <img src="https://github.com/halovina/kacasql/actions/workflows/ci.yml/badge.svg" alt="CI" width="80" />

*Kaca* means **glass** in Indonesian: your AI coding assistant can clearly inspect schemas, relationships, indexes, sample data, and query execution plans—while a strict read-only barrier and production guardrails keep your data untouchable.

---

## Key Features (PostgreSQL, MySQL & SQLite)

- **Multi-Layer Strict Read-Only Enforcement**:
  1. **AST Validation (`sqlglot`)**: Dialect-aware (`postgres` & `mysql`) validation blocking multi-statement SQL, DML/DDL, write-CTEs (`WITH ... DELETE`), `SELECT INTO` / `INTO OUTFILE`, `LOAD DATA INFILE`, `FOR UPDATE`, and dangerous DB functions (`pg_read_file`, `set_config`, `dblink*`, `LOAD_FILE`, `GET_LOCK`, `BENCHMARK`, etc.).
  2. **EXPLAIN-First Full Table Scan Blocker (`v1.1`)**: Optional pre-flight `EXPLAIN (FORMAT JSON)` / `EXPLAIN FORMAT=JSON` guard with `full_scan_guard_mode: block | warn | off` that defaults to **`block` on `environment: prod`** (`warn` executes the query and attaches a `plan_guard_warning`, so you can measure the guard before enforcing it). Blocks expensive `Seq Scan` / `Parallel Seq Scan` (PG — measured by rows **read**, using catalog statistics, so selective filters cannot hide a full scan) and `ALL` / `index` scans (MySQL) above `scan_row_threshold` (with a *limit-aware* exception for `LIMIT` peeks without sorts — filtered ones on PostgreSQL only when the estimated rows read before the LIMIT is satisfied stay under the threshold), returning compact offending-scan hints so the AI can rewrite the query with indexed predicates.
  3. **Database Session Guard**: Every query runs inside a strict read-only transaction (`BEGIN TRANSACTION READ ONLY` + `SET LOCAL statement_timeout` on PostgreSQL; `START TRANSACTION READ ONLY` + `SET SESSION max_execution_time` on MySQL) and always ends in `ROLLBACK`.
- **Execution Resource & Context-Window Caps (`v1.1`)**: Millisecond-precision `timeout_ms`, hard row caps (`max_rows`), per-cell truncation (`max_cell_chars`), and **streaming `max_payload_bytes` truncation** (default 50 KB) with structured `_meta` hints telling the LLM exactly why results were truncated.
- **Granular Access Control (`v1.1`)**: Restrict visibility via `allowed_schemas` and `blocked_tables` (supports exact names, `schema.table`, and glob patterns like `audit_*`, `private.*`) enforced across **both** schema discovery/inspection tools and `sqlglot` SQL AST checks.
- **Full PII Protection — Column + Value Level (`v1.1`)**: Glob-based column masking (`*password*`, `*token*`, `nik`, `custom_pii_columns`) **plus** ReDoS-safe value-level regex redaction (`pii_value_presets`: `credit_card`, `jwt`, `id_nik`, `id_npwp`, `email`, and `custom_pii_value_patterns`) to catch sensitive values inside free-text or `JSONB` columns.
- **Privacy-First Local JSONL Audit Trail (`v1.1`)**: Optional local audit file (`audit_log_path` or `KACASQL_AUDIT_LOG`) with default **SQL literal redaction** (`audit_redact_sql_literals: true`), SHA-256 `sql_hash`, POSIX `0600` permissions, size-capped rotation (`audit_max_bytes`), and fail-safe writes.
- **Multi-Engine, Built-in SSH Bastion & Zero Credential Leakage (`v1.3`)**: Connect to **PostgreSQL**, **MySQL**, and **SQLite** (`mode=ro` + `PRAGMA query_only = ON`) across `local`, `staging`, and `prod` read-replicas in a single server via declarative YAML, lazy async connection pooling (`psycopg` v3, `aiomysql`, `aiosqlite`), built-in `asyncssh` bastion port-forwarding (`ssh_tunnel:`), and declarative `tls:` settings. DSNs and SSH passphrases are loaded lazily from environment variables (`*_env`) and scrubbed from all logs and error responses.
- **AI Context Engineering & Smart Schema Discovery (`v1.2`)**:
  - **`get_schema_subgraph`**: Traverses outbound + inbound foreign keys up to 2 hops from your target tables and returns compact, DDL-like summaries (types, PKs, FKs, indexes, enum values, comments) under the payload budget — ideal for 200+ table databases.
  - **`sample_rows`**: Fast masked sampling (`TABLESAMPLE SYSTEM (1)` on large PostgreSQL tables with `LIMIT` fallback; `LIMIT` on MySQL) with optional column projection; every cell passes through column- and value-level PII masking.
  - **Semantic Annotations (Business Data Dictionary)**: Declare table/column notes in YAML (`annotations:`) — e.g. deprecated tables, magic-number status codes, currency units — automatically injected into `list_tables`, `describe_table`, `get_schema_subgraph`, and `sample_rows`.
  - **Structured Query Linter & Index Advisor**: `explain_query` now returns `advice` items (`missing_index`, `non_sargable_predicate`, `leading_wildcard_like`, `implicit_cast`, `expensive_sort`, `nested_loop_full_scan`, `hash_spill`, `temporary_table`, `row_misestimate`) with copy-pasteable `CREATE INDEX` suggestions (text only — never executed).
- **11 Focused Backend-Dev Tools + 1 Resource + 2 Prompts**: Lean surface area so LLMs pick the right tool every time.

---

## Available MCP Primitives

### Tools

| Tool | Purpose |
| --- | --- |
| `list_connections` | List configured connections (engine, environment, mode, description — never credentials) |
| `list_schemas` | List permitted schemas with table & view counts (filtered by `allowed_schemas`) |
| `list_tables` | List permitted tables/views with estimated row counts, sizes, and comments |
| `search_schema` | Search permitted tables & columns across schemas by keyword (e.g. `tenant_id`) |
| `describe_table` | Full technical inspection: columns, types, defaults, PKs, indexes, constraints, FKs, comments, enum values & annotations |
| `get_table_relationships` | Map outbound & inbound foreign keys (automatically filters blocked tables) |
| `get_table_sample` | Fetch 1–20 sample rows with column & value PII masking, cell truncation, and payload cap |
| `execute_read_query` | Run a validated single `SELECT` query with AST, access control, EXPLAIN-first guard, timeout, row/payload caps, and PII masking |
| `explain_query` | Inspect `EXPLAIN (FORMAT JSON)` / `ANALYZE` plans safely inside a rolled-back read-only transaction, plus structured index-advisor `advice` |
| `get_schema_subgraph` | Compact DDL for target tables + FK neighbors (depth 0–2) with enum values and business annotations |
| `sample_rows` | Fast masked sampling (`TABLESAMPLE` on large PG tables) with optional column projection |

### Resource & Prompts

- **Resource**: `db://{connection_id}/overview` — Database engine version, active extensions/plugins, server timezone, and permitted schemas.
- **Prompts**: `debug-slow-query`, `explore-table-context`.

---

## Quick Start

### 1. Create a `connections.yaml` file

You don't need to clone this repository to use KacaSQL—just install [`uv`](https://docs.astral.sh/uv/) and create a `connections.yaml` file (for example at `~/.config/kacasql/connections.yaml`, using [config/connections.example.yaml](./config/connections.example.yaml) as a template):

```yaml
defaults:
  # Optional local JSONL audit trail (or set KACASQL_AUDIT_LOG env var)
  audit_log_path: ~/.kacasql/audit.jsonl
  audit_redact_sql_literals: true
  guardrails:
    timeout_ms: 15000
    max_rows: 200
    max_payload_bytes: 51200
    scan_row_threshold: 100000
    pii_value_presets: ["credit_card", "jwt"]

connections:
  local_pg:
    engine: postgres
    dsn_env: LOCAL_PG_DSN
    environment: local
    access_mode: read_only
    description: "Local PostgreSQL database"

  prod_replica_pg:
    engine: postgres
    dsn_env: PROD_REPLICA_PG_DSN
    environment: prod
    access_mode: read_only
    description: "Production read-replica (strict guardrails)"
    guardrails:
      timeout_ms: 5000
      max_rows: 100
      max_payload_bytes: 51200
      full_scan_guard_mode: block   # block | warn | off — defaults to block when environment: prod, off otherwise
                                    # (legacy `block_full_table_scan: true|false` still works)
      scan_row_threshold: 100000
      allowed_schemas: ["public", "analytics"]
      blocked_tables: ["audit_logs", "billing_tokens", "private.*"]
      custom_pii_columns: ["email", "phone*", "npwp", "mother_maiden_name"]
      pii_value_presets: ["credit_card", "jwt", "id_nik", "id_npwp"]
      custom_pii_value_patterns:
        - name: "internal_api_key"
          pattern: "kaca_live_[A-Za-z0-9]{24,}"
```

> **Backward Compatibility:** Legacy `v1.0` flat fields (`query_timeout_sec`, `hard_max_rows`, `masked_columns`) continue to work seamlessly alongside the `v1.1` `guardrails:` block.

### 2. Connect KacaSQL to Your MCP Client (No Clone Required — via `uvx`)

> **Tip (macOS / Linux GUI apps):** Desktop apps like Antigravity IDE and Claude Desktop often do not inherit `~/.local/bin` in `PATH`. Run `which uvx` (or `which uv`) in your terminal and use the full path (for example `/Users/<your-user>/.local/bin/uvx`) as `"command"` if `uvx` cannot be found.

#### Option A: Antigravity IDE

1. Open (or create) your global Antigravity MCP config file:
   - **macOS / Linux**: `~/.gemini/config/mcp_config.json`
2. Add the `kacasql` server under `"mcpServers"` pointing directly to the prebuilt `v1.3.2` wheel on GitHub Releases (faster — no git clone or build required):

   ```json
   {
     "mcpServers": {
       "kacasql": {
         "command": "/Users/<your-user>/.local/bin/uvx",
         "args": [
           "--from",
           "https://github.com/halovina/kacasql/releases/download/v1.3.2/kacasql-1.3.2-py3-none-any.whl",
           "kacasql"
         ],
         "env": {
           "KACASQL_CONFIG": "/Users/<your-user>/.config/kacasql/connections.yaml",
           "LOCAL_PG_DSN": "postgresql://readonly_user:password@localhost:5432/mydb"
         }
       }
     }
   }
   ```
   *(You can also install from source via `"git+https://github.com/halovina/kacasql.git@v1.3.2"`.)*
3. Verify the connection in Antigravity IDE via **Additional Options (`...`) > MCP Servers** — you should see `kacasql` connected with all 11 tools available.

#### Option B: Claude Desktop

1. Open (or create) your Claude Desktop config file:
   - **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
   - **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`
   - **Linux**: `~/.config/Claude/claude_desktop_config.json`
   *(In Claude Desktop, you can also open **Settings > Developer > Edit Config**.)*
2. Add the `kacasql` server under `"mcpServers"` pointing directly to the prebuilt `v1.3.2` wheel on GitHub Releases (faster — no git clone or build required):

   ```json
   {
     "mcpServers": {
       "kacasql": {
         "command": "/Users/<your-user>/.local/bin/uvx",
         "args": [
           "--from",
           "https://github.com/halovina/kacasql/releases/download/v1.3.2/kacasql-1.3.2-py3-none-any.whl",
           "kacasql"
         ],
         "env": {
           "KACASQL_CONFIG": "/Users/<your-user>/.config/kacasql/connections.yaml",
           "LOCAL_PG_DSN": "postgresql://readonly_user:password@localhost:5432/mydb"
         }
       }
     }
   }
   ```
   *(You can also install from source via `"git+https://github.com/halovina/kacasql.git@v1.3.2"`.)*
3. **Quit and reopen Claude Desktop** completely (Cmd+Q on macOS) so it loads the new MCP server.
4. Click the tools icon in the chat input to verify `kacasql` tools are active.

#### Alternative: Running from a Local Clone (for Development)

If you want to contribute or run from local source code:

```bash
git clone https://github.com/halovina/kacasql.git
cd kacasql
uv sync
cp config/connections.example.yaml connections.yaml
```

Then configure `"command"` and `"args"` in Antigravity IDE or Claude Desktop using `uv run`:

```json
{
  "mcpServers": {
    "kacasql": {
      "command": "/Users/<your-user>/.local/bin/uv",
      "args": ["run", "--directory", "/absolute/path/to/kacasql", "kacasql"],
      "env": {
        "KACASQL_CONFIG": "/absolute/path/to/kacasql/connections.yaml",
        "LOCAL_PG_DSN": "postgresql://readonly_user:password@localhost:5432/mydb"
      }
    }
  }
}
```

#### Multi-Connection Example (`env`)

If your `connections.yaml` defines multiple databases (`local_pg`, `staging_pg`, `prod_replica_pg`), simply pass each referenced `dsn_env` variable in the `"env"` block:

```json
"env": {
  "KACASQL_CONFIG": "/absolute/path/to/kacasql/connections.yaml",
  "KACASQL_AUDIT_LOG": "~/.kacasql/audit.jsonl",
  "LOCAL_PG_DSN": "postgresql://kacasql:kacasql_dev_password@localhost:5439/ecommerce",
  "STAGING_PG_DSN": "postgresql://readonly_user:secret@staging-db.internal:5432/app",
  "PROD_REPLICA_PG_DSN": "postgresql://readonly_user:secret@prod-replica.internal:5432/app"
}
```

#### Example Prompts to Try

Once connected, try asking your AI assistant:

- *"List all configured database connections in KacaSQL."*
- *"Search the schema on `local_pg` for any table with a `tenant_id` column."*
- *"Describe the `orders` table and show its inbound & outbound relationships."*
- *"Show 5 sample rows from `users` — verify that sensitive columns and inline PII values are masked."*
- *"Run EXPLAIN ANALYZE on `SELECT * FROM orders WHERE tenant_id = 101` and suggest index improvements."*
- *"Get the schema subgraph around `order_items` (depth 2) and write a query for revenue per product."*
- *"Sample 5 rows of `orders` (only `id`, `status`, `metadata`) so you understand the JSON shape."*

#### Troubleshooting

- **`spawn uvx ENOENT` / `spawn uv ENOENT`**: Replace `"uvx"` or `"uv"` with the full binary path returned by `which uvx` / `which uv` (e.g. `/Users/<your-user>/.local/bin/uvx`).
- **Config file not found**: Make sure `KACASQL_CONFIG` points to an absolute path and that `connections.yaml` exists (copy from `config/connections.example.yaml`).
- **Inspecting logs**: KacaSQL emits all logs and JSON audit entries strictly to `stderr` (and optionally to `audit_log_path` — never `stdout`). You can test startup manually via:

  ```bash
  KACASQL_CONFIG=./connections.yaml uv run kacasql --log-level DEBUG
  ```

---

## Development & Testing

### Unit Tests (no database required)

```bash
uv run pytest tests/unit/
```

### Integration & Multi-Scenario Stress Tests (Docker PostgreSQL 16 + MySQL 8.4)

```bash
docker compose -f docker/docker-compose.yml up -d --wait
KACASQL_TEST_PG_DSN="postgresql://kacasql:kacasql_dev_password@127.0.0.1:5439/ecommerce" \
KACASQL_TEST_MYSQL_DSN="mysql://kacasql:kacasql_dev_password@127.0.0.1:3309/ecommerce" \
  uv run pytest -v -s
docker compose -f docker/docker-compose.yml down
```

---

## Roadmap


- **`v1.0` (Done)**: PostgreSQL & MySQL adapters, 2-layer strict read-only guardrails, multi-connection YAML, backend developer toolset, and credential-safe DSN handling.
- **`v1.1` (Done)**: Production guardrails (`guardrails:` YAML block, `timeout_ms`, `max_payload_bytes` + `_meta` hints, `allowed_schemas` & `blocked_tables`, column + value-level PII redaction, environment- & limit-aware `EXPLAIN`-first full-scan blocker, and privacy-first local JSONL audit trail).
- **`v1.2` (Done)**: AI Context Engineering & Smart Schema Discovery (`get_schema_subgraph`, fast `TABLESAMPLE` masked sampling, YAML Semantic Annotations / Data Dictionary, structured `EXPLAIN` index advisor).
- **`v1.3` (Planned)**: Built-in SSH Bastion Tunneling, SQLite (`mode=ro`) & Redis/Valkey read-only drivers, and MovaDB encrypted vault integration.

## Changelog

See [CHANGELOG.md](./CHANGELOG.md).

## License

MIT — see [LICENSE](./LICENSE).
