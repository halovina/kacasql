# Getting Started with KacaSQL

This guide walks you through installing KacaSQL and connecting it to **Antigravity IDE**, **Claude Desktop**, or a local development clone.

---

## 1. Prerequisites

- Install [`uv`](https://docs.astral.sh/uv/) (Python package & tool runner — no repository clone required).
- Have a read-only database user (recommended: `CONNECT` + `USAGE` + `SELECT` only) or a local SQLite / DuckDB file.

---

## 2. Create `connections.yaml`

Create a configuration file (for example at `~/.config/kacasql/connections.yaml`) using [config/connections.example.yaml](../config/connections.example.yaml) as a template:

```yaml
defaults:
  toolsets: ["core", "analytics"]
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

  local_duckdb:
    engine: duckdb
    path: ./data/warehouse.duckdb
    allowed_paths: ["./data/parquet"]
    environment: local
    access_mode: read_only
    description: "Local DuckDB & Parquet analytics sandbox"
```

> See [Configuration Reference](./configuration.md) for all YAML options (MySQL, SQLite, SSH Bastion, TLS, and Semantic Annotations).

---

## 3. Connect KacaSQL to Your MCP Client (via `uvx`)

> **Tip (macOS / Linux GUI apps):** Desktop apps like Antigravity IDE and Claude Desktop often do not inherit `~/.local/bin` in `PATH`. Run `which uvx` (or `which uv`) in your terminal and use the full binary path (e.g. `/Users/<your-user>/.local/bin/uvx`) as `"command"`.

### Optional Engine Extras

KacaSQL keeps its base installation lightweight for PostgreSQL, MySQL, and SQLite. To enable **DuckDB** (or **BigQuery** in v2.1+), include the optional extra:

- Core (`postgres`, `mysql`, `sqlite`): `kacasql`
- With DuckDB: `kacasql[duckdb]`
- All engines: `kacasql[all]`

### Option A: Antigravity IDE

1. Open (or create) `~/.gemini/config/mcp_config.json`.
2. Add `kacasql` under `"mcpServers"`:

   ```json
   {
     "mcpServers": {
       "kacasql": {
         "command": "/Users/<your-user>/.local/bin/uvx",
         "args": [
           "--from",
           "https://github.com/halovina/kacasql/releases/download/v2.0.0/kacasql-2.0.0-py3-none-any.whl",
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
   *(You can also install from git via `"git+https://github.com/halovina/kacasql.git@v2.0.0"` or with DuckDB via `"kacasql[duckdb] @ git+https://github.com/halovina/kacasql.git@v2.0.0"`.)*
3. Verify in Antigravity IDE via **Additional Options (`...`) > MCP Servers**.

### Option B: Claude Desktop

1. Open (or create) your Claude Desktop config (**Settings > Developer > Edit Config**):
   - **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
   - **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`
   - **Linux**: `~/.config/Claude/claude_desktop_config.json`
2. Add the same `"kacasql"` entry under `"mcpServers"`.
3. **Quit and reopen Claude Desktop** completely (`Cmd+Q` on macOS).
4. Click the tools icon in the chat input to verify `kacasql` tools are active.

### Option C: Running from a Local Clone (Development)

```bash
git clone https://github.com/halovina/kacasql.git
cd kacasql
uv sync                    # or: uv sync --extra duckdb
cp config/connections.example.yaml connections.yaml
```

Configure your MCP client with `uv run`:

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

### Multi-Connection `env` Example

Pass each `dsn_env` referenced in your `connections.yaml`:

```json
"env": {
  "KACASQL_CONFIG": "/absolute/path/to/kacasql/connections.yaml",
  "KACASQL_AUDIT_LOG": "~/.kacasql/audit.jsonl",
  "LOCAL_PG_DSN": "postgresql://kacasql:kacasql_dev_password@localhost:5439/ecommerce",
  "STAGING_PG_DSN": "postgresql://readonly_user:secret@staging-db.internal:5432/app",
  "PROD_REPLICA_PG_DSN": "postgresql://readonly_user:secret@prod-replica.internal:5432/app"
}
```

---

## 4. Example Prompts to Try

- *"Check the health and latency of all configured database connections in KacaSQL."*
- *"List all tables across all permitted schemas on `local_pg`."*
- *"Describe the `orders` table — show its indexes, PII-masked columns, and inbound/outbound relationships."*
- *"Profile the `users` table and check how fresh the data is."*
- *"Compare schemas between `local_pg` and `staging_pg` to spot any drift."*
- *"Get the schema subgraph around `order_items` (depth 2) and write a query for revenue per product."*
- *"Run EXPLAIN ANALYZE on `SELECT * FROM orders WHERE tenant_id = 101` and suggest index improvements."*

---

## 5. Troubleshooting

- **`spawn uvx ENOENT` / `spawn uv ENOENT`**: Replace `"uvx"` or `"uv"` with the full binary path returned by `which uvx` / `which uv`.
- **Config file not found**: Ensure `KACASQL_CONFIG` points to an absolute path and the file exists.
- **DuckDB extra not installed**: Install via `uv sync --extra duckdb` or `uvx "kacasql[duckdb]"`.
- **Inspecting logs**: KacaSQL emits all logs and JSON audit entries strictly to `stderr` (and optionally `audit_log_path`, never `stdout`). Test startup manually via:

  ```bash
  KACASQL_CONFIG=./connections.yaml uv run kacasql --log-level DEBUG
  ```
