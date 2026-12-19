# KacaSQL

> **See through your database with AI — without ever breaking it.** Strict read-only, multi-connection SQL & Analytics Model Context Protocol (MCP) server for **PostgreSQL**, **MySQL**, **SQLite**, and **DuckDB**, built for backend developers and data analysts.

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg) ![Version: 2.0.0](https://img.shields.io/badge/version-2.0.0-brightgreen.svg) <img src="https://github.com/halovina/kacasql/actions/workflows/ci.yml/badge.svg" alt="CI" width="80" />

*Kaca* means **glass** in Indonesian: your AI assistant can clearly inspect schemas, relationships, profiles, sample data, and execution plans—while a strict read-only barrier and production guardrails keep your data untouchable.

---

## Highlights

- **Strict Read-Only — Forever**: Multi-layer defense via `sqlglot` AST validation, `EXPLAIN`-first full-scan blocker (default `block` on `prod`), and database-level read-only sessions + millisecond timeouts.
- **OLTP + OLAP Multi-Engine**: Connect to **PostgreSQL**, **MySQL**, **SQLite**, and **DuckDB** (`.duckdb` + sandboxed local Parquet/CSV via `kacasql[duckdb]`) in one server, with built-in SSH bastion tunneling (`asyncssh`) and declarative TLS.
- **PII Protection & Privacy-First Audit**: Column-name glob masking, ReDoS-safe value-level regex redaction (`credit_card`, `jwt`, `id_nik`, `id_npwp`, `email`), default credential table denylist, zero credential leakage, and optional local JSONL audit trail with SQL literal redaction.
- **AI Context & Data Analyst Toolsets**: Modular `core` (11 tools) + opt-in `analytics` (3 tools: `profile_table`, `check_freshness`, `compare_schemas`), compact JSON output, `get_schema_subgraph`, `sample_rows`, YAML semantic annotations, and structured `EXPLAIN` index advisor.

---

## Quick Start

1. Create `~/.config/kacasql/connections.yaml` from [config/connections.example.yaml](./config/connections.example.yaml).
2. Point your MCP client (**Antigravity IDE**, **Claude Desktop**, Cursor, etc.) to `kacasql` via `uvx`:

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

See [userguide/getting-started.md](./userguide/getting-started.md) for complete setup instructions, optional DuckDB extras, multi-connection `env` examples, and troubleshooting.

---

## User Guide

| Guide | Contents |
| --- | --- |
| [Getting Started](./userguide/getting-started.md) | `uvx` & local setup, Antigravity IDE, Claude Desktop, example prompts, troubleshooting |
| [Configuration Reference](./userguide/configuration.md) | `connections.yaml`, modular `toolsets`, Postgres/MySQL/SQLite/DuckDB, SSH Bastion, TLS, Semantic Annotations |
| [Security & Guardrails](./userguide/security-and-guardrails.md) | Strict read-only layers, `EXPLAIN`-first guard, access control, DuckDB path sandbox, PII masking, JSONL audit |
| [MCP Tools Reference](./userguide/tools-reference.md) | All `core` (11) & `analytics` (3) tools, MCP Resource (`overview`), and Prompts |
| [Development, Testing & Migration](./userguide/development-and-testing.md) | Mock-first unit tests, Docker integration tests, DuckDB seed script, and `v1.x → v2.0.0` migration guide |

---

## Roadmap

- **`v1.0` – `v1.3` (Done)**: PostgreSQL, MySQL & SQLite read-only engines, production guardrails, PII masking, AI context discovery (`get_schema_subgraph`, `sample_rows`, annotations, index advisor), built-in SSH Bastion & TLS.
- **`v2.0` (Done)**: Modular toolsets (`core` + `analytics`), Data Analyst tools (`profile_table`, `check_freshness`, `compare_schemas`), DuckDB strict read-only engine + `allowed_paths` sandbox, `check_connections`, `list_tables(schema="*")`, partitioned table stats, compact JSON, and default credential table denylist.
- **`v2.1` (Planned)**: BigQuery read-only adapter (`kacasql[bigquery]`), pre-flight `dry_run` cost guard (`max_bytes_billed`), and masked large-result offloading to Parquet/CSV.
- **`v2.2` (Planned)**: Verified parameterized queries (YAML) and lightweight semantic layer (`metrics` & business `glossary`). See [docs/kacasql_roadmap_v2.md](./docs/kacasql_roadmap_v2.md).

## Changelog & License

- **Changelog**: [CHANGELOG.md](./CHANGELOG.md)
- **Security Policy**: [SECURITY.md](./SECURITY.md)
- **License**: MIT — see [LICENSE](./LICENSE)
