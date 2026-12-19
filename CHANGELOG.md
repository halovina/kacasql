# Changelog

All notable changes to **KacaSQL** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-19

### Added
- **Modular Toolsets (`defaults.toolsets`)** (`core/config.py`, `server.py`, `tools/analytics.py`):
  - Enable `core` (backend developer tools, default for backward compatibility) and/or `analytics` (data analyst tools) cleanly in `connections.yaml` to keep the LLM tool surface lean.
- **Core Data Analyst Tools (`toolsets: ["analytics"]`)** (`tools/analytics.py`, `core/schema_diff.py`, `adapters/*`):
  - **`profile_table`**: Per-column null %, distinct count, min/max, and top-N frequent values. Uses fast `pg_catalog.pg_stats` on PostgreSQL (zero full-table scan), native `SUMMARIZE` on DuckDB, and bounded sampling fallback on MySQL/SQLite — with full column- and value-level PII masking applied to `min_value`, `max_value`, and `top_values`.
  - **`check_freshness`**: Auto-detects primary timestamp columns (`updated_at`, `modified_at`, `created_at`, etc.) and returns `MAX(col)` alongside `stats_last_analyzed` across PostgreSQL, MySQL, SQLite, and DuckDB.
  - **`compare_schemas(connection_a, connection_b)`**: Engine-agnostic schema drift comparison (missing tables, column additions/removals, type/nullability changes, index diffs, and `row_delta`) respecting `allowed_schemas` and `blocked_tables` independently on both connections.
- **DuckDB Strict Read-Only Engine (`engine: duckdb`, optional extra `kacasql[duckdb]`)** (`adapters/duckdb.py`, `core/sql_guard.py`, `docker/init-duckdb.py`):
  - Opens `.duckdb` files with `read_only=True` (or `:memory:` for local Parquet/CSV analytics), applies session hardening (`autoinstall_known_extensions=false`, `autoload_known_extensions=false`, `enable_external_access=false` when `allowed_paths` is empty, `lock_configuration=true`), and enforces query timeouts via `conn.interrupt()`.
  - `sql_guard.py` adds `duckdb` dialect enforcement blocking `COPY`/`ATTACH`/`INSTALL`/`LOAD`/`EXPORT`/`PRAGMA`, unsafe functions (`duckdb_secrets`, `getenv`, `*_scan`), and sandboxing `read_parquet`/`read_csv`/`read_json`/`glob` and implicit `FROM 'file.parquet'` strictly within configured `allowed_paths` (blocking `..` traversal, remote URLs, and dynamic path expressions).
- **Discovery, Health & Metadata Ergonomics** (`tools/discovery.py`, `tools/inspection.py`, `core/formatter.py`, `adapters/postgres.py`):
  - **`check_connections`**: Concurrent health check across all (or selected) connections returning status, `latency_ms`, `server_version`, `database_name`, and sanitized errors in one round-trip.
  - **Multi-Schema `list_tables(schema="*")`**: Scans all permitted non-system schemas concurrently in a single call.
  - **Partitioned Table Stats & `stats_last_analyzed`**: `PostgresAdapter.list_tables` and `describe_table` aggregate `estimated_rows`, `total_size`, and `stats_last_analyzed` across all leaf partitions via `pg_partition_tree` + `pg_stat_all_tables`.
  - **PII Masking Transparency in `describe_table`**: Columns matching configured PII patterns now include `masked: true` and `mask_reason`.
  - **Connection Metadata**: Optional `owner` and `tags` fields on `ConnectionConfig`, exposed safely in `list_connections`.
- **Optional Extras (`pyproject.toml`)**: Added `kacasql[duckdb]`, `kacasql[bigquery]`, and `kacasql[all]` so base `uvx kacasql` installs remain lightweight.
- **Mock-First Unit Tests (`tests/unit/test_v2_*.py`)**: 44 new mock-simulated unit tests covering Config v2, tool ergonomics, analytics tools, and DuckDB sandboxing (279 total unit tests passing).

### Changed (Breaking Changes — Migration Guide v1.x → v2.0.0)
- **Sampling Tool Consolidated (`get_table_sample` → `sample_rows`)**: Removed the redundant `get_table_sample` MCP tool; use `sample_rows` instead (supports optional `columns` projection, `TABLESAMPLE` on large PostgreSQL tables, and full PII masking). `BaseDatabaseAdapter.get_table_sample` remains intact for custom adapter compatibility.
- **Compact JSON Responses (`strip_nulls`)**: Tool response envelopes now omit keys whose value is `null` to save LLM context tokens. SQL `NULL` values inside query/sample `rows` are always preserved.
- **Default Credential Table Denylist (`block_credential_tables: true`)**: Tables matching `*token*`, `*credential*`, `*signing_key*`, or `password_*` are now blocked by default across discovery, inspection, and SQL execution. To opt out on a local/dev connection, explicitly set `guardrails.block_credential_tables: false`.

## [1.3.2] - 2026-12-19

### Added
- **Built-in SSH Bastion & Declarative TLS Tunneling (`src/kacasql/tunnels/ssh.py`, `src/kacasql/tunnels/tls.py`)**:
  - Native async SSH port forwarding powered by `asyncssh` (`ssh_tunnel:` block in `connections.yaml`), eliminating manual `ssh -L` terminals. Enforces `*_env`-only credential hygiene (`passphrase_env`, `password_env`; plaintext secrets rejected fail-fast), defaults to `strict_host_key_checking: true`, lazily opens tunnels per connection, and closes them cleanly on shutdown.
  - Declarative `tls:` configuration (`disable | prefer | require | verify-ca | verify-full`, `ca_cert_path`, paired `client_cert_path`/`client_key_path`, and `server_hostname`) integrated into `PostgresAdapter` (using `hostaddr` so `verify-full` validates the real remote hostname over SSH tunnels) and `MySQLAdapter`.
  - Added `TunnelError` and expanded error sanitization for `ssh://` URIs and `passphrase=` fragments.
- **SQLite Strict Read-Only Engine (`engine: sqlite`, `src/kacasql/adapters/sqlite.py`)**:
  - Powered by `aiosqlite`, strictly enforcing `file:<path>?mode=ro` URI mode + `PRAGMA query_only = ON` + `BEGIN ... ROLLBACK` transactions, plus deadline-based `set_progress_handler` query timeouts.
  - Full `BaseDatabaseAdapter` support: schema/table/view discovery (mapping default `schema="public"` seamlessly to `"main"`), `describe_table` (columns, PKs, indexes, FKs, `sqlite_stat1` row estimates), outbound/inbound relationships, `sample_rows` with catalog-validated column projection, `EXPLAIN QUERY PLAN` integration with `plan_guard` and `plan_advisor`, and basename-only `get_overview` (never leaking full local filesystem paths).
  - Supports either `path` or `dsn_env` (mutually exclusive) on `sqlite` connections.
  - Extended `sql_guard.py` to block SQLite-specific unsafe statements/functions (`ATTACH`, `DETACH`, `REINDEX`, `load_extension`, `sqlite_load_extension`, `fts3_tokenizer`).
- **Tests (`tests/unit/test_v1_3_ssh_tls_sqlite.py`)**: 13 unit and end-to-end tests covering SSH tunnel config/lifecycle, TLS contexts/kwargs, SQLite strict read-only enforcement, timeout progress handler, EXPLAIN/plan guard/advisor, and access control.

## [1.2.1] - 2026-12-13

### Added
- **Automated Wheel & Release Publishing (`.github/workflows/release.yml`)**: Pushing a `v*` git tag now verifies tag/version parity against `pyproject.toml`, runs unit tests, builds `.whl` and `.tar.gz` via `uv build`, smoke-tests the built wheel (`kacasql --version`), generates `SHA256SUMS.txt`, attaches GitHub build provenance attestation (`actions/attest-build-provenance`), extracts release notes from `CHANGELOG.md`, and publishes all artifacts to GitHub Releases.

### Changed
- **Single-Source Version Resolution (`src/kacasql/__init__.py`)**: `__version__` now reads dynamically from `importlib.metadata.version("kacasql")` with a `tomllib` fallback to `pyproject.toml`, eliminating manual version duplication.
- **PEP 639 License Metadata (`pyproject.toml`)**: Migrated to `hatchling>=1.27`, `license = "MIT"`, and `license-files = ["LICENSE"]`.
- **Wheel-First `uvx` Setup Docs (`README.md`)**: Updated Antigravity IDE and Claude Desktop MCP config examples to install directly from the prebuilt GitHub Release `.whl`.

## [1.2.0] - 2026-12-08

### Added
- **`get_schema_subgraph` Tool** (`tools/schema.py`, `core/schema_graph.py`): Engine-agnostic BFS over outbound + inbound foreign keys (`depth` 0–2, `max_tables` 1–50, up to 10 targets) returning compact DDL-like table summaries (types, PKs, FKs, non-PK indexes, enum values, comments, annotations) plus intra-subgraph FK edges. Respects `allowed_schemas`/`blocked_tables` (hidden neighbors and FKs never leak), degrades neighbor errors to `warnings`, and enforces `max_payload_bytes` with `_meta` truncation hints and `omitted_tables`.
- **`sample_rows` Tool** (`tools/sampling.py`): Fast masked sampling with optional column projection (catalog-validated, case-insensitive). PostgreSQL uses `TABLESAMPLE SYSTEM (1)` on physical tables with ≥10k estimated rows and falls back to `LIMIT`; MySQL uses `LIMIT`. All cells go through column + value PII masking, cell truncation, and payload caps; column annotations are returned alongside.
- **Semantic Annotations / Business Data Dictionary** (`core/config.py`, `core/annotations.py`): Per-connection `annotations.tables` / `annotations.columns` YAML block (case-insensitive, schema-qualified keys take precedence, validated fail-fast) injected into `list_tables`, `describe_table`, `get_schema_subgraph`, and `sample_rows`.
- **Structured Query Linter & Index Advisor** (`core/plan_advisor.py`): `explain_query` now returns `advice` items (severity-sorted) combining `sqlglot` AST lint (non-sargable predicates, leading-wildcard `LIKE`, alias-aware WHERE/JOIN/ORDER BY column extraction), PostgreSQL/MySQL JSON plan analysis (full scans, large/disk sorts, nested loops over full scans, hash spills, implicit casts, filesort, temporary tables, row misestimates), and an index cross-check producing `missing_index` advice with suggested `CREATE INDEX` text. Fail-safe: advisor errors never break `explain_query`.
- **Enum Values in `describe_table`**: PostgreSQL enum labels (`pg_enum`) and MySQL `enum(...)`/`set(...)` labels exposed as `enum_values` (only on enum columns).
- **Full-scan guard modes** (`core/config.py`, `core/plan_guard.py`): new `guardrails.full_scan_guard_mode: block | warn | off`. `warn` runs the pre-flight EXPLAIN but still executes the query, attaching `plan_guard_warning` (`message`, `hint`, `offending_scans`) to the result and recording `detail: "plan_guard_warning"` in the audit trail — useful for measuring how often the guard would fire before enforcing it. The legacy `block_full_table_scan: true | false` keeps working (maps to `block` / `off`); setting both in the same `guardrails` block is a config error. Defaults are unchanged (`block` on `environment: prod`, `off` elsewhere), and the connection level overrides `defaults`.
- `AccessPolicy.precheck_table_access` shared pre-DB access check; `BaseDatabaseAdapter.sample_rows` with a backward-compatible default (delegates to `get_table_sample`) so pre-v1.2 custom adapters keep working.
- Unit tests (`tests/unit/test_v1_2_context.py`) and live PG/MySQL integration tests (`tests/integration/test_v1_2_context_live.py`).

### Changed
- `debug-slow-query` and `explore-table-context` prompts and server instructions now guide agents to `get_schema_subgraph`, `sample_rows`, and `explain_query` `advice`.
- **Limit-aware exception covers filtered `LIMIT` on PostgreSQL**: `SELECT … WHERE <unindexed filter> LIMIT n` is no longer blocked when the estimated rows read before the LIMIT is satisfied — `n × table rows / matching rows`, from the planner's selectivity and `pg_class.reltuples` — stays under `scan_row_threshold` (e.g. `event_type = 'checkout' LIMIT 5` over 200k rows reads ~25). Still blocked: values the planner expects to be rare (the LIMIT does not cut the scan short), large limits, any sort/aggregate/hash between the LIMIT and the scan, and tables without catalog statistics. Like the planner, the estimate assumes matches are spread evenly; clustered data can read more, which `statement_timeout` still bounds. MySQL is unchanged (its plans report rows examined directly).
- All v1.1 tool outputs are unchanged unless annotations are configured or a column is an enum (additive fields only); `get_table_sample` remains available.

### Fixed
- **EXPLAIN-first guard on PostgreSQL now compares rows READ, not rows returned** (`core/plan_guard.py`, `PostgresAdapter.get_relation_row_estimates`): `Seq Scan` `Plan Rows` is the post-filter estimate, so a selective filter over a large unindexed table (e.g. 200k rows read, ~40k returned) slipped under `scan_row_threshold`. The guard now uses `max(Plan Rows, pg_class.reltuples)` for relations visible on the search path or in explicitly referenced schemas, and reports `estimated_output_rows` alongside `estimated_rows` in `offending_scans`. Behavior change: such queries are now blocked when `block_full_table_scan` is enabled (default on `environment: prod`), matching MySQL. The limit-aware exception for unfiltered `LIMIT` peeks is unchanged; if the catalog lookup fails the guard falls back to plan estimates. Custom adapters keep working through a default `get_relation_row_estimates` that returns `{}`.
- `db://{connection_id}/overview` resource returned `internal_error` whenever `allowed_schemas` was configured (it filtered `SchemaInfo` objects as strings); it now filters schemas correctly.
- Index advisor no longer reports `implicit_cast` for binary-coercible `varchar`/`text` casts that PostgreSQL prints in plan filters (e.g. `(provider)::text = 'OVO'::text`), which do not prevent index usage.
  When table metadata is available, real casts on non-string columns (e.g. `(id)::text` on an integer, or an enum cast to text) are still reported.
- Audit SQL redaction now always renders literals as `?` (as documented) instead of the dialect placeholder (`%s` on PostgreSQL), so identical queries produce identical `sql_template` and `sql_hash` across engines. Note: `sql_hash` values for PostgreSQL queries differ from v1.1 audit records.

### Test infrastructure
- Extended deterministic Docker seed data (`docker/init-postgres.sql`, `docker/init-mysql.sql`) without touching the core fixtures existing tests rely on: a 200k-row `user_events` volume table (unindexed `event_type`), `support_tickets` with value-level PII in text/JSON, sensitive `billing_tokens`/`audit_logs`, a deeper FK graph (`shipments`, `product_reviews`), plus a PostgreSQL materialized view and partitioned table. Data contract documented in `docker/README.md`.
- `docker-compose.yml`: PostgreSQL healthcheck now uses TCP (`pg_isready -h 127.0.0.1`) so containers report healthy only after seeding completes; UTC timezone on both engines; MySQL runs with `utf8mb4` and the init script sets `SET NAMES utf8mb4` (fixes mangled `—` in column comments).
- `tests/integration/test_seed_data_contract.py`: live checks for exact seed counts, `TABLESAMPLE` sampling, default-threshold plan guard, index advisor, value-level PII redaction, blocked sensitive tables, and depth-2 subgraphs.

### Tests
- End-to-end MCP protocol flow suite (`tests/unit/test_mcp_flows.py`) driving every tool, the resource, and both prompts through the official in-process `mcp.Client` (legacy handshake + auto mode): schema validation, connection resolution, access control, SQL AST guard ordering, EXPLAIN-first guard, row/payload caps, PII masking, error sanitization, audit trail, stdout hygiene, and pool shutdown on disconnect.

## [1.1.0] - 2026-12-06

### Added
- **Declarative `guardrails:` YAML Block** (`core/config.py`): Structured guardrail settings at both `defaults` and per-connection levels (`timeout_ms`, `max_rows`, `max_payload_bytes`, `block_full_table_scan`, `scan_row_threshold`, `allowed_schemas`, `blocked_tables`, `custom_pii_columns`, `pii_value_presets`, `custom_pii_value_patterns`), with 100% backward compatibility for v1.0 flat config fields.
- **Hard Payload Byte Truncation & `_meta` Hints** (`core/formatter.py`): Enforces `max_payload_bytes` (default `51200` / 50 KB) via streaming row assembly and emits structured `_meta` truncation metadata (`truncation_reason`, `returned_rows`, `payload_bytes`, `hint`) for LLM self-correction.
- **Granular Access Control (`allowed_schemas` & `blocked_tables`)** (`core/access_control.py`, `core/sql_guard.py`): 2-layer enforcement across all discovery/inspection tools, `db://{connection_id}/overview`, and `sqlglot` AST table/schema checks (supporting exact names, schema-qualified names, and glob patterns while safely ignoring local CTE aliases).
- **Value-Level PII Masking & Presets** (`core/formatter.py`): Built-in ReDoS-safe presets (`credit_card`, `jwt`, `id_nik`, `id_npwp`, `email`) plus user-defined custom regex patterns (`custom_pii_value_patterns`) with fail-fast validation at config load to redact sensitive values leaked inside free-text or `JSONB` columns.
- **EXPLAIN-First Full Table Scan Blocker** (`core/plan_guard.py`): Pre-flight `EXPLAIN (FORMAT JSON)` / `EXPLAIN FORMAT=JSON` inspection before `execute_read_query`. Defaults automatically to `true` for `environment: prod` and `false` for non-prod, accounts for PostgreSQL `Parallel Seq Scan` workers, includes a limit-aware exception for simple `LIMIT` scans without filters/blocking operators, and blocks MySQL `ALL`/`index` scans above `scan_row_threshold`.
- **Privacy-First Local JSONL Audit Trail** (`core/audit.py`, `core/logging_utils.py`): Optional persistent local audit log (`audit_log_path` / `KACASQL_AUDIT_LOG`) with default SQL literal redaction (`audit_redact_sql_literals: true`), SHA-256 `sql_hash`, POSIX `0600` file permissions, size-capped single-backup rotation (`audit_max_bytes`), and fail-safe I/O handling.
- **CLI `--version` Flag** (`kacasql --version`).
- **Comprehensive Unit, Live PG/MySQL Integration & Multi-Scenario Stress Tests** (`tests/unit/test_v1_1_guardrails.py`, `tests/integration/test_v1_1_stress_and_guardrails.py`).

### Changed
- PostgreSQL and MySQL adapters now enforce exact millisecond `timeout_ms` directly in session transactions (`SET LOCAL statement_timeout` / `SET SESSION max_execution_time`).
- Updated `config/connections.example.yaml` and `.env.example` with `v1.1.0` guardrail and audit examples.

## [1.0.1] - 2026-12-03

### Fixed
- Auto URL-encoding for unencoded special characters in PostgreSQL and MySQL URI credentials (`%`, `@`, `#`, `:`, `/`, `?`).
- Fail-fast DSN validation and credential scrubbing across `psycopg` and `aiomysql` error logs.

## [1.0.0] - 2026-12-01

### Added
- Initial release of KacaSQL strict read-only, multi-connection MCP server for PostgreSQL (`psycopg` v3 async) and MySQL (`aiomysql`).
- 2-layer strict read-only enforcement (`sqlglot` AST validation + `READ ONLY` DB transactions with automatic `ROLLBACK`).
- 9 MCP tools (`list_connections`, `list_schemas`, `list_tables`, `search_schema`, `describe_table`, `get_table_relationships`, `get_table_sample`, `execute_read_query`, `explain_query`), 1 resource (`db://{connection_id}/overview`), and 2 developer prompts.
