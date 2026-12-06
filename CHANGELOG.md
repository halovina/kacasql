# Changelog

All notable changes to **KacaSQL** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
