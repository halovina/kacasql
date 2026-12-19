# Security & Production Guardrails

KacaSQL is designed from the ground up as **Strict Read-Only — Forever**. Every layer fails closed so you can safely point AI assistants at `local`, `staging`, and `prod` read-replicas.

---

## 1. Multi-Layer Strict Read-Only Enforcement

1. **Layer 1 — SQL AST Validation (`sqlglot`)**:
   - Dialect-aware parsing (`postgres`, `mysql`, `sqlite`, `duckdb`).
   - Rejects multi-statement SQL, DML/DDL (`INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`, `ALTER`, `TRUNCATE`), write-CTEs (`WITH ... DELETE`), `SELECT INTO`, `FOR UPDATE`/`FOR SHARE`, `COPY`, `ATTACH`/`DETACH`, `INSTALL`/`LOAD`, `PRAGMA` mutations, and dangerous DB functions (`pg_read_file`, `set_config`, `dblink*`, `LOAD_FILE`, `GET_LOCK`, `BENCHMARK`, `load_extension`, `duckdb_secrets`, `getenv`, `*_scan`).
   - Fails closed on parse errors.
2. **Layer 1.5 — EXPLAIN-First Full Table Scan Blocker**:
   - Controlled by `guardrails.full_scan_guard_mode: block | warn | off` (defaults to **`block` on `environment: prod`**, `off` elsewhere).
   - **PostgreSQL**: Detects `Seq Scan` / `Parallel Seq Scan` (measuring rows **read** via `max(Plan Rows, pg_class.reltuples)`) above `scan_row_threshold`, with a limit-aware exception for small `LIMIT` peeks without sorts/aggregates/hashes.
   - **MySQL**: Detects `ALL` and `index` scans above `scan_row_threshold`.
   - **`warn` mode**: Executes the query and attaches `plan_guard_warning` + audit log marker so teams can measure impact before enforcing `block`.
3. **Layer 2 — Database Session Guard**:
   - **PostgreSQL**: `BEGIN TRANSACTION READ ONLY` + `SET LOCAL statement_timeout` + `ROLLBACK`.
   - **MySQL**: `START TRANSACTION READ ONLY` + `SET SESSION max_execution_time` + `ROLLBACK`.
   - **SQLite**: `file:<path>?mode=ro` + `PRAGMA query_only = ON` + `set_progress_handler` deadline timeout.
   - **DuckDB**: `read_only=True` + `autoinstall_known_extensions=false` + `autoload_known_extensions=false` + `enable_external_access=false` (when `allowed_paths` is empty) + `lock_configuration=true` + `conn.interrupt()` deadline timeout.

---

## 2. Granular Access Control & Credential Table Denylist

Enforced across **both** discovery/inspection/analytics tools **and** `sqlglot` SQL AST checks:

- **`allowed_schemas`**: Restricts visibility and queries to permitted schemas only.
- **`blocked_tables`**: Supports exact names (`audit_logs`), schema-qualified names (`private.secrets`), and globs (`billing_*`, `private.*`).
- **Default Credential Table Denylist (`v2.0`)**: Automatically blocks tables matching `*token*`, `*credential*`, `*signing_key*`, and `password_*` (`block_credential_tables: true`). Can be opted out explicitly (`block_credential_tables: false`) on local connections if needed.

---

## 3. DuckDB Local File Sandboxing (`allowed_paths`)

- By default (`allowed_paths: []`), all DuckDB file-reading functions (`read_parquet`, `read_csv`, `read_json`, `glob`, etc.) and implicit `FROM 'file.parquet'` queries are **blocked**.
- When `allowed_paths` is configured, every path literal is resolved canonically and must stay inside one of the allowed directories.
- Parent traversal (`..`), remote URLs (`http://`, `https://`, `s3://`, `gs://`), and dynamic path expressions (`concat(...)`) are always blocked.

---

## 4. Full PII Protection (Column + Value Level)

Applied across `execute_read_query`, `sample_rows`, and `profile_table`:

- **Column-Level Masking**: Case-insensitive glob matching (`*password*`, `*secret*`, `*token*`, `api_key*`, `credit_card*`, `nik`, plus `custom_pii_columns`) replaces values with `***MASKED***`.
- **Masking Transparency (`v2.0`)**: `describe_table` marks matching columns with `masked: true` and `mask_reason` so AI agents know masked cells are intentional.
- **Value-Level Redaction**: ReDoS-safe built-in presets (`credit_card`, `jwt`, `id_nik`, `id_npwp`, `email`) and `custom_pii_value_patterns` recursively redact sensitive values inside free-text strings, JSON/JSONB objects, and arrays.

---

## 5. Context-Window Caps & Privacy-First Audit Trail

- **Caps**: `timeout_ms`, `max_rows`, `max_cell_chars`, streaming `max_payload_bytes` (default 50 KB) with structured `_meta` truncation hints, and compact JSON responses (null envelope fields omitted while preserving SQL `NULL` cells inside `rows`).
- **Zero Credential Leakage**: DSNs, SSH passphrases, passwords, and hosts are loaded lazily from `*_env` variables and scrubbed from all tool outputs, error messages, and logs.
- **JSONL Audit Trail**: Optional local file (`audit_log_path` / `KACASQL_AUDIT_LOG`) with default SQL literal redaction (`audit_redact_sql_literals: true`), SHA-256 `sql_hash`, POSIX `0600` permissions, size-capped rotation (`audit_max_bytes`), and fail-safe writes. All runtime logs go strictly to `stderr` (never `stdout`).
