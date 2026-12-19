# Configuration Reference (`connections.yaml`)

KacaSQL is configured declaratively via a YAML file pointed to by `KACASQL_CONFIG` (default: `./connections.yaml`). See [config/connections.example.yaml](../config/connections.example.yaml) for a full template.

---

## 1. Global `defaults`

```yaml
defaults:
  # Modular toolsets (v2.0): "core" (default) and/or "analytics".
  toolsets:
    - "core"
    - "analytics"
  pool_min_size: 1
  pool_max_size: 4
  audit_log_path: ~/.kacasql/audit.jsonl     # or set KACASQL_AUDIT_LOG env var
  audit_redact_sql_literals: true
  audit_max_sql_chars: 2000
  audit_max_bytes: 10485760                  # 10 MB rotation threshold
  guardrails:
    timeout_ms: 15000
    default_max_rows: 50
    max_rows: 200
    max_cell_chars: 1000
    max_payload_bytes: 51200                 # 50 KB streaming row cap
    scan_row_threshold: 100000
    block_credential_tables: true            # v2.0 default denylist
    pii_value_presets:
      - "credit_card"
      - "jwt"
  masked_columns:
    - "*password*"
    - "*secret*"
    - "*token*"
    - "api_key*"
    - "credit_card*"
    - "nik"
```

> **Backward Compatibility:** Legacy `v1.0` flat fields (`query_timeout_sec`, `hard_max_rows`, `masked_columns`) and `v1.1` `block_full_table_scan` continue to work seamlessly alongside `guardrails:`.

---

## 2. Supported Engines

### PostgreSQL (`engine: postgres`) & MySQL (`engine: mysql`)

Credentials are loaded lazily from environment variables (`dsn_env` only — never plaintext in YAML).

```yaml
connections:
  prod_replica_pg:
    engine: postgres
    dsn_env: PROD_REPLICA_PG_DSN
    environment: prod                        # local | dev | staging | prod
    access_mode: read_only                   # strictly read_only forever
    owner: "backend-platform"                # optional metadata (v2.0)
    tags: ["core", "ecommerce", "replica"]   # optional metadata (v2.0)
    description: "Production read-replica"
```

### SQLite (`engine: sqlite`)

Opened strictly in read-only URI mode (`mode=ro`) plus `PRAGMA query_only = ON`. Provide **either** `path` **or** `dsn_env` (never both).

```yaml
  local_sqlite:
    engine: sqlite
    path: ./data/app.sqlite
    environment: local
    access_mode: read_only
    description: "Local SQLite database"
```

### DuckDB (`engine: duckdb`, requires `kacasql[duckdb]`)

Opened with `read_only=True` for `.duckdb` files (or `:memory:` for local Parquet/CSV queries). Provide **either** `path` **or** `dsn_env` (never both).

```yaml
  local_duckdb:
    engine: duckdb
    path: ./data/warehouse.duckdb            # or ":memory:"
    allowed_paths:                           # optional local dirs for read_parquet()/read_csv()
      - "./data/parquet"
    environment: local
    access_mode: read_only
    owner: "data-analytics"
    tags: ["analytics", "local"]
    description: "Local DuckDB warehouse and Parquet analytics sandbox"
```

- If `allowed_paths` is omitted/empty, DuckDB sets `enable_external_access = false` and `sql_guard` rejects all file-reading queries.
- Remote URLs (`http://`, `https://`, `s3://`, `gs://`) are rejected fail-fast in `allowed_paths`.

---

## 3. Built-in SSH Bastion & Declarative TLS (PostgreSQL & MySQL)

Eliminate manual `ssh -L` terminals using native `asyncssh` port forwarding and declarative TLS:

```yaml
  staging_pg:
    engine: postgres
    dsn_env: STAGING_PG_DSN
    environment: staging
    access_mode: read_only
    ssh_tunnel:
      host: bastion.company.com
      port: 22
      user: deploy
      private_key_path: ~/.ssh/id_ed25519
      passphrase_env: SSH_KEY_PASSPHRASE     # *_env only, never plaintext
      strict_host_key_checking: true
    tls:
      mode: verify-full                      # disable | prefer | require | verify-ca | verify-full
      ca_cert_path: ~/.certs/rds-ca.pem
```

- `ssh_tunnel` and `tls` are rejected fail-fast on local embedded engines (`sqlite`, `duckdb`).

---

## 4. Semantic Annotations (Business Data Dictionary)

Embed domain context directly in `connections.yaml`. Notes are automatically injected into `list_tables`, `describe_table`, `get_schema_subgraph`, and `sample_rows`.

```yaml
    annotations:
      tables:
        orders_legacy: "DEPRECATED. Do not query; use orders_v2 instead."
        orders_v2: "Primary transactional table. status: 1=PENDING, 2=PAID, 3=CANCELLED."
      columns:
        orders_v2.amount_cents: "Stored in minor currency units (divide by 100 for IDR/USD)."
```

- Keys are case-insensitive; schema-qualified keys (`public.orders_v2`) take precedence over unqualified ones.

---

## 5. Per-Connection `guardrails:` Overrides

```yaml
    guardrails:
      timeout_ms: 5000
      max_rows: 100
      max_payload_bytes: 51200
      full_scan_guard_mode: block            # block | warn | off (default: block on prod, off elsewhere)
      scan_row_threshold: 100000
      block_credential_tables: true          # set false explicitly to opt out on local/dev
      allowed_schemas: ["public", "analytics"]
      blocked_tables: ["audit_logs", "private.*"]
      custom_pii_columns: ["email", "phone*", "npwp"]
      pii_value_presets: ["credit_card", "jwt", "id_nik", "id_npwp", "email"]
      custom_pii_value_patterns:
        - name: "internal_api_key"
          pattern: "kaca_live_[A-Za-z0-9]{24,}"
```
