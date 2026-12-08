# KacaSQL test databases

Ephemeral PostgreSQL 16 and MySQL 8.4 containers that the integration tests in `tests/integration/` run against. There are no volumes, so each `down` followed by `up` re-seeds from `init-postgres.sql` / `init-mysql.sql`.

```bash
docker compose -f docker/docker-compose.yml up -d --wait     # healthy only after seeding finishes (~20s)
KACASQL_TEST_PG_DSN=postgresql://kacasql:kacasql_dev_password@127.0.0.1:5439/ecommerce \
KACASQL_TEST_MYSQL_DSN=mysql://kacasql:kacasql_dev_password@127.0.0.1:3309/ecommerce \
  uv run pytest
docker compose -f docker/docker-compose.yml down
```

| Engine | Port | Database | User / password |
| --- | --- | --- | --- |
| PostgreSQL 16 | 5439 | `ecommerce` (+ schema `analytics`) | `kacasql` / `kacasql_dev_password` |
| MySQL 8.4 | 3309 | `ecommerce` (+ database `analytics`) | `kacasql` / `kacasql_dev_password` |

These credentials are for local testing only.

## Data contract

All data is deterministic (no `random()`). Tests assert the values below exactly. If you change the seed, update the tests in the same change.

### 1. Core fixtures (don't change)

Older tests (`test_postgres_adapter.py`, `test_mysql_adapter.py`, `test_v1_1_stress_and_guardrails.py`) depend on these staying tiny:

| Table | Rows | Relied-on facts |
| --- | --- | --- |
| `users` | 2 | Alice (`1111…`) and Budi (`2222…`), tenant 101. PII columns are exactly `password_hash`, `api_token`, `nik`. Emails are `*@example.com`. |
| `products` | 2 | `SKU-KB-001`, `SKU-MS-002` |
| `orders` | 2 | `status` enum `PENDING, PAID, SHIPPED, CANCELLED`. Order #2 `notes` is 2500 × `'A'`. Indexes are `idx_orders_user_status` and `idx_orders_tenant_id`. |
| `order_items` | 3 | FK to `orders` and `products` |
| `active_orders_summary` | view | Non-cancelled orders joined with email |
| `analytics.daily_metrics` | 1 | Has a `tenant_id` column (multi-schema search) |

Comments are stored as UTF-8 (`'Bcrypt hash — must be masked by KacaSQL'`). MySQL needs `SET NAMES utf8mb4` for this.

### 2. Extended fixtures (v1.2)

| Table | Rows | Purpose |
| --- | --- | --- |
| `user_events` | 200,000 | Volume table, above the default `scan_row_threshold` of 100k. `event_type` cycles through `page_view, add_to_cart, checkout, search, login` (40,000 each) and is **not indexed** on purpose. `(user_id, occurred_at)` is indexed. `occurred_at = 2026-01-01 00:00 UTC + g minutes` for g = 1..200000; even g belongs to Alice, odd g to Budi. Used by `TABLESAMPLE`, the plan guard, and the index advisor. |
| `support_tickets` | 5 | Value-level PII hidden in `body` (TEXT) and `metadata` (JSON): a card number `4111 1111 1111 1111`, NIK, a JWT, NPWP, emails, and a custom key `kaca_live_…`. Contains 8 PII values in total; ticket #4 is clean. `priority` is an enum `LOW, MEDIUM, HIGH, URGENT`. |
| `billing_tokens` | 2 | Sensitive table, meant to be hidden with `blocked_tables`. FK to `users`. |
| `audit_logs` | 3 | Sensitive table, meant to be hidden with `blocked_tables` (e.g. `audit_*`). |
| `shipments` | 2 | FK chain `shipments → orders → users` (depth 2 for `get_schema_subgraph`) |
| `product_reviews` | 4 | FK to `products` and `users`. It is 3 hops from `shipments`, so it is excluded at depth 2. |
| `analytics.user_event_daily` | — | **PostgreSQL only.** Materialized view (relkind `m`); `SUM(event_count) = 200000`. |
| `analytics.page_views` | 200 | **PostgreSQL only.** Partitioned table (relkind `p`) with partitions `page_views_2026_01` and `page_views_2026_02`. |

Both seeds end with `ANALYZE` (PostgreSQL) or `ANALYZE TABLE` (MySQL), so planner estimates match the seeded volume.

The contract is checked by `tests/integration/test_seed_data_contract.py`.
