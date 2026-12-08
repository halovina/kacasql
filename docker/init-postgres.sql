-- KacaSQL realistic e-commerce seed schema for local development & integration testing
--
-- Layout (see docker/README.md for the full data contract asserted by tests):
--   1. CORE fixtures   : users, products, orders, order_items, active_orders_summary, analytics.daily_metrics
--                        Tiny & deterministic. Existing tests assert EXACT values (2 users, order #2 notes
--                        = 2500 chars, ...). Do not add rows/columns here.
--   2. EXTENDED fixtures (v1.2): volume, value-level PII, sensitive tables, deeper FK graph,
--                        materialized view and partitioned table. All generated deterministically.

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TYPE order_status AS ENUM ('PENDING', 'PAID', 'SHIPPED', 'CANCELLED');

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id INT NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(150) NOT NULL,
    password_hash TEXT NOT NULL,
    api_token TEXT,
    nik VARCHAR(32),
    profile JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE users IS 'Registered platform users (contains PII columns for masking tests)';
COMMENT ON COLUMN users.password_hash IS 'Bcrypt hash — must be masked by KacaSQL';
COMMENT ON COLUMN users.tenant_id IS 'Multi-tenant organization identifier';

CREATE INDEX idx_users_tenant_created ON users (tenant_id, created_at DESC);

CREATE TABLE products (
    id SERIAL PRIMARY KEY,
    sku VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(200) NOT NULL,
    price NUMERIC(12, 2) NOT NULL CHECK (price >= 0),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE products IS 'Product catalog items';

CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    tenant_id INT NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    status order_status NOT NULL DEFAULT 'PENDING',
    total_amount NUMERIC(12, 2) NOT NULL CHECK (total_amount >= 0),
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE orders IS 'Customer purchase orders';
CREATE INDEX idx_orders_user_status ON orders (user_id, status);
CREATE INDEX idx_orders_tenant_id ON orders (tenant_id);

CREATE TABLE order_items (
    id SERIAL PRIMARY KEY,
    order_id INT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    product_id INT NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
    quantity INT NOT NULL CHECK (quantity > 0),
    unit_price NUMERIC(12, 2) NOT NULL CHECK (unit_price >= 0)
);

CREATE VIEW active_orders_summary AS
SELECT
    o.id AS order_id,
    u.email AS customer_email,
    o.status,
    o.total_amount,
    o.created_at
FROM orders o
JOIN users u ON u.id = o.user_id
WHERE o.status IN ('PENDING', 'PAID', 'SHIPPED');

COMMENT ON VIEW active_orders_summary IS 'Non-cancelled orders joined with customer email';

-- Secondary schema to verify multi-schema discovery & search
CREATE SCHEMA analytics;

CREATE TABLE analytics.daily_metrics (
    metric_date DATE PRIMARY KEY,
    tenant_id INT NOT NULL,
    total_orders INT NOT NULL DEFAULT 0,
    gross_revenue NUMERIC(14, 2) NOT NULL DEFAULT 0
);

-- Seed sample data
INSERT INTO users (id, tenant_id, email, full_name, password_hash, api_token, nik, profile) VALUES
    ('11111111-1111-1111-1111-111111111111', 101, 'alice@example.com', 'Alice Pratama', '$2b$12$secret_hash_alice', 'tok_live_alice_999', '3273010101900001', '{"tier": "gold", "city": "Jakarta"}'::jsonb),
    ('22222222-2222-2222-2222-222222222222', 101, 'budi@example.com', 'Budi Santoso', '$2b$12$secret_hash_budi', 'tok_live_budi_888', '3273010101900002', '{"tier": "silver", "city": "Bandung"}'::jsonb);

INSERT INTO products (sku, name, price, metadata) VALUES
    ('SKU-KB-001', 'Mechanical Keyboard', 1250000.00, '{"switches": "brown", "layout": "75%"}'::jsonb),
    ('SKU-MS-002', 'Ergonomic Mouse', 650000.50, '{"dpi": 4000, "wireless": true}'::jsonb);

INSERT INTO orders (tenant_id, user_id, status, total_amount, notes) VALUES
    (101, '11111111-1111-1111-1111-111111111111', 'PAID', 1900000.50, 'Deliver before 5pm'),
    (101, '22222222-2222-2222-2222-222222222222', 'PENDING', 650000.50, REPEAT('A', 2500));

INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES
    (1, 1, 1, 1250000.00),
    (1, 2, 1, 650000.50),
    (2, 2, 1, 650000.50);

INSERT INTO analytics.daily_metrics (metric_date, tenant_id, total_orders, gross_revenue) VALUES
    ('2026-11-30', 101, 2, 2550001.00);


-- =====================================================================================
-- 2. EXTENDED FIXTURES (v1.2)
-- =====================================================================================

CREATE TYPE ticket_priority AS ENUM ('LOW', 'MEDIUM', 'HIGH', 'URGENT');

-- 2a. Volume table: 200,000 rows (> default scan_row_threshold of 100,000).
--     Fixture for TABLESAMPLE sampling, the EXPLAIN-first full-scan blocker, and the index advisor.
--     `event_type` is intentionally NOT indexed; (user_id, occurred_at) is.
CREATE TABLE user_events (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_type VARCHAR(40) NOT NULL,
    session_ref VARCHAR(64) NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL
);

COMMENT ON TABLE user_events IS 'High-volume clickstream events (200k rows) for sampling & plan-guard tests';
COMMENT ON COLUMN user_events.event_type IS 'page_view | add_to_cart | checkout | search | login (NOT indexed on purpose)';

CREATE INDEX idx_user_events_user_occurred ON user_events (user_id, occurred_at);

INSERT INTO user_events (user_id, event_type, session_ref, payload, occurred_at)
SELECT
    CASE WHEN g % 2 = 0
        THEN '11111111-1111-1111-1111-111111111111'::uuid
        ELSE '22222222-2222-2222-2222-222222222222'::uuid
    END,
    (ARRAY['page_view', 'add_to_cart', 'checkout', 'search', 'login'])[1 + g % 5],
    'sess_' || lpad((g / 10)::text, 8, '0'),
    jsonb_build_object(
        'path', '/p/' || (g % 500),
        'device', (ARRAY['ios', 'android', 'web'])[1 + g % 3]
    ),
    TIMESTAMPTZ '2026-01-01 00:00:00+00' + make_interval(mins => g)
FROM generate_series(1, 200000) AS g;

-- 2b. Value-level PII hidden in free text / JSONB (column names look harmless).
--     Exercises pii_value_presets (credit_card, jwt, id_nik, id_npwp, email) and custom patterns.
CREATE TABLE support_tickets (
    id SERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    order_id INT REFERENCES orders(id) ON DELETE SET NULL,
    priority ticket_priority NOT NULL DEFAULT 'MEDIUM',
    subject VARCHAR(200) NOT NULL,
    body TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMESTAMPTZ '2026-11-01 09:00:00+00'
);

COMMENT ON TABLE support_tickets IS 'Customer support tickets whose free text contains PII values';

INSERT INTO support_tickets (user_id, order_id, priority, subject, body, metadata) VALUES
    ('11111111-1111-1111-1111-111111111111', 1, 'HIGH', 'Refund request',
     'Please refund to card 4111 1111 1111 1111. My NIK is 3273010101900001.',
     '{"contact": "alice.alt@example.com"}'::jsonb),
    ('22222222-2222-2222-2222-222222222222', 2, 'URGENT', 'Session token leaked',
     'Token leaked: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJidWRpIn0.c2lnbmF0dXJlX3ZhbHVl',
     '{"npwp": "01.234.567.8-901.000"}'::jsonb),
    ('11111111-1111-1111-1111-111111111111', NULL, 'LOW', 'Tax invoice',
     'Send the tax invoice to NPWP 01.234.567.8-901.000 and email finance@example.com',
     '{}'::jsonb),
    ('22222222-2222-2222-2222-222222222222', NULL, 'MEDIUM', 'Delivery time',
     'No personal data here, just asking about delivery time.',
     '{"channel": "chat"}'::jsonb),
    ('11111111-1111-1111-1111-111111111111', 1, 'LOW', 'Pasted API key',
     'Our key kaca_live_ABCDEFGHIJKLMNOPQRSTUVWX12 was pasted here by mistake',
     '{}'::jsonb);

-- 2c. Sensitive tables meant to be hidden via `blocked_tables` (e.g. billing_tokens, audit_logs).
CREATE TABLE billing_tokens (
    id SERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider VARCHAR(40) NOT NULL,
    token TEXT NOT NULL,
    card_last4 CHAR(4) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMESTAMPTZ '2026-10-01 00:00:00+00'
);

COMMENT ON TABLE billing_tokens IS 'Payment provider tokens (sensitive: block via guardrails)';

INSERT INTO billing_tokens (user_id, provider, token, card_last4) VALUES
    ('11111111-1111-1111-1111-111111111111', 'stripe', 'tok_live_billing_alice_001', '1111'),
    ('22222222-2222-2222-2222-222222222222', 'midtrans', 'tok_live_billing_budi_002', '4242');

CREATE TABLE audit_logs (
    id SERIAL PRIMARY KEY,
    actor VARCHAR(100) NOT NULL,
    action VARCHAR(60) NOT NULL,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMESTAMPTZ '2026-11-15 00:00:00+00'
);

COMMENT ON TABLE audit_logs IS 'Internal admin audit trail (sensitive: block via guardrails)';

INSERT INTO audit_logs (actor, action, detail) VALUES
    ('admin@example.com', 'user.login', '{"ip": "10.0.0.5"}'::jsonb),
    ('admin@example.com', 'order.refund', '{"order_id": 1}'::jsonb),
    ('ops@example.com', 'config.change', '{"key": "max_rows"}'::jsonb);

-- 2d. Deeper FK graph for get_schema_subgraph (depth 2):
--     shipments -> orders -> users ; product_reviews -> products & users
CREATE TABLE shipments (
    id SERIAL PRIMARY KEY,
    order_id INT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    courier VARCHAR(40) NOT NULL,
    tracking_number VARCHAR(64) NOT NULL UNIQUE,
    shipped_at TIMESTAMPTZ
);

INSERT INTO shipments (order_id, courier, tracking_number, shipped_at) VALUES
    (1, 'JNE', 'JNE-0000000001', TIMESTAMPTZ '2026-11-30 10:00:00+00'),
    (2, 'SiCepat', 'SCP-0000000002', NULL);

CREATE TABLE product_reviews (
    id SERIAL PRIMARY KEY,
    product_id INT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    rating SMALLINT NOT NULL CHECK (rating BETWEEN 1 AND 5),
    comment TEXT
);

CREATE INDEX idx_product_reviews_product ON product_reviews (product_id);

INSERT INTO product_reviews (product_id, user_id, rating, comment) VALUES
    (1, '11111111-1111-1111-1111-111111111111', 5, 'Great switches'),
    (2, '11111111-1111-1111-1111-111111111111', 4, 'Comfortable'),
    (2, '22222222-2222-2222-2222-222222222222', 3, 'Battery drains fast'),
    (1, '22222222-2222-2222-2222-222222222222', 2, NULL);

-- 2e. Materialized view (relkind 'm') aggregated from the volume table.
CREATE MATERIALIZED VIEW analytics.user_event_daily AS
SELECT
    (occurred_at AT TIME ZONE 'UTC')::date AS event_date,
    event_type,
    COUNT(*) AS event_count
FROM user_events
GROUP BY 1, 2;

COMMENT ON MATERIALIZED VIEW analytics.user_event_daily IS 'Daily event counts per type (materialized)';

-- 2f. Declaratively partitioned table (relkind 'p') with two monthly partitions.
CREATE TABLE analytics.page_views (
    id BIGINT NOT NULL,
    path VARCHAR(200) NOT NULL,
    viewed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (id, viewed_at)
) PARTITION BY RANGE (viewed_at);

CREATE TABLE analytics.page_views_2026_01 PARTITION OF analytics.page_views
    FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2026-02-01 00:00:00+00');
CREATE TABLE analytics.page_views_2026_02 PARTITION OF analytics.page_views
    FOR VALUES FROM ('2026-02-01 00:00:00+00') TO ('2026-03-01 00:00:00+00');

INSERT INTO analytics.page_views (id, path, viewed_at)
SELECT g, '/p/' || (g % 50), TIMESTAMPTZ '2026-01-01 00:00:00+00' + make_interval(hours => g * 7)
FROM generate_series(1, 200) AS g;

-- Refresh planner statistics so reltuples / EXPLAIN estimates reflect the seeded volume.
ANALYZE;
