-- KacaSQL realistic e-commerce seed schema for local development & integration testing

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

ANALYZE;
