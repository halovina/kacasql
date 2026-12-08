-- KacaSQL realistic e-commerce seed schema for MySQL 8 local dev & integration testing
--
-- Layout (see docker/README.md for the full data contract asserted by tests):
--   1. CORE fixtures   : users, products, orders, order_items, active_orders_summary, analytics.daily_metrics
--                        Tiny & deterministic. Existing tests assert EXACT values. Do not add rows/columns here.
--   2. EXTENDED fixtures (v1.2): volume, value-level PII, sensitive tables and a deeper FK graph.

-- The init client defaults to latin1: force utf8mb4 so comments like "Bcrypt hash — ..." are not mangled.
SET NAMES utf8mb4;

USE ecommerce;

CREATE TABLE users (
    id CHAR(36) PRIMARY KEY,
    tenant_id INT NOT NULL COMMENT 'Multi-tenant organization identifier',
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(150) NOT NULL,
    password_hash TEXT NOT NULL COMMENT 'Bcrypt hash — must be masked by KacaSQL',
    api_token TEXT,
    nik VARCHAR(32),
    profile JSON NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_users_tenant_created (tenant_id, created_at)
) COMMENT='Registered platform users (contains PII columns for masking tests)';

CREATE TABLE products (
    id INT AUTO_INCREMENT PRIMARY KEY,
    sku VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(200) NOT NULL,
    price DECIMAL(12, 2) NOT NULL CHECK (price >= 0),
    metadata JSON NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) COMMENT='Product catalog items';

CREATE TABLE orders (
    id INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id INT NOT NULL,
    user_id CHAR(36) NOT NULL,
    status ENUM('PENDING', 'PAID', 'SHIPPED', 'CANCELLED') NOT NULL DEFAULT 'PENDING',
    total_amount DECIMAL(12, 2) NOT NULL CHECK (total_amount >= 0),
    notes TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_orders_user_status (user_id, status),
    INDEX idx_orders_tenant_id (tenant_id),
    CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT
) COMMENT='Customer purchase orders';

CREATE TABLE order_items (
    id INT AUTO_INCREMENT PRIMARY KEY,
    order_id INT NOT NULL,
    product_id INT NOT NULL,
    quantity INT NOT NULL CHECK (quantity > 0),
    unit_price DECIMAL(12, 2) NOT NULL CHECK (unit_price >= 0),
    CONSTRAINT fk_order_items_order FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE,
    CONSTRAINT fk_order_items_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE RESTRICT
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

-- Secondary database/schema to verify multi-schema discovery & search
CREATE DATABASE IF NOT EXISTS analytics;
GRANT SELECT ON analytics.* TO 'kacasql'@'%';
FLUSH PRIVILEGES;

CREATE TABLE analytics.daily_metrics (
    metric_date DATE PRIMARY KEY,
    tenant_id INT NOT NULL,
    total_orders INT NOT NULL DEFAULT 0,
    gross_revenue DECIMAL(14, 2) NOT NULL DEFAULT 0
);

-- Seed sample data
INSERT INTO users (id, tenant_id, email, full_name, password_hash, api_token, nik, profile) VALUES
    ('11111111-1111-1111-1111-111111111111', 101, 'alice@example.com', 'Alice Pratama', '$2b$12$secret_hash_alice', 'tok_live_alice_999', '3273010101900001', JSON_OBJECT('tier', 'gold', 'city', 'Jakarta')),
    ('22222222-2222-2222-2222-222222222222', 101, 'budi@example.com', 'Budi Santoso', '$2b$12$secret_hash_budi', 'tok_live_budi_888', '3273010101900002', JSON_OBJECT('tier', 'silver', 'city', 'Bandung'));

INSERT INTO products (sku, name, price, metadata) VALUES
    ('SKU-KB-001', 'Mechanical Keyboard', 1250000.00, JSON_OBJECT('switches', 'brown', 'layout', '75%')),
    ('SKU-MS-002', 'Ergonomic Mouse', 650000.50, JSON_OBJECT('dpi', 4000, 'wireless', true));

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

-- 2a. Volume table: 200,000 rows (> default scan_row_threshold of 100,000).
--     `event_type` is intentionally NOT indexed; (user_id, occurred_at) is.
CREATE TABLE user_events (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    event_type VARCHAR(40) NOT NULL COMMENT 'page_view | add_to_cart | checkout | search | login (NOT indexed on purpose)',
    session_ref VARCHAR(64) NOT NULL,
    payload JSON NOT NULL,
    occurred_at DATETIME NOT NULL,
    INDEX idx_user_events_user_occurred (user_id, occurred_at),
    CONSTRAINT fk_user_events_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) COMMENT='High-volume clickstream events (200k rows) for sampling & plan-guard tests';

SET SESSION cte_max_recursion_depth = 200001;

INSERT INTO user_events (user_id, event_type, session_ref, payload, occurred_at)
WITH RECURSIVE seq (n) AS (
    SELECT 1
    UNION ALL
    SELECT n + 1 FROM seq WHERE n < 200000
)
SELECT
    IF(n % 2 = 0, '11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222'),
    ELT(1 + n % 5, 'page_view', 'add_to_cart', 'checkout', 'search', 'login'),
    CONCAT('sess_', LPAD(FLOOR(n / 10), 8, '0')),
    JSON_OBJECT('path', CONCAT('/p/', n % 500), 'device', ELT(1 + n % 3, 'ios', 'android', 'web')),
    TIMESTAMP('2026-01-01 00:00:00') + INTERVAL n MINUTE
FROM seq;

-- 2b. Value-level PII hidden in free text / JSON (column names look harmless).
CREATE TABLE support_tickets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    order_id INT NULL,
    priority ENUM('LOW', 'MEDIUM', 'HIGH', 'URGENT') NOT NULL DEFAULT 'MEDIUM',
    subject VARCHAR(200) NOT NULL,
    body TEXT NOT NULL,
    metadata JSON NOT NULL,
    created_at DATETIME NOT NULL DEFAULT '2026-11-01 09:00:00',
    CONSTRAINT fk_support_tickets_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT,
    CONSTRAINT fk_support_tickets_order FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE SET NULL
) COMMENT='Customer support tickets whose free text contains PII values';

INSERT INTO support_tickets (user_id, order_id, priority, subject, body, metadata) VALUES
    ('11111111-1111-1111-1111-111111111111', 1, 'HIGH', 'Refund request',
     'Please refund to card 4111 1111 1111 1111. My NIK is 3273010101900001.',
     JSON_OBJECT('contact', 'alice.alt@example.com')),
    ('22222222-2222-2222-2222-222222222222', 2, 'URGENT', 'Session token leaked',
     'Token leaked: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJidWRpIn0.c2lnbmF0dXJlX3ZhbHVl',
     JSON_OBJECT('npwp', '01.234.567.8-901.000')),
    ('11111111-1111-1111-1111-111111111111', NULL, 'LOW', 'Tax invoice',
     'Send the tax invoice to NPWP 01.234.567.8-901.000 and email finance@example.com',
     JSON_OBJECT()),
    ('22222222-2222-2222-2222-222222222222', NULL, 'MEDIUM', 'Delivery time',
     'No personal data here, just asking about delivery time.',
     JSON_OBJECT('channel', 'chat')),
    ('11111111-1111-1111-1111-111111111111', 1, 'LOW', 'Pasted API key',
     'Our key kaca_live_ABCDEFGHIJKLMNOPQRSTUVWX12 was pasted here by mistake',
     JSON_OBJECT());

-- 2c. Sensitive tables meant to be hidden via `blocked_tables`.
CREATE TABLE billing_tokens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    provider VARCHAR(40) NOT NULL,
    token TEXT NOT NULL,
    card_last4 CHAR(4) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT '2026-10-01 00:00:00',
    CONSTRAINT fk_billing_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) COMMENT='Payment provider tokens (sensitive: block via guardrails)';

INSERT INTO billing_tokens (user_id, provider, token, card_last4) VALUES
    ('11111111-1111-1111-1111-111111111111', 'stripe', 'tok_live_billing_alice_001', '1111'),
    ('22222222-2222-2222-2222-222222222222', 'midtrans', 'tok_live_billing_budi_002', '4242');

CREATE TABLE audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    actor VARCHAR(100) NOT NULL,
    action VARCHAR(60) NOT NULL,
    detail JSON NOT NULL,
    created_at DATETIME NOT NULL DEFAULT '2026-11-15 00:00:00'
) COMMENT='Internal admin audit trail (sensitive: block via guardrails)';

INSERT INTO audit_logs (actor, action, detail) VALUES
    ('admin@example.com', 'user.login', JSON_OBJECT('ip', '10.0.0.5')),
    ('admin@example.com', 'order.refund', JSON_OBJECT('order_id', 1)),
    ('ops@example.com', 'config.change', JSON_OBJECT('key', 'max_rows'));

-- 2d. Deeper FK graph for get_schema_subgraph (depth 2).
CREATE TABLE shipments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    order_id INT NOT NULL,
    courier VARCHAR(40) NOT NULL,
    tracking_number VARCHAR(64) NOT NULL UNIQUE,
    shipped_at DATETIME NULL,
    CONSTRAINT fk_shipments_order FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE
);

INSERT INTO shipments (order_id, courier, tracking_number, shipped_at) VALUES
    (1, 'JNE', 'JNE-0000000001', '2026-11-30 10:00:00'),
    (2, 'SiCepat', 'SCP-0000000002', NULL);

CREATE TABLE product_reviews (
    id INT AUTO_INCREMENT PRIMARY KEY,
    product_id INT NOT NULL,
    user_id CHAR(36) NOT NULL,
    rating TINYINT NOT NULL CHECK (rating BETWEEN 1 AND 5),
    comment TEXT NULL,
    INDEX idx_product_reviews_product (product_id),
    CONSTRAINT fk_product_reviews_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
    CONSTRAINT fk_product_reviews_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

INSERT INTO product_reviews (product_id, user_id, rating, comment) VALUES
    (1, '11111111-1111-1111-1111-111111111111', 5, 'Great switches'),
    (2, '11111111-1111-1111-1111-111111111111', 4, 'Comfortable'),
    (2, '22222222-2222-2222-2222-222222222222', 3, 'Battery drains fast'),
    (1, '22222222-2222-2222-2222-222222222222', 2, NULL);

-- Refresh InnoDB statistics so TABLE_ROWS / EXPLAIN estimates reflect the seeded volume.
ANALYZE TABLE users, products, orders, order_items, user_events, support_tickets,
    billing_tokens, audit_logs, shipments, product_reviews;
