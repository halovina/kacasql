-- KacaSQL realistic e-commerce seed schema for MySQL 8 local dev & integration testing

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

ANALYZE TABLE users, products, orders, order_items;
