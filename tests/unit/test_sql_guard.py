"""Unit tests for strict read-only SQL AST validation (sql_guard.py)."""

from __future__ import annotations

import pytest

from kacasql.core.errors import SQLGuardError
from kacasql.core.sql_guard import validate_read_only_sql


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1",
        "SELECT * FROM users LIMIT 10;",
        "SELECT id, email, profile->>'city' AS city FROM users WHERE tenant_id = 101",
        """
        WITH active_users AS (
            SELECT id, email FROM users WHERE tenant_id = 101
        )
        SELECT au.email, COUNT(o.id) AS order_count
        FROM active_users au
        LEFT JOIN orders o ON o.user_id = au.id
        GROUP BY au.email
        ORDER BY order_count DESC
        """,
        "SELECT id FROM users UNION ALL SELECT id FROM archived_users",
        "SELECT id, ROW_NUMBER() OVER (PARTITION BY tenant_id ORDER BY created_at DESC) FROM orders",
        "VALUES (1, 'a'), (2, 'b')",
        "-- leading comment\nSELECT count(*) FROM orders",
    ],
)
def test_valid_read_only_queries_pass(sql: str) -> None:
    result = validate_read_only_sql(sql, dialect="postgres")
    assert result == sql.strip()


@pytest.mark.parametrize(
    "sql",
    [
        "",
        "   \n\t  ",
        "-- only a comment",
        ";;;",
        # Direct DML / DDL
        "INSERT INTO users (email) VALUES ('evil@example.com')",
        "UPDATE users SET email = 'hacked@example.com' WHERE id = 1",
        "DELETE FROM users WHERE id = 1",
        "DROP TABLE users",
        "ALTER TABLE users ADD COLUMN hacked BOOLEAN",
        "CREATE TABLE evil (id INT)",
        "TRUNCATE TABLE orders",
        "GRANT ALL ON users TO public",
        "REVOKE SELECT ON users FROM readonly_user",
        "COPY users TO '/tmp/leak.csv'",
        "VACUUM FULL users",
        "SET statement_timeout = 0",
        # Multi-statement injection
        "SELECT 1; DROP TABLE users",
        "SELECT * FROM users; DELETE FROM orders;",
        "SELECT 1; SELECT 2",
        # CTE write bypasses
        "WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted",
        "WITH ins AS (INSERT INTO users(email) VALUES ('a@b.com') RETURNING id) SELECT * FROM ins",
        "WITH upd AS (UPDATE orders SET status = 'CANCELLED' RETURNING id) SELECT * FROM upd",
        # SELECT INTO & row locking
        "SELECT * INTO new_users FROM users",
        "SELECT * FROM orders FOR UPDATE",
        "SELECT * FROM orders FOR SHARE",
        # Comment-obfuscated DDL
        "/* harmless */ DROP TABLE users",
        # Dangerous PostgreSQL functions
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT pg_catalog.pg_read_file('/etc/passwd')",
        "SELECT pg_ls_dir('.')",
        "SELECT lo_export(12345, '/tmp/out')",
        "SELECT pg_terminate_backend(1234)",
        "SELECT set_config('statement_timeout', '0', false)",
        "SELECT dblink_exec('host=127.0.0.1', 'DROP TABLE users')",
        "SELECT nextval('orders_id_seq')",
        "SELECT query_to_xml('DELETE FROM users', true, false, '')",
    ],
)
def test_unsafe_queries_are_rejected(sql: str) -> None:
    with pytest.raises(SQLGuardError):
        validate_read_only_sql(sql, dialect="postgres")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1",
        "SELECT `id`, `email`, JSON_EXTRACT(`profile`, '$.city') AS city FROM `users` LIMIT 10",
        "WITH paid AS (SELECT * FROM `orders` WHERE `status` = 'PAID') SELECT COUNT(*) FROM paid",
        "SELECT id FROM users UNION ALL SELECT id FROM orders",
    ],
)
def test_valid_mysql_read_only_queries_pass(sql: str) -> None:
    result = validate_read_only_sql(sql, dialect="mysql")
    assert result == sql.strip()


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM `orders` WHERE id = 1",
        "DROP TABLE `users`",
        "REPLACE INTO users (id, email) VALUES ('1', 'evil@example.com')",
        "SELECT * FROM users INTO OUTFILE '/tmp/leak.csv'",
        "LOAD DATA INFILE '/etc/passwd' INTO TABLE users",
        "SELECT LOAD_FILE('/etc/passwd')",
        "SELECT GET_LOCK('kaca', 5)",
        "SELECT BENCHMARK(1000000, MD5('x'))",
        "SELECT * FROM orders FOR UPDATE",
        "SELECT 1; DROP TABLE users",
    ],
)
def test_unsafe_mysql_queries_are_rejected(sql: str) -> None:
    with pytest.raises(SQLGuardError):
        validate_read_only_sql(sql, dialect="mysql")
