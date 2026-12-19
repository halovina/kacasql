"""Deterministic DuckDB + Parquet seed generator for KacaSQL v2.0 integration testing.

Usage:
    uv run --extra duckdb python docker/init-duckdb.py --output-dir ./docker/seed-duckdb
"""

from __future__ import annotations

import argparse
from pathlib import Path


def seed_duckdb(output_dir: Path) -> tuple[Path, Path]:
    """Create a deterministic `.duckdb` database and `.parquet` dataset in `output_dir`."""
    import duckdb

    output_dir.mkdir(parents=True, exist_ok=True)
    db_path = output_dir / "warehouse.duckdb"
    parquet_dir = output_dir / "parquet"
    parquet_dir.mkdir(parents=True, exist_ok=True)
    parquet_path = parquet_dir / "events.parquet"

    if db_path.exists():
        db_path.unlink()

    con = duckdb.connect(str(db_path))
    try:
        con.execute(
            """
            CREATE TABLE orders (
                id BIGINT PRIMARY KEY,
                customer_email VARCHAR NOT NULL,
                status VARCHAR NOT NULL,
                amount_cents BIGINT NOT NULL,
                updated_at TIMESTAMP NOT NULL
            );
            INSERT INTO orders VALUES
                (1, 'alice@example.com', 'PAID', 150000, TIMESTAMP '2026-12-10 10:00:00'),
                (2, 'bob@example.com', 'PENDING', 75000, TIMESTAMP '2026-12-15 12:30:00'),
                (3, 'carol@example.com', 'PAID', 220000, TIMESTAMP '2026-12-18 18:45:00');

            CREATE TABLE refresh_token (
                id BIGINT PRIMARY KEY,
                token_value VARCHAR NOT NULL
            );
            INSERT INTO refresh_token VALUES (1, 'secret_tok_001');

            CREATE VIEW paid_orders AS
                SELECT id, status, amount_cents, updated_at
                FROM orders
                WHERE status = 'PAID';
            """
        )
        con.execute(
            f"""
            COPY (
                SELECT
                    i AS event_id,
                    CASE WHEN i % 3 = 0 THEN 'checkout' ELSE 'page_view' END AS event_type,
                    TIMESTAMP '2026-12-01 00:00:00' + to_hours(i) AS occurred_at
                FROM range(1, 501) t(i)
            ) TO '{parquet_path.as_posix()}' (FORMAT PARQUET);
            """
        )
    finally:
        con.close()

    return db_path, parquet_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate deterministic DuckDB & Parquet test fixtures.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("docker/seed-duckdb"),
        help="Target directory for warehouse.duckdb and parquet/events.parquet",
    )
    args = parser.parse_args()
    db_path, parquet_path = seed_duckdb(args.output_dir)
    print(f"Seeded DuckDB: {db_path}")
    print(f"Seeded Parquet: {parquet_path}")


if __name__ == "__main__":
    main()
