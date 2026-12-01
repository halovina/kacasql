# Contributing to KacaSQL

Thank you for your interest in contributing to **KacaSQL**!

## Development Setup

KacaSQL targets **Python 3.11+** and uses [`uv`](https://docs.astral.sh/uv/) for dependency management.

```bash
git clone https://github.com/halovina/kacasql.git
cd kacasql
uv sync
```

## Running Tests

### Unit Tests (no database required)
```bash
uv run pytest tests/unit/ -v
```

### Integration Tests (Docker PostgreSQL 16 + MySQL 8.4)
```bash
docker compose -f docker/docker-compose.yml up -d --wait
KACASQL_TEST_PG_DSN="postgresql://kacasql:kacasql_dev_password@localhost:5439/ecommerce" \
KACASQL_TEST_MYSQL_DSN="mysql://kacasql:kacasql_dev_password@127.0.0.1:3309/ecommerce" \
  uv run pytest -v
```

## Non-Negotiable Engineering Guidelines

1. **Strict Read-Only Safety**: All queries must pass both layers of protection—AST validation (`sqlglot` in `src/kacasql/core/sql_guard.py`) and read-only database transactions with timeouts and `ROLLBACK`.
2. **Zero `stdout` Pollution**: MCP runs over `stdio`. Never use `print()` or log to `stdout`; all logs must go to `stderr`.
3. **Zero Credential Leakage**: Never expose `dsn`, `password`, `username`, or `host` in tool responses, error messages, or logs.
4. **Separation of Concerns**:
   - Keep engine-specific SQL inside `src/kacasql/adapters/`.
   - Keep cross-engine safety, formatting, and config logic inside `src/kacasql/core/`.
   - Keep MCP tool/resource/prompt handlers thin in `src/kacasql/tools/`, `resources/`, and `prompts/`.
5. **Python 3.11+ Compatibility**: Avoid syntax or stdlib features exclusive to Python 3.13+.
6. **Tests Required**: Changes to `sql_guard.py`, `formatter.py`, `config.py`, or adapters must include corresponding tests.

## Submitting a Pull Request

1. Fork [halovina/kacasql](https://github.com/halovina/kacasql) and create a feature branch from `main`.
2. Make your changes with clear commit messages and tests.
3. Verify `uv run pytest tests/unit/` (and integration tests when touching adapters).
4. Open a Pull Request describing the motivation, changes, and test coverage.
