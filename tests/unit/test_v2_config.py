"""Mock-first unit tests for KacaSQL v2.0 Epic 1: Config Schema v2 & Modular Toolsets."""

from __future__ import annotations

import builtins
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from kacasql.core.access_control import AccessPolicy
from kacasql.core.config import (
    DEFAULT_CREDENTIAL_BLOCKED_TABLES,
    KacaSQLConfig,
    load_config,
)
from kacasql.core.connection_manager import ConnectionManager, _default_adapter_factory
from kacasql.core.errors import ConfigError
from kacasql.server import create_server

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_pyproject_declares_optional_extras_for_duckdb_and_bigquery() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    extras = pyproject["project"]["optional-dependencies"]
    assert "duckdb" in extras
    assert "bigquery" in extras
    assert "all" in extras
    assert any(dep.startswith("duckdb") for dep in extras["duckdb"])
    assert any(dep.startswith("google-cloud-bigquery") for dep in extras["bigquery"])
    assert any(dep.startswith("duckdb") for dep in extras["all"])
    assert any(dep.startswith("google-cloud-bigquery") for dep in extras["all"])

    # Core dependencies stay lean (do not force duckdb or bigquery in base install)
    core_deps = pyproject["project"]["dependencies"]
    assert not any(dep.startswith("duckdb") for dep in core_deps)
    assert not any(dep.startswith("google-cloud-bigquery") for dep in core_deps)


def test_example_yaml_loads_cleanly_with_v2_schema() -> None:
    cfg = load_config(REPO_ROOT / "config" / "connections.example.yaml")
    assert cfg.get_enabled_toolsets() == ("core", "analytics")
    assert "local_duckdb" in cfg.connections
    duck = cfg.get_effective_connection("local_duckdb")
    assert duck.engine == "duckdb"
    assert duck.path == "./data/warehouse.duckdb"
    assert duck.allowed_paths == ["./data/parquet"]
    assert duck.owner == "data-analytics"
    assert duck.tags == ["analytics", "local"]

    prod = cfg.get_effective_connection("prod_replica_pg")
    assert prod.owner == "backend-platform"
    assert prod.tags == ["core", "ecommerce", "replica"]
    for pattern in DEFAULT_CREDENTIAL_BLOCKED_TABLES:
        assert pattern in prod.blocked_tables


def test_modular_toolsets_defaults_and_validation(tmp_path: Path) -> None:
    # Default (v1 backward-compatible) enables only ("core",)
    cfg_default = KacaSQLConfig.model_validate(
        {"connections": {"pg": {"engine": "postgres", "dsn_env": "PG_DSN"}}}
    )
    assert cfg_default.get_enabled_toolsets() == ("core",)

    # Explicit deduplicated toolsets
    cfg_both = KacaSQLConfig.model_validate(
        {
            "defaults": {"toolsets": ["core", "analytics", "core"]},
            "connections": {"pg": {"engine": "postgres", "dsn_env": "PG_DSN"}},
        }
    )
    assert cfg_both.get_enabled_toolsets() == ("core", "analytics")

    # Empty toolsets rejected fail-fast
    bad_empty = tmp_path / "empty_toolsets.yaml"
    bad_empty.write_text(
        """
defaults:
  toolsets: []
connections:
  pg:
    engine: postgres
    dsn_env: PG_DSN
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_config(bad_empty)

    # Unknown toolset rejected fail-fast
    bad_name = tmp_path / "unknown_toolset.yaml"
    bad_name.write_text(
        """
defaults:
  toolsets: ["core", "dba_invalid"]
connections:
  pg:
    engine: postgres
    dsn_env: PG_DSN
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_config(bad_name)


def test_create_server_wires_toolsets_conditionally(monkeypatch: pytest.MonkeyPatch) -> None:
    import kacasql.server as server_mod

    core_calls: list[str] = []
    analytics_calls: list[str] = []

    monkeypatch.setattr(server_mod, "register_discovery_tools", lambda *_a: core_calls.append("discovery"))
    monkeypatch.setattr(server_mod, "register_inspection_tools", lambda *_a: core_calls.append("inspection"))
    monkeypatch.setattr(server_mod, "register_query_tools", lambda *_a: core_calls.append("query"))
    monkeypatch.setattr(server_mod, "register_schema_tools", lambda *_a: core_calls.append("schema"))
    monkeypatch.setattr(server_mod, "register_sampling_tools", lambda *_a: core_calls.append("sampling"))
    monkeypatch.setattr(server_mod, "register_analytics_tools", lambda *_a: analytics_calls.append("analytics"))

    # 1. core only
    mgr_core = ConnectionManager(
        KacaSQLConfig.model_validate(
            {
                "defaults": {"toolsets": ["core"]},
                "connections": {"pg": {"engine": "postgres", "dsn_env": "PG_DSN"}},
            }
        ),
        adapter_factory=MagicMock(),
    )
    create_server(mgr_core)
    assert len(core_calls) == 5
    assert analytics_calls == []

    # 2. analytics only
    core_calls.clear()
    analytics_calls.clear()
    mgr_analytics = ConnectionManager(
        KacaSQLConfig.model_validate(
            {
                "defaults": {"toolsets": ["analytics"]},
                "connections": {"pg": {"engine": "postgres", "dsn_env": "PG_DSN"}},
            }
        ),
        adapter_factory=MagicMock(),
    )
    create_server(mgr_analytics)
    assert core_calls == []
    assert analytics_calls == ["analytics"]

    # 3. both core + analytics
    core_calls.clear()
    analytics_calls.clear()
    mgr_both = ConnectionManager(
        KacaSQLConfig.model_validate(
            {
                "defaults": {"toolsets": ["core", "analytics"]},
                "connections": {"pg": {"engine": "postgres", "dsn_env": "PG_DSN"}},
            }
        ),
        adapter_factory=MagicMock(),
    )
    create_server(mgr_both)
    assert len(core_calls) == 5
    assert analytics_calls == ["analytics"]


def test_connection_owner_and_tags_metadata_and_validation() -> None:
    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "lending_db": {
                    "engine": "postgres",
                    "dsn_env": "LENDING_DSN",
                    "owner": "  data-team  ",
                    "tags": [" lending ", "core", "lending"],
                }
            }
        }
    )
    eff = cfg.get_effective_connection("lending_db")
    assert eff.owner == "data-team"
    assert eff.tags == ["lending", "core"]

    pub = eff.to_public_info().model_dump()
    assert pub["owner"] == "data-team"
    assert pub["tags"] == ["lending", "core"]
    assert "dsn_env" not in pub

    # Blank owner rejected
    with pytest.raises(Exception):
        KacaSQLConfig.model_validate(
            {"connections": {"db": {"engine": "postgres", "dsn_env": "DSN", "owner": "   "}}}
        )

    # Blank tag rejected
    with pytest.raises(Exception):
        KacaSQLConfig.model_validate(
            {"connections": {"db": {"engine": "postgres", "dsn_env": "DSN", "tags": ["ok", "  "]}}}
        )

    # Too many tags rejected
    with pytest.raises(Exception):
        KacaSQLConfig.model_validate(
            {
                "connections": {
                    "db": {
                        "engine": "postgres",
                        "dsn_env": "DSN",
                        "tags": [f"t{i}" for i in range(25)],
                    }
                }
            }
        )


def test_default_credential_table_denylist_and_opt_out() -> None:
    cfg = KacaSQLConfig.model_validate(
        {
            "defaults": {"guardrails": {"blocked_tables": ["audit_logs"]}},
            "connections": {
                "default_protected": {
                    "engine": "postgres",
                    "dsn_env": "DSN_1",
                },
                "local_opt_out": {
                    "engine": "postgres",
                    "dsn_env": "DSN_2",
                    "environment": "local",
                    "guardrails": {"block_credential_tables": False},
                },
            },
        }
    )

    protected = cfg.get_effective_connection("default_protected")
    assert protected.block_credential_tables is True
    policy = AccessPolicy.from_config(protected)
    for sensitive in ("refresh_token", "user_credentials", "jwt_signing_key", "password_resets", "audit_logs"):
        assert policy.is_table_blocked(sensitive) is True
    assert policy.is_table_blocked("orders") is False

    opt_out = cfg.get_effective_connection("local_opt_out")
    assert opt_out.block_credential_tables is False
    assert opt_out.blocked_tables == ["audit_logs"]
    opt_out_policy = AccessPolicy.from_config(opt_out)
    assert opt_out_policy.is_table_blocked("refresh_token") is False
    assert opt_out_policy.is_table_blocked("audit_logs") is True


def test_duckdb_config_validation_and_access_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "wh_file": {
                    "engine": "duckdb",
                    "path": " ./data/wh.duckdb ",
                    "allowed_paths": ["./data/parquet", "./data/parquet", "./exports"],
                },
                "wh_mem": {
                    "engine": "duckdb",
                    "path": ":memory:",
                },
                "wh_env": {
                    "engine": "duckdb",
                    "dsn_env": "DUCKDB_PATH",
                },
            }
        }
    )

    wh_file = cfg.get_effective_connection("wh_file")
    assert wh_file.resolve_dsn() == "./data/wh.duckdb"
    assert wh_file.allowed_paths == ["./data/parquet", "./exports"]
    assert AccessPolicy.from_config(wh_file).default_schema == "main"

    wh_mem = cfg.get_effective_connection("wh_mem")
    assert wh_mem.resolve_dsn() == ":memory:"

    monkeypatch.setenv("DUCKDB_PATH", "/tmp/analytics.duckdb")
    assert cfg.get_effective_connection("wh_env").resolve_dsn() == "/tmp/analytics.duckdb"

    # Reject both path and dsn_env
    with pytest.raises(Exception):
        KacaSQLConfig.model_validate(
            {"connections": {"d": {"engine": "duckdb", "path": ":memory:", "dsn_env": "DUCK_DSN"}}}
        )

    # Reject neither path nor dsn_env
    with pytest.raises(Exception):
        KacaSQLConfig.model_validate({"connections": {"d": {"engine": "duckdb"}}})

    # Reject ssh_tunnel and tls on duckdb
    with pytest.raises(Exception):
        KacaSQLConfig.model_validate(
            {
                "connections": {
                    "d": {
                        "engine": "duckdb",
                        "path": ":memory:",
                        "ssh_tunnel": {"host": "bastion", "user": "deploy"},
                    }
                }
            }
        )
    with pytest.raises(Exception):
        KacaSQLConfig.model_validate(
            {
                "connections": {
                    "d": {"engine": "duckdb", "path": ":memory:", "tls": {"mode": "require"}}
                }
            }
        )

    # Reject remote URLs in allowed_paths
    for bad_url in ("https://evil.com/a.parquet", "s3://bucket/data", "http://127.0.0.1/secret"):
        with pytest.raises(Exception):
            KacaSQLConfig.model_validate(
                {
                    "connections": {
                        "d": {
                            "engine": "duckdb",
                            "path": ":memory:",
                            "allowed_paths": [bad_url],
                        }
                    }
                }
            )

    # Reject allowed_paths on non-duckdb engines
    for engine, extra in (
        ("postgres", {"dsn_env": "PG_DSN"}),
        ("mysql", {"dsn_env": "MY_DSN"}),
        ("sqlite", {"path": "./a.sqlite"}),
    ):
        with pytest.raises(Exception):
            KacaSQLConfig.model_validate(
                {"connections": {"c": {"engine": engine, "allowed_paths": ["./data"], **extra}}}
            )


def test_missing_duckdb_extra_raises_llm_friendly_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = KacaSQLConfig.model_validate(
        {"connections": {"local_duck": {"engine": "duckdb", "path": ":memory:"}}}
    )
    eff = cfg.get_effective_connection("local_duck")

    real_import = builtins.__import__

    def _blocked_duckdb_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "kacasql.adapters.duckdb" or name == "duckdb":
            raise ImportError("No module named 'duckdb'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _blocked_duckdb_import)
    with pytest.raises(ConfigError) as exc_info:
        _default_adapter_factory(eff)

    assert "kacasql[duckdb]" in (exc_info.value.hint or "")
    assert "local_duck" in exc_info.value.message
