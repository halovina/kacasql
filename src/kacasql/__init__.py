"""KacaSQL — Strict read-only, multi-connection MCP server for PostgreSQL, MySQL & SQLite."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version as _pkg_version
from pathlib import Path
import tomllib


def _resolve_version() -> str:
    """Resolve package version from installed metadata, falling back to pyproject.toml."""
    try:
        return _pkg_version("kacasql")
    except PackageNotFoundError:
        pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
        if pyproject.is_file():
            with pyproject.open("rb") as fh:
                data = tomllib.load(fh)
            project_version = data.get("project", {}).get("version")
            if isinstance(project_version, str) and project_version:
                return project_version
        return "0.0.0+unknown"


__version__ = _resolve_version()

__all__ = ["__version__"]
