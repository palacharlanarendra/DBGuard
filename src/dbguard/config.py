"""Configuration loading for DBGuard (.dbguard.toml / pyproject.toml)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dbguard.models import Dialect, Severity


@dataclass
class DBGuardConfig:
    """Resolved runtime configuration for DBGuard."""

    dialect: Dialect = Dialect.POSTGRESQL
    fail_on: Severity = Severity.HIGH
    paths: list[str] = field(default_factory=list)
    ignore_rules: set[str] = field(default_factory=set)
    include_downgrade: bool = False
    output_format: str = "text"


def _find_config_file(start_dir: Path) -> tuple[Path, str] | None:
    """Walk upward from start_dir looking for .dbguard.toml or pyproject.toml."""
    current = start_dir.resolve()
    for directory in (current, *current.parents):
        dbguard_toml = directory / ".dbguard.toml"
        if dbguard_toml.is_file():
            return dbguard_toml, "dbguard"
        pyproject = directory / "pyproject.toml"
        if pyproject.is_file():
            try:
                data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
                if "dbguard" in data.get("tool", {}):
                    return pyproject, "pyproject"
            except (OSError, tomllib.TOMLDecodeError):
                pass
    return None


def _parse_config_dict(raw: dict[str, Any]) -> DBGuardConfig:
    cfg = DBGuardConfig()
    if "dialect" in raw:
        cfg.dialect = Dialect.from_str(str(raw["dialect"]))
    if "fail_on" in raw:
        cfg.fail_on = Severity.from_str(str(raw["fail_on"]))
    if "paths" in raw and isinstance(raw["paths"], list):
        cfg.paths = [str(p) for p in raw["paths"]]
    if "ignore_rules" in raw and isinstance(raw["ignore_rules"], list):
        cfg.ignore_rules = {str(r).strip().lower() for r in raw["ignore_rules"]}
    if "include_downgrade" in raw:
        cfg.include_downgrade = bool(raw["include_downgrade"])
    if "format" in raw:
        cfg.output_format = str(raw["format"]).strip().lower()
    return cfg


def load_config(start_dir: Path | None = None, config_path: Path | None = None) -> DBGuardConfig:
    """Load DBGuard configuration from an explicit path or by auto-discovery."""
    if config_path is not None:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
        if config_path.name == "pyproject.toml":
            raw = data.get("tool", {}).get("dbguard", {})
        else:
            raw = data
        return _parse_config_dict(raw)

    found = _find_config_file(start_dir or Path.cwd())
    if found is None:
        return DBGuardConfig()

    path, kind = found
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    raw = data.get("tool", {}).get("dbguard", {}) if kind == "pyproject" else data
    return _parse_config_dict(raw)
