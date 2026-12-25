"""Core data models for DBGuard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels ordered from least to most severe."""

    INFO = "INFO"
    WARNING = "WARNING"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.WARNING: 1,
            Severity.HIGH: 2,
            Severity.CRITICAL: 3,
        }[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    @classmethod
    def from_str(cls, value: str) -> Severity:
        normalized = value.strip().upper()
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(s.value for s in cls)
            raise ValueError(f"Invalid severity '{value}'. Choose from: {valid}") from exc


class Dialect(str, Enum):
    """Supported database dialects."""

    POSTGRESQL = "postgresql"
    MYSQL = "mysql"
    SQLITE = "sqlite"
    GENERIC = "generic"

    @classmethod
    def from_str(cls, value: str) -> Dialect:
        normalized = value.strip().lower()
        aliases = {
            "postgres": cls.POSTGRESQL,
            "postgresql": cls.POSTGRESQL,
            "pg": cls.POSTGRESQL,
            "mysql": cls.MYSQL,
            "mariadb": cls.MYSQL,
            "sqlite": cls.SQLITE,
            "sqlite3": cls.SQLITE,
            "generic": cls.GENERIC,
            "all": cls.GENERIC,
        }
        if normalized in aliases:
            return aliases[normalized]
        valid = ", ".join(d.value for d in cls)
        raise ValueError(f"Invalid dialect '{value}'. Choose from: {valid}")


@dataclass(frozen=True)
class ArgValue:
    """Represents a parsed AST argument with both literal value (if any) and source text."""

    literal: Any
    is_literal: bool
    source: str

    def as_str(self) -> str | None:
        return self.literal if isinstance(self.literal, str) else None

    def as_bool(self) -> bool | None:
        return self.literal if isinstance(self.literal, bool) else None


@dataclass
class MigrationOperation:
    """A single Alembic operation extracted from a migration file."""

    op_name: str
    args: list[ArgValue]
    kwargs: dict[str, ArgValue]
    line: int
    col_offset: int
    function_name: str
    in_batch_table: str | None = None
    in_autocommit: bool = False
    ignored_rules: set[str] = field(default_factory=set)
    newly_created_tables: frozenset[str] = field(default_factory=frozenset)


@dataclass
class Finding:
    """A safety issue detected in a migration file."""

    rule_id: str
    rule_name: str
    severity: Severity
    title: str
    operation: str
    file_path: str
    line: int
    risk: str
    recommendation: str
    table: str | None = None
    column: str | None = None
    dialect: Dialect = Dialect.GENERIC

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "title": self.title,
            "operation": self.operation,
            "file_path": self.file_path,
            "line": self.line,
            "table": self.table,
            "column": self.column,
            "risk": self.risk,
            "recommendation": self.recommendation,
            "dialect": self.dialect.value,
        }
