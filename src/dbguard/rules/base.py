"""Base class and shared helpers for DBGuard rules."""

from __future__ import annotations

from abc import ABC, abstractmethod

from dbguard.models import Dialect, Finding, MigrationOperation, Severity


class Rule(ABC):
    """Abstract base class for all DBGuard migration safety rules."""

    rule_id: str
    rule_name: str
    default_severity: Severity
    description: str

    @abstractmethod
    def check(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        """Inspect a single MigrationOperation and return any findings."""

    def is_ignored(self, op: MigrationOperation) -> bool:
        """Check whether an inline comment suppresses this rule on the operation."""
        return (
            "all" in op.ignored_rules
            or self.rule_id.lower() in op.ignored_rules
            or self.rule_name.lower() in op.ignored_rules
        )


def get_table_name(op: MigrationOperation, arg_index: int = 0) -> str | None:
    """Extract table name from batch context, keyword args, or positional args."""
    if op.in_batch_table:
        return op.in_batch_table
    if "table_name" in op.kwargs:
        return op.kwargs["table_name"].as_str() or op.kwargs["table_name"].source
    if len(op.args) > arg_index:
        return op.args[arg_index].as_str() or op.args[arg_index].source
    return None


def get_column_name(op: MigrationOperation, arg_index: int = 1) -> str | None:
    """Extract column name, accounting for batch_alter_table shifting positional args."""
    if "column_name" in op.kwargs:
        return op.kwargs["column_name"].as_str() or op.kwargs["column_name"].source
    effective_idx = arg_index - 1 if op.in_batch_table else arg_index
    if 0 <= effective_idx < len(op.args):
        return op.args[effective_idx].as_str() or op.args[effective_idx].source
    return None
