"""DBG002: Detect unsafe NOT NULL column additions and alterations."""

from __future__ import annotations

import ast

from dbguard.models import Dialect, Finding, MigrationOperation, Severity
from dbguard.parser import extract_column_call_info
from dbguard.rules.base import Rule, get_column_name, get_table_name


class UnsafeNotNullRule(Rule):
    """Detects NOT NULL additions or alterations that lock tables or fail on existing rows."""

    rule_id = "DBG002"
    rule_name = "unsafe-not-null"
    default_severity = Severity.CRITICAL
    description = "Detect unsafe NOT NULL column additions without defaults or safe backfill."

    def check(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if op.op_name == "add_column":
            return self._check_add_column(op, file_path, dialect)
        if op.op_name == "alter_column":
            return self._check_alter_column(op, file_path, dialect)
        return []

    def _check_add_column(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        raw_node: ast.Call | None = getattr(op, "_ast_node", None)
        if raw_node is None:
            return []

        col_arg_idx = 0 if op.in_batch_table else 1
        col_node = None
        if len(raw_node.args) > col_arg_idx:
            col_node = raw_node.args[col_arg_idx]
        else:
            for kw in raw_node.keywords:
                if kw.arg == "column":
                    col_node = kw.value
                    break

        if col_node is None:
            return []

        col_info = extract_column_call_info(col_node)
        if not col_info:
            return []

        nullable = col_info.get("nullable")
        if not nullable or nullable.as_bool() is not False:
            return []

        has_server_default = "server_default" in col_info and col_info["server_default"].literal is not None
        if has_server_default or ("server_default" in col_info and not col_info["server_default"].is_literal):
            # Has a server_default (literal or sa.text(...)); safe in modern Postgres/MySQL,
            # though older engines may still rewrite. We only flag missing server_default here.
            return []

        table = get_table_name(op, arg_index=0)
        if table and table in op.newly_created_tables:
            return []
        column = col_info["name"].as_str() if "name" in col_info else None

        risk = (
            "Adding a NOT NULL column without a server_default fails immediately if the "
            "table already contains rows, and can acquire an exclusive table lock."
        )
        if "default" in col_info:
            risk += (
                " Note: SQLAlchemy's `default=` only runs in Python and does NOT populate "
                "existing database rows—use `server_default=` or backfill instead."
            )

        return [
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=Severity.CRITICAL,
                title="Unsafe NOT NULL column addition",
                operation="ADD COLUMN (NOT NULL without server_default)",
                file_path=file_path,
                line=op.line,
                table=table,
                column=column,
                dialect=dialect,
                risk=risk,
                recommendation=self._not_null_recommendation(dialect),
            )
        ]

    def _check_alter_column(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        nullable = op.kwargs.get("nullable")
        if not nullable or nullable.as_bool() is not False:
            return []

        table = get_table_name(op, arg_index=0)
        if table and table in op.newly_created_tables:
            return []
        column = get_column_name(op, arg_index=1)

        return [
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=Severity.HIGH,
                title="Unsafe NOT NULL constraint",
                operation="ALTER COLUMN SET NOT NULL",
                file_path=file_path,
                line=op.line,
                table=table,
                column=column,
                dialect=dialect,
                risk=(
                    "Setting NOT NULL on an existing column scans the entire table under an "
                    "exclusive lock and fails if any existing row has a NULL value."
                ),
                recommendation=self._not_null_recommendation(dialect),
            )
        ]

    @staticmethod
    def _not_null_recommendation(dialect: Dialect) -> str:
        if dialect == Dialect.POSTGRESQL:
            return (
                "Use an expand-and-contract migration (PostgreSQL zero-downtime pattern):\n"
                "  1. Add the column with nullable=True.\n"
                "  2. Backfill existing rows in batches.\n"
                "  3. Add a CHECK (col IS NOT NULL) constraint with NOT VALID, then VALIDATE CONSTRAINT.\n"
                "  4. Set NOT NULL (Postgres skips the full table scan when a valid CHECK exists)."
            )
        if dialect == Dialect.MYSQL:
            return (
                "Use an expand-and-contract migration (MySQL):\n"
                "  1. Add the column with nullable=True (or provide an explicit server_default).\n"
                "  2. Backfill existing rows in small batches.\n"
                "  3. Alter the column to NOT NULL using ALGORITHM=INPLACE, LOCK=NONE where supported."
            )
        if dialect == Dialect.SQLITE:
            return (
                "Use an expand-and-contract migration (SQLite):\n"
                "  1. Add the column with nullable=True or provide a constant server_default.\n"
                "  2. Backfill existing rows before enforcing NOT NULL via batch_alter_table."
            )
        return (
            "Use an expand-and-contract migration:\n"
            "  1. Add the column as nullable=True (or provide a safe server_default).\n"
            "  2. Backfill existing rows in batches and update application writes.\n"
            "  3. Enforce NOT NULL in a follow-up migration once no NULL values remain."
        )
