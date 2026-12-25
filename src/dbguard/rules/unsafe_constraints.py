"""DBG007: Detect foreign key, check, and unique constraints that lock tables."""

from __future__ import annotations

from dbguard.models import Dialect, Finding, MigrationOperation, Severity
from dbguard.rules.base import Rule


class UnsafeConstraintsRule(Rule):
    """Detects constraint additions that validate rows under exclusive locks."""

    rule_id = "DBG007"
    rule_name = "unsafe-constraint"
    default_severity = Severity.WARNING
    description = "Detect foreign key, check, and unique constraints that lock tables during validation."

    def check(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        # SQLite rebuilds tables via batch_alter_table and does not support NOT VALID / USING INDEX.
        if dialect == Dialect.SQLITE:
            return []

        if op.op_name == "create_foreign_key":
            return self._check_foreign_key(op, file_path, dialect)
        if op.op_name == "create_check_constraint":
            return self._check_check_constraint(op, file_path, dialect)
        if op.op_name == "create_unique_constraint":
            return self._check_unique_constraint(op, file_path, dialect)
        return []

    def _check_foreign_key(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if dialect not in {Dialect.POSTGRESQL, Dialect.GENERIC}:
            return []

        not_valid = op.kwargs.get("postgresql_not_valid")
        if not_valid and not_valid.as_bool() is True:
            return []

        source_table = (
            op.in_batch_table
            or (op.kwargs["source_table"].as_str() if "source_table" in op.kwargs else None)
            or (op.args[1].as_str() if not op.in_batch_table and len(op.args) > 1 else None)
        )
        if source_table and source_table in op.newly_created_tables:
            return []
        return [
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=self.default_severity,
                title="Foreign key locks both tables",
                operation="ADD FOREIGN KEY",
                file_path=file_path,
                line=op.line,
                table=source_table,
                column=None,
                dialect=dialect,
                risk=(
                    "Adding a foreign key without NOT VALID acquires a SHARE ROW EXCLUSIVE lock "
                    "on both the source and referenced tables while validating all existing rows."
                ),
                recommendation=(
                    "Add and validate the foreign key in two steps (PostgreSQL):\n"
                    "  1. Create the constraint with postgresql_not_valid=True.\n"
                    "  2. Run `ALTER TABLE ... VALIDATE CONSTRAINT ...` in a separate migration "
                    "(uses a weaker SHARE UPDATE EXCLUSIVE lock)."
                ),
            )
        ]

    def _check_check_constraint(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if dialect not in {Dialect.POSTGRESQL, Dialect.GENERIC}:
            return []

        not_valid = op.kwargs.get("postgresql_not_valid")
        if not_valid and not_valid.as_bool() is True:
            return []

        table = (
            op.in_batch_table
            or (op.kwargs["table_name"].as_str() if "table_name" in op.kwargs else None)
            or (op.args[1].as_str() if not op.in_batch_table and len(op.args) > 1 else None)
        )
        if table and table in op.newly_created_tables:
            return []
        return [
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=self.default_severity,
                title="Check constraint locks table",
                operation="ADD CHECK CONSTRAINT",
                file_path=file_path,
                line=op.line,
                table=table,
                column=None,
                dialect=dialect,
                risk=(
                    "Adding a CHECK constraint without NOT VALID scans the entire table under "
                    "an ACCESS EXCLUSIVE lock, blocking all reads and writes."
                ),
                recommendation=(
                    "Add and validate the check constraint in two steps (PostgreSQL):\n"
                    "  1. Pass postgresql_not_valid=True to op.create_check_constraint.\n"
                    "  2. Run `ALTER TABLE ... VALIDATE CONSTRAINT ...` in a follow-up step."
                ),
            )
        ]

    def _check_unique_constraint(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if dialect not in {Dialect.POSTGRESQL, Dialect.GENERIC}:
            return []

        table = (
            op.in_batch_table
            or (op.kwargs["table_name"].as_str() if "table_name" in op.kwargs else None)
            or (op.args[1].as_str() if not op.in_batch_table and len(op.args) > 1 else None)
        )
        if table and table in op.newly_created_tables:
            return []
        return [
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=self.default_severity,
                title="Unique constraint blocks writes",
                operation="ADD UNIQUE CONSTRAINT",
                file_path=file_path,
                line=op.line,
                table=table,
                column=None,
                dialect=dialect,
                risk=(
                    "op.create_unique_constraint builds the backing unique index synchronously "
                    "while holding an ACCESS EXCLUSIVE lock on the table."
                ),
                recommendation=(
                    "Create a concurrent unique index first, then attach the constraint:\n"
                    "  1. Create the unique index with postgresql_concurrently=True in an autocommit_block.\n"
                    "  2. Run `ALTER TABLE ... ADD CONSTRAINT ... UNIQUE USING INDEX ...`."
                ),
            )
        ]
