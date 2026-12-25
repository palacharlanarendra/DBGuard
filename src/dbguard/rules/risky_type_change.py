"""DBG003: Detect risky column type changes."""

from __future__ import annotations

from dbguard.models import Dialect, Finding, MigrationOperation, Severity
from dbguard.rules.base import Rule, get_column_name, get_table_name


class RiskyTypeChangeRule(Rule):
    """Detects op.alter_column(..., type_=...) which can rewrite tables or truncate data."""

    rule_id = "DBG003"
    rule_name = "risky-type-change"
    default_severity = Severity.HIGH
    description = "Detect column type changes that may trigger table rewrites, locks, or truncation."

    def check(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if op.op_name != "alter_column":
            return []

        if "type_" not in op.kwargs:
            return []

        table = get_table_name(op, arg_index=0)
        if table and table in op.newly_created_tables:
            return []
        column = get_column_name(op, arg_index=1)
        new_type = op.kwargs["type_"].source
        old_type = op.kwargs["existing_type"].source if "existing_type" in op.kwargs else None

        type_transition = f"{old_type} -> {new_type}" if old_type else f"to {new_type}"

        if dialect == Dialect.POSTGRESQL:
            risk = (
                f"Changing column type ({type_transition}) can acquire an ACCESS EXCLUSIVE lock "
                "and rewrite the entire table, blocking reads/writes and risking data truncation."
            )
        elif dialect == Dialect.MYSQL:
            risk = (
                f"Changing column type ({type_transition}) often triggers a full table copy "
                "(ALGORITHM=COPY) and blocks concurrent writes, or silently truncates values."
            )
        else:
            risk = (
                f"Changing column type ({type_transition}) can rewrite the table, lock concurrent "
                "queries, or fail/truncate incompatible existing values."
            )

        return [
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=self.default_severity,
                title="Risky column type change",
                operation="ALTER COLUMN TYPE",
                file_path=file_path,
                line=op.line,
                table=table,
                column=column,
                dialect=dialect,
                risk=risk,
                recommendation=(
                    "Use an expand-and-contract migration for non-trivial type changes:\n"
                    "  1. Add a new column with the target type.\n"
                    "  2. Dual-write to both old and new columns in the application.\n"
                    "  3. Backfill historical rows in batches.\n"
                    "  4. Switch reads to the new column, then drop the old column later."
                ),
            )
        ]
