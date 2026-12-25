"""DBG001: Detect accidental column and table drops."""

from __future__ import annotations

from dbguard.models import Dialect, Finding, MigrationOperation, Severity
from dbguard.rules.base import Rule, get_column_name, get_table_name


class DropOperationsRule(Rule):
    """Detects op.drop_column and op.drop_table calls that cause irreversible data loss."""

    rule_id = "DBG001"
    rule_name = "drop-column"
    default_severity = Severity.CRITICAL
    description = "Detect DROP COLUMN and DROP TABLE operations that may cause data loss."

    def check(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if op.op_name not in {"drop_column", "drop_table"}:
            return []

        table = get_table_name(op, arg_index=0)

        if op.op_name == "drop_column":
            column = get_column_name(op, arg_index=1)
            target_desc = f"{table}.{column}" if table and column else (column or table or "unknown")
            return [
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.default_severity,
                    title="Potential data loss",
                    operation="DROP COLUMN",
                    file_path=file_path,
                    line=op.line,
                    table=table,
                    column=column,
                    dialect=dialect,
                    risk=f"Existing data in '{target_desc}' will be permanently lost, and running application instances still querying it will fail.",
                    recommendation=(
                        "Use an expand-and-contract migration:\n"
                        "  1. Stop reading/writing the column in application code and deploy.\n"
                        "  2. Optionally ignore the column in ORM models first.\n"
                        "  3. Drop the column in a subsequent migration after old code is retired."
                    ),
                )
            ]

        return [
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=self.default_severity,
                title="Potential data loss",
                operation="DROP TABLE",
                file_path=file_path,
                line=op.line,
                table=table,
                column=None,
                dialect=dialect,
                risk=f"All data in table '{table or 'unknown'}' will be permanently deleted.",
                recommendation=(
                    "Use an expand-and-contract migration:\n"
                    "  1. Remove all application references to the table and deploy.\n"
                    "  2. Archive or back up the table if data retention is needed.\n"
                    "  3. Drop the table in a separate follow-up migration."
                ),
            )
        ]
