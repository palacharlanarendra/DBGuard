"""DBG006: Detect table and column renames that break running application instances."""

from __future__ import annotations

from dbguard.models import Dialect, Finding, MigrationOperation, Severity
from dbguard.rules.base import Rule, get_column_name, get_table_name


class RenameOperationsRule(Rule):
    """Detects op.rename_table and op.alter_column(..., new_column_name=...)."""

    rule_id = "DBG006"
    rule_name = "rename-operation"
    default_severity = Severity.HIGH
    description = "Detect table or column renames that break zero-downtime deployments."

    def check(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if op.op_name == "rename_table":
            old_table = get_table_name(op, arg_index=0)
            new_arg = op.kwargs.get("new_table_name") or (op.args[1] if len(op.args) > 1 else None)
            new_table = new_arg.as_str() or new_arg.source if new_arg else None
            return [
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.default_severity,
                    title="Breaking table rename",
                    operation="RENAME TABLE",
                    file_path=file_path,
                    line=op.line,
                    table=old_table,
                    column=new_table,
                    dialect=dialect,
                    risk=(
                        f"Renaming table '{old_table or 'unknown'}' to '{new_table or 'unknown'}' "
                        "immediately breaks running application instances still querying the old name."
                    ),
                    recommendation=(
                        "Use an expand-and-contract migration (or a compatibility view):\n"
                        "  1. Create the new table (or updatable view) and dual-write.\n"
                        "  2. Backfill data and deploy application code reading from the new name.\n"
                        "  3. Drop the old table/view in a follow-up migration."
                    ),
                )
            ]

        if op.op_name == "alter_column" and "new_column_name" in op.kwargs:
            table = get_table_name(op, arg_index=0)
            old_col = get_column_name(op, arg_index=1)
            new_col = op.kwargs["new_column_name"].as_str() or op.kwargs["new_column_name"].source
            return [
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.default_severity,
                    title="Breaking column rename",
                    operation="RENAME COLUMN",
                    file_path=file_path,
                    line=op.line,
                    table=table,
                    column=f"{old_col} -> {new_col}" if old_col else new_col,
                    dialect=dialect,
                    risk=(
                        f"Renaming '{table}.{old_col}' to '{new_col}' breaks running application "
                        "instances and queries referencing the old column name."
                    ),
                    recommendation=(
                        "Use an expand-and-contract migration:\n"
                        "  1. Add the new column as nullable.\n"
                        "  2. Dual-write to both old and new columns and backfill existing rows.\n"
                        "  3. Switch application reads to the new column, then drop the old column later."
                    ),
                )
            ]

        return []
