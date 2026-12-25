"""DBG004: Detect non-concurrent index creation and deletion."""

from __future__ import annotations

from dbguard.models import Dialect, Finding, MigrationOperation, Severity
from dbguard.rules.base import Rule, get_table_name


class NonConcurrentIndexRule(Rule):
    """Warns about blocking index creation/removal without concurrent/lock-free options."""

    rule_id = "DBG004"
    rule_name = "non-concurrent-index"
    default_severity = Severity.WARNING
    description = "Warn about index creation or removal that blocks table writes."

    def check(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if op.op_name not in {"create_index", "drop_index"}:
            return []

        # SQLite does not support concurrent index operations.
        if dialect == Dialect.SQLITE:
            return []

        table = get_table_name(op, arg_index=1)
        is_new_table = bool(table and table in op.newly_created_tables)
        index_arg = op.kwargs.get("index_name") or (op.args[0] if op.args else None)
        index_name = index_arg.as_str() or index_arg.source if index_arg else None
        op_label = "CREATE INDEX" if op.op_name == "create_index" else "DROP INDEX"

        if dialect in {Dialect.POSTGRESQL, Dialect.GENERIC}:
            pg_concurrent = op.kwargs.get("postgresql_concurrently")
            is_concurrent = pg_concurrent is not None and pg_concurrent.as_bool() is True

            if not is_concurrent:
                if is_new_table:
                    return []
                return [
                    Finding(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=self.default_severity,
                        title="Non-concurrent index operation",
                        operation=op_label,
                        file_path=file_path,
                        line=op.line,
                        table=table,
                        column=index_name,
                        dialect=dialect,
                        risk=(
                            f"Running {op_label} without postgresql_concurrently=True acquires a lock "
                            "that blocks writes (and reads for DROP INDEX) on large tables."
                        ),
                        recommendation=(
                            "Create or drop the index concurrently:\n"
                            "  1. Pass postgresql_concurrently=True to op.create_index / op.drop_index.\n"
                            "  2. Wrap the operation in `with op.get_context().autocommit_block():` "
                            "because PostgreSQL cannot run CONCURRENTLY inside a transaction."
                        ),
                    )
                ]

            if not op.in_autocommit:
                return [
                    Finding(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=Severity.HIGH,
                        title="Concurrent index inside transaction",
                        operation=f"{op_label} CONCURRENTLY",
                        file_path=file_path,
                        line=op.line,
                        table=table,
                        column=index_name,
                        dialect=dialect,
                        risk=(
                            "postgresql_concurrently=True will fail at runtime in PostgreSQL if "
                            "executed inside Alembic's default transaction block."
                        ),
                        recommendation=(
                            "Wrap the concurrent index call in an autocommit block:\n"
                            "  with op.get_context().autocommit_block():\n"
                            "      op.create_index(..., postgresql_concurrently=True)"
                        ),
                    )
                ]
            return []

        if dialect == Dialect.MYSQL:
            if is_new_table:
                return []
            mysql_lock = op.kwargs.get("mysql_lock")
            if mysql_lock and mysql_lock.as_str() and mysql_lock.as_str().upper() == "NONE":
                return []
            return [
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.default_severity,
                    title="Index operation without explicit lock mode",
                    operation=op_label,
                    file_path=file_path,
                    line=op.line,
                    table=table,
                    column=index_name,
                    dialect=dialect,
                    risk=(
                        f"{op_label} in MySQL may block concurrent DML if online DDL "
                        "(ALGORITHM=INPLACE, LOCK=NONE) is not explicitly requested."
                    ),
                    recommendation=(
                        "Specify online DDL options for large tables:\n"
                        "  Pass mysql_algorithm='INPLACE', mysql_lock='NONE' where supported."
                    ),
                )
            ]

        return []
