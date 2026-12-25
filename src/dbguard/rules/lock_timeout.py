"""DBG008: Warn when PostgreSQL DDL migrations omit a lock_timeout."""

from __future__ import annotations

import re

from dbguard.models import Dialect, Finding, MigrationOperation, Severity
from dbguard.rules.base import Rule
from dbguard.rules.raw_sql import RawSqlDangerRule

_LOCK_TIMEOUT_RE = re.compile(r"\bSET\s+(?:LOCAL\s+)?lock_timeout\b", re.IGNORECASE)
_DDL_OPS = {
    "add_column",
    "alter_column",
    "drop_column",
    "drop_table",
    "rename_table",
    "create_foreign_key",
    "create_unique_constraint",
    "create_check_constraint",
}


class MissingLockTimeoutRule(Rule):
    """Advises setting lock_timeout before DDL on PostgreSQL to prevent lock queues."""

    rule_id = "DBG008"
    rule_name = "missing-lock-timeout"
    default_severity = Severity.INFO
    description = "Advise setting lock_timeout before DDL operations on PostgreSQL."

    def check(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        # Evaluated at the migration level via check_migration().
        return []

    def check_migration(
        self,
        operations: list[MigrationOperation],
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if dialect != Dialect.POSTGRESQL:
            return []

        ddl_ops = [op for op in operations if op.op_name in _DDL_OPS and not self.is_ignored(op)]
        if not ddl_ops:
            return []

        for op in operations:
            if op.op_name == "execute":
                sql = RawSqlDangerRule._extract_sql_text(op)
                if sql and _LOCK_TIMEOUT_RE.search(sql):
                    return []

        first_ddl = ddl_ops[0]
        return [
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=self.default_severity,
                title="Missing lock_timeout before DDL",
                operation="DDL WITHOUT lock_timeout",
                file_path=file_path,
                line=first_ddl.line,
                table=None,
                column=None,
                dialect=dialect,
                risk=(
                    "DDL statements waiting for an ACCESS EXCLUSIVE lock block all subsequent "
                    "SELECT/INSERT/UPDATE queries in the lock queue if a long-running query is active."
                ),
                recommendation=(
                    "Set a short lock_timeout at the start of upgrade() so the migration fails "
                    "fast instead of causing an outage:\n"
                    "  op.execute(\"SET lock_timeout = '5s'\")"
                ),
            )
        ]
