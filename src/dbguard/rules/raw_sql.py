"""DBG005: Detect dangerous raw SQL statements in op.execute()."""

from __future__ import annotations

import ast
import re

from dbguard.models import Dialect, Finding, MigrationOperation, Severity
from dbguard.rules.base import Rule

_RAW_SQL_PATTERNS: list[tuple[re.Pattern[str], Severity, str, str, str]] = [
    (
        re.compile(r"\bDROP\s+COLUMN\b", re.IGNORECASE),
        Severity.CRITICAL,
        "Potential data loss in raw SQL",
        "RAW SQL: DROP COLUMN",
        "Dropping a column via raw SQL permanently deletes data and breaks running app instances.",
    ),
    (
        re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE),
        Severity.CRITICAL,
        "Potential data loss in raw SQL",
        "RAW SQL: DROP TABLE",
        "Dropping a table via raw SQL permanently deletes all rows in the table.",
    ),
    (
        re.compile(r"\bTRUNCATE\b", re.IGNORECASE),
        Severity.CRITICAL,
        "Potential data loss in raw SQL",
        "RAW SQL: TRUNCATE",
        "TRUNCATE removes all rows from the table and acquires an exclusive lock.",
    ),
    (
        re.compile(r"\bALTER\s+TABLE\b.*\bADD\b.*\bNOT\s+NULL\b(?!.*\bDEFAULT\b)", re.IGNORECASE | re.DOTALL),
        Severity.HIGH,
        "Unsafe NOT NULL in raw SQL",
        "RAW SQL: ADD NOT NULL",
        "Adding a NOT NULL column without a DEFAULT in raw SQL fails on non-empty tables.",
    ),
]


class RawSqlDangerRule(Rule):
    """Detects destructive or lock-heavy raw SQL inside op.execute()."""

    rule_id = "DBG005"
    rule_name = "raw-sql-danger"
    default_severity = Severity.HIGH
    description = "Detect destructive raw SQL patterns (DROP, TRUNCATE, unsafe NOT NULL) in op.execute()."

    @staticmethod
    def _extract_sql_text(op: MigrationOperation) -> str | None:
        sql_arg = op.kwargs.get("sqltext") or (op.args[0] if op.args else None)
        if sql_arg and sql_arg.as_str():
            return sql_arg.as_str()

        raw_node: ast.Call | None = getattr(op, "_ast_node", None)
        if raw_node is None:
            return None

        target_node = None
        if raw_node.args:
            target_node = raw_node.args[0]
        else:
            for kw in raw_node.keywords:
                if kw.arg == "sqltext":
                    target_node = kw.value
                    break

        # Handle op.execute(sa.text("...")) or op.execute(text("..."))
        if isinstance(target_node, ast.Call):
            func = target_node.func
            is_text_call = (
                (isinstance(func, ast.Name) and func.id == "text")
                or (isinstance(func, ast.Attribute) and func.attr == "text")
            )
            if is_text_call and target_node.args:
                try:
                    val = ast.literal_eval(target_node.args[0])
                    if isinstance(val, str):
                        return val
                except (ValueError, TypeError):
                    return None
        return None

    def check(
        self,
        op: MigrationOperation,
        file_path: str,
        dialect: Dialect,
    ) -> list[Finding]:
        if op.op_name != "execute":
            return []

        sql_text = self._extract_sql_text(op)
        if not sql_text:
            return []

        findings: list[Finding] = []
        for pattern, severity, title, operation, risk in _RAW_SQL_PATTERNS:
            if pattern.search(sql_text):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=severity,
                        title=title,
                        operation=operation,
                        file_path=file_path,
                        line=op.line,
                        table=None,
                        column=None,
                        dialect=dialect,
                        risk=risk,
                        recommendation=(
                            "Prefer Alembic's structured operations or follow an expand-and-contract "
                            "migration strategy so changes are safe for zero-downtime deployments."
                        ),
                    )
                )
        return findings
