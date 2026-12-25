"""Unit tests for DBGuard AST parser and safety rules."""

from __future__ import annotations

import unittest

from dbguard.models import Dialect, Severity
from dbguard.parser import parse_migration_source
from dbguard.rules import analyze_operations


class TestDBGuardRules(unittest.TestCase):
    def _analyze(
        self,
        source: str,
        dialect: Dialect = Dialect.POSTGRESQL,
        include_downgrade: bool = False,
    ):
        ops = parse_migration_source(source, file_path="migration.py")
        return analyze_operations(
            ops,
            file_path="migration.py",
            dialect=dialect,
            ignored_rules={"DBG008"},
            include_downgrade=include_downgrade,
        )

    def test_drop_column_detected(self) -> None:
        src = """
def upgrade():
    op.drop_column("customers", "email")
"""
        findings = self._analyze(src)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.rule_id, "DBG001")
        self.assertEqual(f.severity, Severity.CRITICAL)
        self.assertEqual(f.operation, "DROP COLUMN")
        self.assertEqual(f.table, "customers")
        self.assertEqual(f.column, "email")
        self.assertIn("expand-and-contract", f.recommendation)

    def test_drop_table_detected(self) -> None:
        src = """
def upgrade():
    op.drop_table("legacy_sessions")
"""
        findings = self._analyze(src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DBG001")
        self.assertEqual(findings[0].operation, "DROP TABLE")
        self.assertEqual(findings[0].table, "legacy_sessions")

    def test_batch_alter_table_drop_column(self) -> None:
        src = """
def upgrade():
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("phone")
"""
        findings = self._analyze(src, dialect=Dialect.SQLITE)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].table, "users")
        self.assertEqual(findings[0].column, "phone")

    def test_unsafe_not_null_add_column(self) -> None:
        src = """
def upgrade():
    op.add_column("orders", sa.Column("status", sa.String(20), nullable=False))
"""
        findings = self._analyze(src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DBG002")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)
        self.assertEqual(findings[0].table, "orders")
        self.assertEqual(findings[0].column, "status")

    def test_safe_add_column_with_server_default(self) -> None:
        src = """
def upgrade():
    op.add_column("orders", sa.Column("status", sa.String(20), nullable=False, server_default="pending"))
"""
        findings = self._analyze(src)
        self.assertEqual(findings, [])

    def test_unsafe_alter_column_not_null(self) -> None:
        src = """
def upgrade():
    op.alter_column("orders", "status", nullable=False)
"""
        findings = self._analyze(src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DBG002")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_risky_type_change(self) -> None:
        src = """
def upgrade():
    op.alter_column("users", "age", existing_type=sa.Integer(), type_=sa.SmallInteger())
"""
        findings = self._analyze(src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DBG003")
        self.assertEqual(findings[0].severity, Severity.HIGH)
        self.assertEqual(findings[0].table, "users")
        self.assertEqual(findings[0].column, "age")

    def test_non_concurrent_index_postgres(self) -> None:
        src = """
def upgrade():
    op.create_index("ix_users_email", "users", ["email"])
"""
        findings = self._analyze(src, dialect=Dialect.POSTGRESQL)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DBG004")
        self.assertEqual(findings[0].severity, Severity.WARNING)

    def test_concurrent_index_without_autocommit_postgres(self) -> None:
        src = """
def upgrade():
    op.create_index("ix_users_email", "users", ["email"], postgresql_concurrently=True)
"""
        findings = self._analyze(src, dialect=Dialect.POSTGRESQL)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DBG004")
        self.assertEqual(findings[0].severity, Severity.HIGH)
        self.assertIn("autocommit_block", findings[0].recommendation)

    def test_concurrent_index_with_autocommit_is_safe_postgres(self) -> None:
        src = """
def upgrade():
    with op.get_context().autocommit_block():
        op.create_index("ix_users_email", "users", ["email"], postgresql_concurrently=True)
"""
        findings = self._analyze(src, dialect=Dialect.POSTGRESQL)
        self.assertEqual(findings, [])

    def test_index_on_sqlite_is_not_flagged(self) -> None:
        src = """
def upgrade():
    op.create_index("ix_users_email", "users", ["email"])
"""
        findings = self._analyze(src, dialect=Dialect.SQLITE)
        self.assertEqual(findings, [])

    def test_index_on_mysql_checks_lock_mode(self) -> None:
        unsafe_src = """
def upgrade():
    op.create_index("ix_users_email", "users", ["email"])
"""
        safe_src = """
def upgrade():
    op.create_index("ix_users_email", "users", ["email"], mysql_algorithm="INPLACE", mysql_lock="NONE")
"""
        self.assertEqual(len(self._analyze(unsafe_src, dialect=Dialect.MYSQL)), 1)
        self.assertEqual(self._analyze(safe_src, dialect=Dialect.MYSQL), [])

    def test_raw_sql_danger(self) -> None:
        src = """
def upgrade():
    op.execute("ALTER TABLE customers DROP COLUMN email")
"""
        findings = self._analyze(src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DBG005")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_raw_sql_sa_text_danger(self) -> None:
        src = """
def upgrade():
    op.execute(sa.text("DROP TABLE legacy_users"))
"""
        findings = self._analyze(src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DBG005")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_rename_table_and_column(self) -> None:
        src = """
def upgrade():
    op.rename_table("old_users", "users")
    op.alter_column("users", "full_name", new_column_name="name")
"""
        findings = self._analyze(src)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.rule_id == "DBG006" for f in findings))
        self.assertEqual(findings[0].operation, "RENAME TABLE")
        self.assertEqual(findings[1].operation, "RENAME COLUMN")

    def test_unsafe_constraints_postgres(self) -> None:
        src = """
def upgrade():
    op.create_foreign_key("fk_orders_user", "orders", "users", ["user_id"], ["id"])
    op.create_check_constraint("ck_orders_total", "orders", "total >= 0")
    op.create_unique_constraint("uq_users_email", "users", ["email"])
"""
        findings = self._analyze(src, dialect=Dialect.POSTGRESQL)
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.rule_id == "DBG007" for f in findings))

    def test_safe_constraints_with_not_valid_postgres(self) -> None:
        src = """
def upgrade():
    op.create_foreign_key(
        "fk_orders_user", "orders", "users", ["user_id"], ["id"], postgresql_not_valid=True
    )
    op.create_check_constraint(
        "ck_orders_total", "orders", "total >= 0", postgresql_not_valid=True
    )
"""
        findings = self._analyze(src, dialect=Dialect.POSTGRESQL)
        self.assertEqual(findings, [])

    def test_missing_lock_timeout_postgres(self) -> None:
        src_missing = """
def upgrade():
    op.add_column("orders", sa.Column("notes", sa.Text(), nullable=True))
"""
        ops_missing = parse_migration_source(src_missing, file_path="migration.py")
        findings_missing = analyze_operations(ops_missing, file_path="migration.py", dialect=Dialect.POSTGRESQL)
        self.assertEqual(len(findings_missing), 1)
        self.assertEqual(findings_missing[0].rule_id, "DBG008")
        self.assertEqual(findings_missing[0].severity, Severity.INFO)

        src_with_timeout = """
def upgrade():
    op.execute("SET lock_timeout = '5s'")
    op.add_column("orders", sa.Column("notes", sa.Text(), nullable=True))
"""
        ops_ok = parse_migration_source(src_with_timeout, file_path="migration.py")
        findings_ok = analyze_operations(ops_ok, file_path="migration.py", dialect=Dialect.POSTGRESQL)
        self.assertEqual(findings_ok, [])

    def test_new_table_in_same_migration_skips_false_positives(self) -> None:
        src = """
def upgrade():
    op.create_table(
        "invoices",
        sa.Column("id", sa.Integer(), primary_key=True),
    )
    op.add_column("invoices", sa.Column("total", sa.Integer(), nullable=False))
    op.create_index("ix_invoices_total", "invoices", ["total"])
    op.create_check_constraint("ck_invoices_total", "invoices", "total >= 0")
    op.create_unique_constraint("uq_invoices_id", "invoices", ["id"])
"""
        ops = parse_migration_source(src, file_path="migration.py")
        findings = analyze_operations(ops, file_path="migration.py", dialect=Dialect.POSTGRESQL)
        self.assertEqual(findings, [])

    def test_python_default_without_server_default_hint(self) -> None:
        src = """
def upgrade():
    op.add_column("orders", sa.Column("status", sa.String(20), nullable=False, default="pending"))
"""
        findings = self._analyze(src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DBG002")
        self.assertIn("server_default=", findings[0].risk)

    def test_inline_ignore_comment(self) -> None:
        src = """
def upgrade():
    op.drop_column("customers", "email")  # dbguard: ignore DBG001
"""
        findings = self._analyze(src)
        self.assertEqual(findings, [])

    def test_downgrade_ignored_by_default(self) -> None:
        src = """
def upgrade():
    pass

def downgrade():
    op.drop_column("customers", "email")
"""
        self.assertEqual(self._analyze(src, include_downgrade=False), [])
        self.assertEqual(len(self._analyze(src, include_downgrade=True)), 1)


if __name__ == "__main__":
    unittest.main()
