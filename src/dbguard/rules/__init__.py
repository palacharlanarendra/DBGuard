"""Rule registry and migration analysis engine."""

from __future__ import annotations

from collections.abc import Iterable

from dbguard.models import Dialect, Finding, MigrationOperation
from dbguard.rules.base import Rule
from dbguard.rules.drop_operations import DropOperationsRule
from dbguard.rules.lock_timeout import MissingLockTimeoutRule
from dbguard.rules.non_concurrent_index import NonConcurrentIndexRule
from dbguard.rules.raw_sql import RawSqlDangerRule
from dbguard.rules.rename_operations import RenameOperationsRule
from dbguard.rules.risky_type_change import RiskyTypeChangeRule
from dbguard.rules.unsafe_constraints import UnsafeConstraintsRule
from dbguard.rules.unsafe_not_null import UnsafeNotNullRule

ALL_RULES: tuple[Rule, ...] = (
    DropOperationsRule(),
    UnsafeNotNullRule(),
    RiskyTypeChangeRule(),
    NonConcurrentIndexRule(),
    RawSqlDangerRule(),
    RenameOperationsRule(),
    UnsafeConstraintsRule(),
    MissingLockTimeoutRule(),
)


def analyze_operations(
    operations: Iterable[MigrationOperation],
    file_path: str,
    dialect: Dialect = Dialect.POSTGRESQL,
    ignored_rules: set[str] | None = None,
    include_downgrade: bool = False,
    rules: Iterable[Rule] = ALL_RULES,
) -> list[Finding]:
    """Run enabled rules over parsed migration operations and return findings."""
    global_ignores = {r.strip().lower() for r in (ignored_rules or set())}
    filtered_ops = [
        op for op in operations if include_downgrade or op.function_name != "downgrade"
    ]
    findings: list[Finding] = []

    for rule in rules:
        if rule.rule_id.lower() in global_ignores or rule.rule_name.lower() in global_ignores:
            continue

        for op in filtered_ops:
            if rule.is_ignored(op):
                continue
            findings.extend(rule.check(op, file_path=file_path, dialect=dialect))

        check_migration = getattr(rule, "check_migration", None)
        if callable(check_migration):
            findings.extend(check_migration(filtered_ops, file_path=file_path, dialect=dialect))

    findings.sort(key=lambda f: f.line)
    return findings
