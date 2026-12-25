# DBGuard

[![PyPI version](https://img.shields.io/pypi/v/dbguard-cli)](https://pypi.org/project/dbguard-cli/)
[![Python versions](https://img.shields.io/pypi/pyversions/dbguard-cli)](https://pypi.org/project/dbguard-cli/)
[![CI](https://github.com/palacharlanarendra/DBGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/palacharlanarendra/DBGuard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/palacharlanarendra/DBGuard/blob/main/pyproject.toml)

**Catch dangerous Alembic database migrations before production.**

DBGuard statically analyzes your Alembic migration files using Python's AST—no database connection required—and flags destructive or lock-heavy operations with actionable **expand-and-contract** recommendations.

## Installation

```bash
pip install dbguard-cli
```

## Quick Start

```bash
# Auto-discover alembic/versions/ or migrations/versions/
dbguard check

# Check a specific directory or file
dbguard check examples/alembic/versions

# Target a specific database dialect (postgresql, mysql, sqlite, generic)
dbguard check --dialect mysql

# Only check migration files changed/added in git
dbguard check --changed-only
```

Example output:

```text
examples/alembic/versions/0001_dangerous_migration.py:12 [DBG001]
CRITICAL: Potential data loss

Operation: DROP COLUMN
Table: customers
Column: email

Risk:
Existing data in 'customers.email' will be permanently lost, and running application instances still querying it will fail.

Recommendation:
Use an expand-and-contract migration:
  1. Stop reading/writing the column in application code and deploy.
  2. Optionally ignore the column in ORM models first.
  3. Drop the column in a subsequent migration after old code is retired.
```

## Built-in Rules

| Rule ID | Name | Default Severity | What it catches |
| --- | --- | --- | --- |
| `DBG001` | `drop-column` | `CRITICAL` | `op.drop_column` and `op.drop_table` |
| `DBG002` | `unsafe-not-null` | `CRITICAL` / `HIGH` | `add_column(..., nullable=False)` without `server_default`, or `alter_column(..., nullable=False)` |
| `DBG003` | `risky-type-change` | `HIGH` | `op.alter_column(..., type_=...)` |
| `DBG004` | `non-concurrent-index` | `WARNING` / `HIGH` | Non-concurrent `create_index` / `drop_index` (or missing `autocommit_block()` on PostgreSQL) |
| `DBG005` | `raw-sql-danger` | `HIGH` / `CRITICAL` | `DROP`, `TRUNCATE`, or unsafe `NOT NULL` in `op.execute(...)` / `sa.text(...)` |
| `DBG006` | `rename-operation` | `HIGH` | `op.rename_table` and `op.alter_column(..., new_column_name=...)` |
| `DBG007` | `unsafe-constraint` | `WARNING` | `create_foreign_key`, `create_check_constraint`, `create_unique_constraint` without safe options |
| `DBG008` | `missing-lock-timeout` | `INFO` | PostgreSQL DDL migrations without `SET lock_timeout` |

List all rules anytime with:

```bash
dbguard rules
```

## Inline Suppressions

If a destructive migration has been reviewed and is intentional (e.g., the final contract step after code rollout), suppress a specific rule on that line or the line above it:

```python
op.drop_column("customers", "email")  # dbguard: ignore DBG001
```

## Configuration

Create a `.dbguard.toml` with `dbguard init` or add `[tool.dbguard]` to `pyproject.toml`:

```toml
[tool.dbguard]
dialect = "postgresql"
fail_on = "high"
paths = ["alembic/versions"]
ignore_rules = []
include_downgrade = false
```

## Pre-commit & GitHub Actions

### pre-commit

```yaml
repos:
  - repo: https://github.com/your-org/dbguard
    rev: v0.1.0
    hooks:
      - id: dbguard
```

### GitHub Actions

```yaml
- name: Run DBGuard
  run: dbguard check --format github
```
