"""Command-line interface for DBGuard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from dbguard import __version__
from dbguard.config import load_config
from dbguard.discovery import discover_migration_files
from dbguard.formatter import format_github, format_json, format_text
from dbguard.models import Dialect, Finding, Severity
from dbguard.parser import parse_migration_file
from dbguard.rules import ALL_RULES, analyze_operations

_STARTER_CONFIG = """# DBGuard configuration
# Supported dialects: postgresql, mysql, sqlite, generic
dialect = "postgresql"

# Minimum severity that causes a non-zero exit code: info, warning, high, critical
fail_on = "high"

# Migration directories or files to scan when no paths are passed on CLI
# paths = ["alembic/versions"]

# Rules to ignore globally (by ID like "DBG004" or name like "non-concurrent-index")
ignore_rules = []

# Set to true to also check downgrade() functions
include_downgrade = false
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dbguard",
        description="Catch dangerous Alembic database migrations before production.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"dbguard {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # dbguard check
    check_parser = subparsers.add_parser(
        "check",
        help="Check Alembic migration files for dangerous operations.",
    )
    check_parser.add_argument(
        "paths",
        nargs="*",
        help="Migration files or directories to check (auto-discovers alembic/versions if omitted).",
    )
    check_parser.add_argument(
        "--dialect",
        help="Target database dialect (postgresql, mysql, sqlite, generic).",
    )
    check_parser.add_argument(
        "--fail-on",
        help="Minimum severity to fail with exit code 1 (info, warning, high, critical).",
    )
    check_parser.add_argument(
        "--format",
        choices=["text", "json", "github"],
        help="Output format (default: text).",
    )
    check_parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Rule ID or name to ignore (comma-separated or repeatable).",
    )
    check_parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Only check migration files modified or added in git.",
    )
    check_parser.add_argument(
        "--include-downgrade",
        action="store_true",
        default=None,
        help="Also analyze downgrade() functions.",
    )
    check_parser.add_argument(
        "--config",
        type=Path,
        help="Path to .dbguard.toml or pyproject.toml.",
    )
    check_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output.",
    )

    # dbguard rules
    subparsers.add_parser(
        "rules",
        help="List all built-in DBGuard safety rules.",
    )

    # dbguard init
    init_parser = subparsers.add_parser(
        "init",
        help="Create a starter .dbguard.toml configuration file.",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing .dbguard.toml if present.",
    )

    return parser


def _run_check(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(config_path=args.config)
        dialect = Dialect.from_str(args.dialect) if args.dialect else cfg.dialect
        fail_on = Severity.from_str(args.fail_on) if args.fail_on else cfg.fail_on
    except (ValueError, OSError) as exc:
        print(f"DBGuard error: {exc}", file=sys.stderr)
        return 2

    output_format = args.format or cfg.output_format
    include_downgrade = (
        args.include_downgrade if args.include_downgrade is not None else cfg.include_downgrade
    )

    ignored_rules = set(cfg.ignore_rules)
    for item in args.ignore:
        for token in item.split(","):
            if token.strip():
                ignored_rules.add(token.strip().lower())

    files = discover_migration_files(
        targets=args.paths or None,
        configured_paths=cfg.paths or None,
        changed_only=args.changed_only,
    )

    if not files:
        if output_format == "json":
            print(format_json([], checked_files=0))
        elif output_format == "text":
            print("DBGuard: no migration files found to check.")
        return 0

    all_findings: list[Finding] = []
    for file_path in files:
        try:
            ops = parse_migration_file(file_path)
        except ValueError as exc:
            print(f"DBGuard error: {exc}", file=sys.stderr)
            return 2

        findings = analyze_operations(
            ops,
            file_path=str(file_path),
            dialect=dialect,
            ignored_rules=ignored_rules,
            include_downgrade=include_downgrade,
        )
        all_findings.extend(findings)

    if output_format == "json":
        print(format_json(all_findings, checked_files=len(files)))
    elif output_format == "github":
        output = format_github(all_findings)
        if output:
            print(output)
    else:
        use_color = False if args.no_color else None
        print(format_text(all_findings, checked_files=len(files), use_color=use_color))

    should_fail = any(f.severity >= fail_on for f in all_findings)
    return 1 if should_fail else 0


def _run_rules() -> int:
    print("Built-in DBGuard rules:\n")
    for rule in ALL_RULES:
        print(f"  {rule.rule_id}  {rule.rule_name:<22} [{rule.default_severity.value:<8}]  {rule.description}")
    return 0


def _run_init(args: argparse.Namespace) -> int:
    target = Path.cwd() / ".dbguard.toml"
    if target.exists() and not args.force:
        print(f"{target} already exists. Use --force to overwrite.", file=sys.stderr)
        return 1
    target.write_text(_STARTER_CONFIG, encoding="utf-8")
    print(f"Created {target}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        return _run_check(args)
    if args.command == "rules":
        return _run_rules()
    if args.command == "init":
        return _run_init(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
