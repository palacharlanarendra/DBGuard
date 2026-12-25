"""Output formatters for DBGuard findings (text, json, github)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from dbguard.models import Finding, Severity

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_SEVERITY_COLORS = {
    Severity.CRITICAL: "\033[1;31m",  # bold red
    Severity.HIGH: "\033[31m",        # red
    Severity.WARNING: "\033[33m",     # yellow
    Severity.INFO: "\033[36m",        # cyan
}


def _should_use_color(use_color: bool | None) -> bool:
    if use_color is not None:
        return use_color
    if os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()


def _display_path(file_path: str) -> str:
    try:
        return str(Path(file_path).resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return file_path


def format_text(findings: list[Finding], checked_files: int, use_color: bool | None = None) -> str:
    """Format findings in human-readable terminal output."""
    color = _should_use_color(use_color)

    def paint(text: str, code: str) -> str:
        return f"{code}{text}{_ANSI_RESET}" if color else text

    if not findings:
        msg = f"DBGuard: {checked_files} migration file(s) checked — no issues found."
        return paint(msg, "\033[32m")

    blocks: list[str] = []
    for f in findings:
        sev_label = paint(f"{f.severity.value}: {f.title}", _SEVERITY_COLORS[f.severity])
        location = paint(f"{_display_path(f.file_path)}:{f.line} [{f.rule_id}]", _ANSI_DIM)
        lines = [
            location,
            sev_label,
            "",
            f"Operation: {f.operation}",
        ]
        if f.table:
            lines.append(f"Table: {f.table}")
        if f.column:
            lines.append(f"Column: {f.column}")
        lines.extend(
            [
                "",
                paint("Risk:", _ANSI_BOLD),
                f.risk,
                "",
                paint("Recommendation:", _ANSI_BOLD),
                f.recommendation,
            ]
        )
        blocks.append("\n".join(lines))

    separator = "\n" + ("─" * 60) + "\n"
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in Severity}
    summary_parts = [f"{counts[sev]} {sev.value}" for sev in (Severity.CRITICAL, Severity.HIGH, Severity.WARNING, Severity.INFO) if counts[sev]]
    summary = f"DBGuard found {len(findings)} issue(s) across {checked_files} file(s) ({', '.join(summary_parts)})."

    return separator.join(blocks) + "\n\n" + paint(summary, _ANSI_BOLD)


def format_json(findings: list[Finding], checked_files: int) -> str:
    """Format findings as structured JSON."""
    payload = {
        "checked_files": checked_files,
        "total_findings": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def format_github(findings: list[Finding]) -> str:
    """Format findings as GitHub Actions workflow annotations."""
    lines: list[str] = []
    for f in findings:
        level = "error" if f.severity >= Severity.HIGH else "warning"
        rel_path = _display_path(f.file_path)
        target = f" ({f.table}.{f.column})" if f.table and f.column else (f" ({f.table})" if f.table else "")
        message = f"[{f.rule_id}] {f.severity.value}: {f.title} — {f.operation}{target}. {f.risk}"
        lines.append(f"::{level} file={rel_path},line={f.line}::{message}")
    return "\n".join(lines)
