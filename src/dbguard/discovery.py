"""Migration file discovery for DBGuard."""

from __future__ import annotations

import subprocess
from pathlib import Path

DEFAULT_MIGRATION_DIRS = (
    "alembic/versions",
    "migrations/versions",
    "db/migrations/versions",
)


def _collect_python_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".py" and target.name != "__init__.py" else []
    if target.is_dir():
        files = [
            p
            for p in sorted(target.rglob("*.py"))
            if p.name != "__init__.py" and "__pycache__" not in p.parts
        ]
        return files
    return []


def _get_git_changed_files(cwd: Path) -> set[Path]:
    """Return resolved Paths of modified, staged, or untracked files in git."""
    changed: set[Path] = set()
    commands = (
        ["git", "diff", "--name-only", "--diff-filter=ACMRTUXB", "HEAD"],
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMRTUXB"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    )
    for cmd in commands:
        try:
            proc = subprocess.run(
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    line = line.strip()
                    if line:
                        changed.add((cwd / line).resolve())
        except OSError:
            pass
    return changed


def discover_migration_files(
    targets: list[str] | None = None,
    configured_paths: list[str] | None = None,
    cwd: Path | None = None,
    changed_only: bool = False,
) -> list[Path]:
    """Discover Alembic migration Python files to check."""
    base_dir = (cwd or Path.cwd()).resolve()
    search_targets: list[Path] = []

    if targets:
        search_targets = [Path(t) if Path(t).is_absolute() else base_dir / t for t in targets]
    elif configured_paths:
        search_targets = [Path(p) if Path(p).is_absolute() else base_dir / p for p in configured_paths]
    else:
        for rel in DEFAULT_MIGRATION_DIRS:
            candidate = base_dir / rel
            if candidate.exists():
                search_targets.append(candidate)

    seen: set[Path] = set()
    files: list[Path] = []
    for target in search_targets:
        for file_path in _collect_python_files(target):
            resolved = file_path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(resolved)

    if changed_only:
        changed = _get_git_changed_files(base_dir)
        files = [f for f in files if f in changed]

    return files
