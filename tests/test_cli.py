"""CLI integration tests for DBGuard."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from dbguard.cli import main


class TestDBGuardCLI(unittest.TestCase):
    def test_check_dangerous_and_safe_examples(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        dangerous = repo_root / "examples" / "alembic" / "versions" / "0001_dangerous_migration.py"
        safe = repo_root / "examples" / "alembic" / "versions" / "0002_safe_migration.py"

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["check", str(dangerous), "--format", "json"])
        self.assertEqual(rc, 1)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["checked_files"], 1)
        self.assertEqual(payload["total_findings"], 5)

        buf_safe = io.StringIO()
        with redirect_stdout(buf_safe):
            rc_safe = main(["check", str(safe), "--no-color"])
        self.assertEqual(rc_safe, 0)
        self.assertIn("no issues found", buf_safe.getvalue())

    def test_rules_command(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["rules"])
        self.assertEqual(rc, 0)
        output = buf.getvalue()
        self.assertIn("DBG001", output)
        self.assertIn("DBG008", output)

    def test_github_output_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            mig = Path(tmpdir) / "001_drop.py"
            mig.write_text('def upgrade():\n    op.drop_column("customers", "email")\n', encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["check", str(mig), "--format", "github"])
            self.assertEqual(rc, 1)
            self.assertIn("::error file=", buf.getvalue())
            self.assertIn("[DBG001]", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
