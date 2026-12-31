"""Pytest entry point: run every standalone suite via the documented runner.

The suites in tests/test_*.py execute checks and sys.exit at import, which
breaks pytest collection (INTERNALERROR). pytest.ini therefore collects
only this file, and this test shells out to scripts/run_tests.py, the same
command the README documents. Stdlib only; no pytest import needed here.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_all_suites_pass():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "run_tests.py")],
        cwd=ROOT, capture_output=True, text=True, timeout=900,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
