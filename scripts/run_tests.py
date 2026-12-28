#!/usr/bin/env python3
"""Run every local test suite, each in its own temp dir.

Suites share fixed /tmp paths by history, so running them back to back
in one temp dir flakes (test_errors especially). One fresh TMPDIR per
suite removes that class of false failure. Usage:

    python3 scripts/run_tests.py [substring ...]

With no arguments runs all tests/test_*.py; arguments filter by name.
Exit 0 only if every selected suite passes. Stdlib only.
"""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(argv):
    suites = sorted((ROOT / "tests").glob("test_*.py"))
    if argv:
        suites = [s for s in suites if any(a in s.name for a in argv)]
    if not suites:
        print("no suites matched")
        return 2
    failed = []
    for suite in suites:
        start = time.time()
        with tempfile.TemporaryDirectory(prefix="keygate-test-") as tmp:
            env = dict(os.environ, TMPDIR=tmp)
            proc = subprocess.run(
                [sys.executable, str(suite)],
                cwd=ROOT, env=env, capture_output=True, text=True,
                timeout=300,
            )
        secs = time.time() - start
        if proc.returncode == 0:
            print(f"PASS {suite.name} ({secs:.1f}s)")
        else:
            failed.append(suite.name)
            print(f"FAIL {suite.name} ({secs:.1f}s) rc={proc.returncode}")
            tail = (proc.stdout + proc.stderr).strip().splitlines()[-15:]
            for line in tail:
                print(f"  {line}")
    print(f"{len(suites) - len(failed)}/{len(suites)} suites pass")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
