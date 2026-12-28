"""Accessibility/mobile: status never symbol-only for readers who
cannot see symbols, ascii terminals never crash, human lines wrap to
phone width without splitting copyable words, machine output intact."""
import os, subprocess, sys, tempfile, threading
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["EXPECTED_SECRET"] = "real-secret-xyz"
import upstream_echo
from http.server import ThreadingHTTPServer
from keygate import Keygate, make_server

tmp = tempfile.mkdtemp(prefix="kg-a11y-")
up = ThreadingHTTPServer(("127.0.0.1", 18201), upstream_echo.H)
threading.Thread(target=up.serve_forever, daemon=True).start()
kg = Keygate({"upstream": "http://127.0.0.1:18201",
              "allow": [{"method": "GET", "prefix": "/v1/"}]},
             "real-secret-xyz", audit_path=os.path.join(tmp, "audit.jsonl"))
srv = make_server(kg, "127.0.0.1", 18202)
threading.Thread(target=srv.serve_forever, daemon=True).start()
env = {**os.environ, "KEYGATE_URL": "http://127.0.0.1:18202",
       "KEYGATE_TOKEN_FILE": os.path.join(tmp, "token")}
CLI = [sys.executable, os.path.join(os.path.dirname(__file__), "..",
                                   "src", "keygate_cli.py")]
def run(*a, **kw):
    return subprocess.run(CLI + list(a), env={**env, **kw},
                          capture_output=True, text=True)

# ascii terminal: --help and doctor used to crash / backslash-escape
r = run("--help", PYTHONIOENCODING="ascii")
assert r.returncode == 0 and "Traceback" not in r.stderr, (r.returncode, r.stderr)
assert "dummy keys in" in r.stdout and "\\u" not in r.stdout, r.stdout
r = run("doctor", PYTHONIOENCODING="ascii")
assert "Traceback" not in r.stderr and "\\u" not in r.stdout + r.stderr, (r.stdout, r.stderr)
assert "FAIL:" in r.stdout, r.stdout  # no token yet, said in words

# plain mode: OK:/FAIL: words, no symbols needed to read status
r = run("register", KEYGATE_PLAIN="1")
assert r.returncode == 0 and r.stdout.startswith("OK: dummy token"), r.stdout
r = run("doctor", KEYGATE_PLAIN="1")
assert "OK: gateway reachable" in r.stdout and "✓" not in r.stdout, r.stdout
assert "OK: limits:" in r.stdout, r.stdout

# phone width: every human line fits 40 cols, URL/id words unsplit
r = run("doctor", "--verbose", KEYGATE_PLAIN="1", KEYGATE_WIDTH="40")
lines = [l for l in r.stdout.splitlines() if l.strip()]
assert lines and all(len(l) <= 40 for l in lines), lines
assert "http://127.0.0.1:18202" in r.stdout.replace("\n  ", " ") or \
       "http://127.0.0.1:18202" in r.stdout, r.stdout
# default piped output unchanged: symbols, unwrapped (scripts stable)
r = run("doctor")
assert "✓ limits:" in r.stdout, r.stdout
# machine output never wrapped/reworded even in plain+width mode
r = run("env", KEYGATE_PLAIN="1", KEYGATE_WIDTH="40")
assert r.returncode == 0 and r.stdout.startswith("export KEYGATE_URL=http://"), r.stdout
assert "export KEYGATE_TOKEN=dmy_" in r.stdout and "OK:" not in r.stdout, r.stdout
# bad width value is ignored, not a crash
r = run("--version", KEYGATE_WIDTH="wide")
assert r.returncode == 0 and r.stdout.startswith("keygate "), (r.stdout, r.stderr)
print("ACCESSIBILITY TESTS PASS")
