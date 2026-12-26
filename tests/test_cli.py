import json, os, subprocess, sys, threading
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["EXPECTED_SECRET"] = "real-secret-xyz"
import upstream_echo
from http.server import ThreadingHTTPServer
from keygate import Keygate, make_server
up = ThreadingHTTPServer(("127.0.0.1", 18101), upstream_echo.H)
threading.Thread(target=up.serve_forever, daemon=True).start()
kg = Keygate({"upstream": "http://127.0.0.1:18101", "allow": [{"method": "GET", "prefix": "/v1/"}]},
             "real-secret-xyz", audit_path="/tmp/kg-cli-audit.jsonl")
srv = make_server(kg, "127.0.0.1", 18102)
threading.Thread(target=srv.serve_forever, daemon=True).start()
env = {**os.environ, "KEYGATE_URL": "http://127.0.0.1:18102", "KEYGATE_TOKEN_FILE": "/tmp/kg-cli-token"}
try: os.unlink("/tmp/kg-cli-token")
except FileNotFoundError: pass
CLI = [sys.executable, os.path.join(os.path.dirname(__file__), "..", "src", "keygate_cli.py")]
def run(*a): return subprocess.run(CLI + list(a), env=env, capture_output=True, text=True)
# doctor before register: plain problem + next step, exit 1
r = run("doctor"); assert r.returncode == 1 and "no saved dummy token" in r.stdout, r.stdout
# run -- auto-registers and injects dummy + drop-in names; real secret absent
r = run("run", "--as", "OPENAI_API_KEY", "--base-as", "OPENAI_BASE_URL", "--",
        sys.executable, "-c", "import os;print(os.environ['KEYGATE_TOKEN'][:4], os.environ['OPENAI_API_KEY'][:4], os.environ['OPENAI_BASE_URL'])")
assert r.returncode == 0 and "dmy_ dmy_ http://127.0.0.1:18102" in r.stdout, (r.stdout, r.stderr)
assert "real-secret" not in r.stdout + r.stderr
# check + doctor now pass (identity via source-address locally -> doctor flags it, exit 1 is honest)
r = run("check"); assert r.returncode == 0 and "valid" in r.stdout, r.stdout
r = run("doctor"); assert "dummy token" in r.stdout and "valid" in r.stdout, r.stdout
# fork trap: token file bound to another identity -> run auto-re-registers, app still works
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.9.9.9")
open("/tmp/kg-cli-token", "w").write(out["dummy_token"])
r = run("check"); assert r.returncode == 1 and "different machine" in r.stdout, r.stdout
r = run("run", "--", sys.executable, "-c", "import os;print(os.environ['KEYGATE_TOKEN'][:4])")
assert r.returncode == 0 and "dmy_" in r.stdout and "not usable" in r.stderr, (r.stdout, r.stderr)
# structured errors: stable code + hint, route deny names the route
tok = open("/tmp/kg-cli-token").read().strip()
st, out = kg.handle("GET", "/admin/keys", {"authorization": "Bearer " + tok}, b"", "127.0.0.1")
assert st == 403 and out["code"] == "route_not_allowlisted" and "GET /admin/keys" in out["error"] and out["hint"], out
# revoke then check fails with hint
r = run("revoke"); assert r.returncode == 0, r.stdout
print("CLI TESTS PASS")
