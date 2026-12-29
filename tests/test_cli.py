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
r = run("revoke"); assert r.returncode == 0, (r.stdout, r.stderr)
# usability: version, typo suggestion, missing command is plain 127 not a traceback
r = run("--version"); assert r.returncode == 0 and r.stdout.startswith("keygate "), r.stdout
r = run("doctro"); assert r.returncode == 2 and "did you mean `keygate doctor`" in r.stderr, r.stderr
r = run("run", "--", "keygate-no-such-command-xyz")
assert r.returncode == 127 and "command not found" in r.stderr and "Traceback" not in r.stderr, (r.returncode, r.stderr)
# install.sh: dry-run names destination, real install into a temp prefix runs
root = os.path.join(os.path.dirname(__file__), "..")
r = subprocess.run(["sh", os.path.join(root, "scripts", "install.sh"), "--dry-run", "/tmp/kg-prefix"],
                   capture_output=True, text=True)
assert r.returncode == 0 and "/tmp/kg-prefix/bin/keygate" in r.stdout, r.stdout
r = subprocess.run(["sh", os.path.join(root, "scripts", "install.sh"), "/tmp/kg-prefix"],
                   capture_output=True, text=True)
assert r.returncode == 0 and os.access("/tmp/kg-prefix/bin/keygate", os.X_OK), (r.stdout, r.stderr)
r = subprocess.run(["/tmp/kg-prefix/bin/keygate", "--version"], capture_output=True, text=True)
assert r.returncode == 0 and r.stdout.startswith("keygate "), r.stdout
# install.sh also installs the provider-proof harness: the documented
# in-machine live command must exist where it is run, not only in a checkout
assert os.access("/tmp/kg-prefix/bin/keygate-provider-proof", os.X_OK), "provider proof not installed"
r = subprocess.run(["/tmp/kg-prefix/bin/keygate-provider-proof", "--help"], capture_output=True, text=True)
assert r.returncode == 0 and "--live" in r.stdout, (r.stdout, r.stderr)
# doctor --wait: boot race (no token yet / gateway down) waits, then reports;
# permanent problems and bad flags fail fast
import time as _time
try: os.unlink("/tmp/kg-cli-token")
except FileNotFoundError: pass
t0 = _time.time(); r = run("doctor", "--wait=2")
assert r.returncode == 1 and _time.time() - t0 >= 2 and "waiting" in r.stderr and "no saved dummy token" in r.stdout, (r.stdout, r.stderr)
r = subprocess.run(CLI + ["doctor", "--wait=2"], env={**env, "KEYGATE_URL": "http://127.0.0.1:9"},
                   capture_output=True, text=True)
assert r.returncode == 1 and "cannot reach gateway" in r.stderr, (r.stdout, r.stderr)
r = run("doctor", "--wait=soon"); assert r.returncode == 2 and "whole seconds" in r.stderr, r.stderr
r = run("doctor", "--bogus"); assert r.returncode == 2 and "unknown doctor flag" in r.stderr, r.stderr
# token back: --wait succeeds without burning the whole budget
r = run("register"); assert r.returncode == 0, (r.stdout, r.stderr)
t0 = _time.time(); r = run("doctor", "--wait=10")
assert "dummy token" in r.stdout and "valid" in r.stdout and _time.time() - t0 < 5, (r.stdout, r.stderr)
# cognitive load: help leads with 2 everyday commands, doctor default is
# one limits line (<=5 lines total), --verbose expands the bounds
r = run("--help")
assert r.returncode == 0 and "Everyday (2 commands)" in r.stdout and "Rarely:" in r.stdout, r.stdout
assert len(r.stdout.strip().splitlines()) <= 20, r.stdout
r = run("doctor")
assert "✓ limits:" in r.stdout and "size bounds" not in r.stdout, r.stdout
assert len([l for l in r.stdout.strip().splitlines() if l]) <= 5, r.stdout
r = run("doctor", "--verbose")
assert "registration open but bounded" in r.stdout and "size bounds" in r.stdout, r.stdout
r = run("doctor", "--wait=1", "--verbose")
assert "size bounds" in r.stdout, (r.stdout, r.stderr)
# doctor --wait fails FAST on permanent problems (fresh-host live finding
# 2026-12-28: hung >3min): deny-all not-enrolled and a parent-bound dummy
# will not fix themselves by waiting, so no waiting loop, hint shown now
kg2 = Keygate({"upstream": "http://127.0.0.1:18101", "allowed_identities": [],
               "allow": [{"method": "GET", "prefix": "/v1/"}]},
              "real-secret-xyz", audit_path="/tmp/kg-cli-audit2.jsonl")
srv2 = make_server(kg2, "127.0.0.1", 18103)
threading.Thread(target=srv2.serve_forever, daemon=True).start()
try: os.unlink("/tmp/kg-cli-token")
except FileNotFoundError: pass
t0 = _time.time()
r = subprocess.run(CLI + ["doctor", "--wait=10"],
                   env={**env, "KEYGATE_URL": "http://127.0.0.1:18103"},
                   capture_output=True, text=True)
assert r.returncode == 1 and _time.time() - t0 < 5 and "waiting" not in r.stderr \
    and "NOT on the operator allowlist" in r.stdout, (r.stdout, r.stderr)
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.9.9.9")
open("/tmp/kg-cli-token", "w").write(out["dummy_token"])  # parent-bound dummy
t0 = _time.time(); r = run("doctor", "--wait=10")
assert r.returncode == 1 and _time.time() - t0 < 5 and "waiting" not in r.stderr \
    and "different machine" in r.stdout, (r.stdout, r.stderr)
# SDK base-URL shape (real-user friction, 2026-12-28): the OpenAI SDK
# appends /chat/completions to OPENAI_BASE_URL (its default base ends
# /v1), so a bare gateway base sends POST /chat/completions into a
# /v1/... allowlist and the first real call 403s while doctor is green.
# --base-as NAME=/v1 must append the version path; bad suffixes refuse.
try: os.unlink("/tmp/kg-cli-token")
except FileNotFoundError: pass
r = run("run", "--as", "OPENAI_API_KEY", "--base-as", "OPENAI_BASE_URL=/v1",
        "--", sys.executable, "-c",
        "import os;print(os.environ['OPENAI_BASE_URL'])")
assert r.returncode == 0 and "http://127.0.0.1:18102/v1" in r.stdout, (r.stdout, r.stderr)
r = run("run", "--upstream", "openai", "--base-as", "OPENAI_BASE_URL=/v1/",
        "--", sys.executable, "-c",
        "import os;print(os.environ['OPENAI_BASE_URL'])")
assert r.returncode == 0 and "http://127.0.0.1:18102/openai/v1" in r.stdout, (r.stdout, r.stderr)
for bad in ("OPENAI_BASE_URL=v1", "OPENAI_BASE_URL=/../etc",
            "OPENAI_BASE_URL=https://evil.example", "OPENAI_BASE_URL=/v1?x=1",
            "9BAD=/v1"):
    r = run("run", "--base-as", bad, "--", sys.executable, "-c", "pass")
    assert r.returncode == 2 and "--base-as" in r.stderr, (bad, r.returncode, r.stderr)
print("CLI TESTS PASS")
