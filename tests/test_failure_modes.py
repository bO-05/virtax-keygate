"""Failure modes (metric 23): upstream down vs slow are different failures.

Before: urlopen timeout was hardcoded 10s (a slow-but-valid LLM call died
at 10s) and every upstream exception was labelled upstream_unreachable,
so a timeout told the operator to check a service that was up. No suite
covered upstream down/slow at all.
Now: upstream_timeout_seconds config (default 60, env
KEYGATE_UPSTREAM_TIMEOUT_SECONDS), timeout -> 504 upstream_timeout,
refused/down -> 502 upstream_unreachable, both audited with latency,
neither leaks the secret, invalid timeout refuses to start.
"""
import json, os, sys, tempfile, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from keygate import Keygate

SECRET = "real-secret-xyz"
TMP = tempfile.mkdtemp(prefix="kg-fail-")

class Slow(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        time.sleep(1.0)
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try: self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError): pass

slow = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
threading.Thread(target=slow.serve_forever, daemon=True).start()
SLOW = f"http://127.0.0.1:{slow.server_address[1]}"

def mk(upstream, **kw):
    cfg = {"upstream": upstream,
           "allow": [{"method": "GET", "prefix": "/v1/"}],
           "state_path": os.path.join(TMP, f"s{time.time_ns()}.json"), **kw}
    kg = Keygate(cfg, SECRET, audit_path=os.path.join(TMP, f"a{time.time_ns()}.jsonl"))
    st, out = kg.handle("POST", "/keygate/register", {}, b"{}", "127.0.0.1")
    assert st == 200, out
    return kg, out["dummy_token"]

def call(kg, tok, path="/v1/charges"):
    return kg.handle("GET", path, {"authorization": "Bearer " + tok},
                     b"", "127.0.0.1")

# 1. Slow upstream + short configured timeout: 504 upstream_timeout, fast,
#    plain hint, no secret, audited as upstream_error with the code.
kg, tok = mk(SLOW, upstream_timeout_seconds=0.2)
t0 = time.time(); st, out = call(kg, tok); dt = time.time() - t0
assert st == 504 and out["code"] == "upstream_timeout", (st, out)
assert dt < 0.9, dt
assert SECRET not in json.dumps(out) and "KEYGATE_UPSTREAM_TIMEOUT_SECONDS" in out["hint"], out
recs = [json.loads(l) for l in open(kg.audit_path)]
err = [r for r in recs if r.get("event") == "upstream_error"]
assert err and err[-1].get("code") == "upstream_timeout" and "latency_ms" in err[-1], recs
print("slow upstream -> 504 upstream_timeout, audited OK")

# 2. Same slow upstream, generous timeout: succeeds (timeout is config,
#    not a hardcoded wall).
kg, tok = mk(SLOW, upstream_timeout_seconds=5)
st, out = call(kg, tok)
assert st == 200 and json.loads(out)["ok"] is True, (st, out)
print("slow-but-valid upstream succeeds under configured timeout OK")

# 3. Upstream down (nothing listening): 502 upstream_unreachable, distinct
#    from timeout, audited.
kg, tok = mk("http://127.0.0.1:9", upstream_timeout_seconds=2)
st, out = call(kg, tok)
assert st == 502 and out["code"] == "upstream_unreachable", (st, out)
recs = [json.loads(l) for l in open(kg.audit_path)]
err = [r for r in recs if r.get("event") == "upstream_error"]
assert err and err[-1].get("code") == "upstream_unreachable", recs
print("down upstream -> 502 upstream_unreachable OK")

# 4. Default is stated, not silent: whoami reports it; invalid refuses.
kg, tok = mk(SLOW)
st, out = kg.handle("GET", "/keygate/whoami", {}, b"", "127.0.0.1")
assert out.get("upstream_timeout_seconds") == 60, out
for bad in (0, -1, "soon"):
    try:
        mk(SLOW, upstream_timeout_seconds=bad); assert False, bad
    except ValueError:
        pass
print("default 60s stated in whoami; invalid timeout refuses OK")

# 5. Upstream error status, then body stalls: reading the error body
#    times out too -- must be 504, not a crashed handler / dropped conn.
class StallError(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(500)
        self.send_header("Content-Length", "100")
        self.end_headers()
        try:
            self.wfile.write(b"partial"); self.wfile.flush(); time.sleep(1.0)
        except (BrokenPipeError, ConnectionResetError): pass
stall = ThreadingHTTPServer(("127.0.0.1", 0), StallError)
threading.Thread(target=stall.serve_forever, daemon=True).start()
kg, tok = mk(f"http://127.0.0.1:{stall.server_address[1]}",
             upstream_timeout_seconds=0.2)
st, out = call(kg, tok)
assert st == 504 and out["code"] == "upstream_timeout", (st, out)
stall.shutdown()
print("stalled error body -> 504 upstream_timeout OK")


# 6. Demo echo slow route: /v1/slow delays (env-tunable, default 3s) so
#    the live down-vs-slow proof can force a 504 with a 1s gateway
#    timeout; normal routes stay fast.
import urllib.request as _u, urllib.error as _ue
def _get(u):
    try: _u.urlopen(u, timeout=5).read()
    except _ue.HTTPError: pass  # 401 without secret; timing is the point
os.environ["ECHO_SLOW_SECONDS"] = "0.4"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import upstream_echo
_echo = ThreadingHTTPServer(("127.0.0.1", 0), upstream_echo.H)
threading.Thread(target=_echo.serve_forever, daemon=True).start()
_base = f"http://127.0.0.1:{_echo.server_address[1]}"
_t0 = time.time(); _get(_base + "/v1/slow"); _dt = time.time() - _t0
assert _dt >= 0.4, _dt
_t0 = time.time(); _get(_base + "/v1/charges"); _dt = time.time() - _t0
assert _dt < 0.4, _dt
_echo.shutdown(); del os.environ["ECHO_SLOW_SECONDS"]
print("echo /v1/slow delays, normal route fast OK")

# 7. Demo echo stall route: /v1/stall sends error headers + partial
#    body then stalls (env-tunable), so the live proof can force the
#    stalled-error-body 504 through the real echo, not a synthetic stub.
os.environ["ECHO_STALL_SECONDS"] = "1.0"
_echo2 = ThreadingHTTPServer(("127.0.0.1", 0), upstream_echo.H)
threading.Thread(target=_echo2.serve_forever, daemon=True).start()
kg, tok = mk(f"http://127.0.0.1:{_echo2.server_address[1]}",
             upstream_timeout_seconds=0.2)
st, out = call(kg, tok, "/v1/stall")
assert st == 504 and out["code"] == "upstream_timeout", (st, out)
_echo2.shutdown(); del os.environ["ECHO_STALL_SECONDS"]
print("echo /v1/stall via gateway -> 504 upstream_timeout OK")

# 8. State-save failure (live 2026-12-29: host-service state dir owned
#    by root, gateway user could not create the tmp state file):
#    register dropped the connection with a handler traceback instead
#    of a structured error. Now: 500 gateway_internal_error, plain
#    hint naming state/audit writability, audited, no secret.
import urllib.request as _ur2, urllib.error as _ue2
from keygate import make_server as _ms
_ro = os.path.join(TMP, "ro-state"); os.makedirs(_ro); os.chmod(_ro, 0o555)
try:
    _kg = Keygate({"upstream": SLOW,
                   "allow": [{"method": "GET", "prefix": "/v1/"}],
                   "state_path": os.path.join(_ro, "state.json")},
                  SECRET, audit_path=os.path.join(TMP, f"a{time.time_ns()}.jsonl"))
    def _boom():
        raise PermissionError(13, "Permission denied", _kg.state_path + ".tmp")
    _kg._save_state = _boom  # root ignores chmod; live dir was root-owned
    _srv = _ms(_kg, "127.0.0.1", 0)
    threading.Thread(target=_srv.serve_forever, daemon=True).start()
    _req = _ur2.Request(f"http://127.0.0.1:{_srv.server_address[1]}/keygate/register",
                        data=b"{}", method="POST")
    try:
        _ur2.urlopen(_req, timeout=5); raise AssertionError("register should 500")
    except _ue2.HTTPError as _e:
        _out = json.loads(_e.read())
        assert _e.code == 500 and _out["code"] == "gateway_internal_error", (_e.code, _out)
        assert "state" in _out["hint"] and SECRET not in json.dumps(_out), _out
        assert _e.headers.get("X-Keygate-Request-Id") == _out["request_id"], _out
    _srv.shutdown()
    _recs = [json.loads(l) for l in open(_kg.audit_path)]
    assert any(r.get("event") == "gateway_error" for r in _recs), _recs
    print("state-save failure -> 500 gateway_internal_error, audited OK")
finally:
    os.chmod(_ro, 0o755)

slow.shutdown()
print("ALL PASS test_failure_modes")
