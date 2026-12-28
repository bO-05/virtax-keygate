"""Metrics export (atomic queue): Prometheus text, operator only.

Vault/Doppler/Infisical expose telemetry an operator can scrape and
alert on (denials spiking, budget burning, audit writes failing).
Keygate's audit JSONL + operator page are for eyes; a scraper needs
numbers. GET /keygate/operator/metrics returns Prometheus text --
but only to the host operator token: a machine dummy must not learn
fleet-wide denial/spend numbers, and no label may carry an identity,
dummy, or secret (cardinality + leak guard). Counters are since
gateway start (Prometheus convention; restart resets them, stated).
"""
import json, os, sys, threading, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
os.environ["KEYGATE_OPERATOR_TOKEN"] = "op-token-for-tests-0123456789"
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from keygate import Keygate

class Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
threading.Thread(target=up.serve_forever, daemon=True).start()
d = tempfile.mkdtemp(prefix="kg-metrics-")
cfg = {"upstream": f"http://127.0.0.1:{up.server_address[1]}",
       "allow": [{"method": "GET", "prefix": "/v1/"}],
       "cost_per_call_usd": 0.01, "budget_usd_total": 5.0,
       "state_path": os.path.join(d, "state.json")}
kg = Keygate(cfg, "metrics-real-secret-aaa",
             audit_path=os.path.join(d, "audit.jsonl"))
OP = {"authorization": "Bearer op-token-for-tests-0123456789"}

st, a = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 200, a
DUMMY = {"authorization": "Bearer " + a["dummy_token"]}
for _ in range(2):
    st, out = kg.handle("GET", "/v1/charges", DUMMY, b"", "10.64.0.1")
    assert st == 200, out
st, out = kg.handle("GET", "/admin/keys", DUMMY, b"", "10.64.0.1")
assert st == 403, out

# A machine (or nobody, or a wrong token) gets no fleet numbers.
for hdrs in ({}, DUMMY, {"authorization": "Bearer wrong-token-0123456"}):
    st, out = kg.handle("GET", "/keygate/operator/metrics", hdrs, b"",
                        "10.64.0.1")
    assert st == 403 and out["code"] == "operator_unauthorized", (st, out)

# Wrong method names the right one, like every other route.
st, out = kg.handle("POST", "/keygate/operator/metrics", OP, b"", "10.64.0.9")
assert st == 405 and out["code"] == "method_not_allowed", (st, out)

st, body = kg.handle("GET", "/keygate/operator/metrics", OP, b"", "10.64.0.9")
assert st == 200, (st, body)
assert isinstance(body, bytes), type(body)
text = body.decode()
assert kg._resp.headers.get("Content-Type", "").startswith("text/plain"), \
    kg._resp.headers
for want in ("keygate_up 1",
             'keygate_audit_events_total{event="allow"} 2',
             'keygate_audit_events_total{event="register"} 1',
             'keygate_denials_total{reason="route_not_allowlisted"} 1',
             "keygate_identities_registered 1",
             "keygate_revoked_identities 0",
             "keygate_spend_usd_total 0.02",
             "keygate_budget_usd_total 5",
             "keygate_audit_write_failures 0",
             "# TYPE keygate_audit_events_total counter",
             "# TYPE keygate_spend_usd_total gauge"):
    assert want in text, (want, text)
# No identity / dummy / secret / operator material in any label or value.
for leak in ("metrics-real-secret", a["dummy_token"], "op-token-for-tests",
             "10.64.0.1", "addr:"):
    assert leak not in text, leak

# Operator CLI prints the same scrape from the host.
import operator_revoke
seen = {}
class FakeResp:
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def read(self): return body
def fake_urlopen(req, timeout=0):
    seen["url"] = req.full_url
    seen["method"] = req.get_method()
    seen["auth"] = req.headers.get("Authorization")
    return FakeResp()
operator_revoke.urllib.request.urlopen = fake_urlopen
import io, contextlib
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    rc = operator_revoke.main(["metrics"])
assert rc == 0, rc
assert seen["url"].endswith("/keygate/operator/metrics"), seen
assert seen["method"] == "GET", seen
assert "keygate_up 1" in buf.getvalue(), buf.getvalue()

# Latency histogram: operator can alert on p95, not only counts.
# Direct records pin bucket boundaries (Prometheus le is inclusive);
# handled requests above must already be counted by kind. Deltas, not
# absolutes, for small buckets: handled-request timing is not fixed.
import re as _re
def _bucket(text, kind, le):
    m = _re.search(r'keygate_request_duration_seconds_bucket\{kind="%s",le="%s"\} (\d+)'
                   % (kind, _re.escape(le)), text)
    assert m, (kind, le, text)
    return int(m.group(1))
def _count(text, kind):
    m = _re.search(r'keygate_request_duration_seconds_count\{kind="%s"\} (\d+)' % kind, text)
    assert m, text
    return int(m.group(1))
before = text
assert "# TYPE keygate_request_duration_seconds histogram" in before
# 3 forward handled (2 allow + 1 deny), 5 keygate (register + 3 denied
# scrapes + 1 wrong-method); the successful scrape counted neither.
assert _count(before, "forward") == 3, before
assert _count(before, "keygate") == 5, before
kg._record_latency("forward", 0.003)
kg._record_latency("forward", 0.2)
kg._record_latency("forward", 30.0)
st, body = kg.handle("GET", "/keygate/operator/metrics", OP, b"", "10.64.0.9")
assert st == 200, (st, body)
text = body.decode()
assert _bucket(text, "forward", "0.001") == _bucket(before, "forward", "0.001")
assert _bucket(text, "forward", "0.005") == _bucket(before, "forward", "0.005") + 1
assert _bucket(text, "forward", "0.1") == _bucket(before, "forward", "0.1") + 1
assert _bucket(text, "forward", "0.25") == _bucket(before, "forward", "0.25") + 2
assert _bucket(text, "forward", "10") == _bucket(before, "forward", "10") + 2
assert _bucket(text, "forward", "+Inf") == 6
assert _count(text, "forward") == 6 and _count(text, "keygate") == 5
m = _re.search(r'keygate_request_duration_seconds_sum\{kind="forward"\} ([0-9.]+)', text)
mb = _re.search(r'keygate_request_duration_seconds_sum\{kind="forward"\} ([0-9.]+)', before)
assert m and mb and abs(float(m.group(1)) - float(mb.group(1)) - 30.203) < 0.001, text
# A scrape does not count itself: second scrape, same keygate count.
st, body2 = kg.handle("GET", "/keygate/operator/metrics", OP, b"", "10.64.0.9")
assert _count(body2.decode(), "keygate") == 5, body2
# Buckets are cumulative and monotone.
vals = [int(v) for v in _re.findall(
    r'keygate_request_duration_seconds_bucket\{kind="forward",le="[^"]+"\} (\d+)', text)]
assert vals == sorted(vals) and vals[-1] == 6, vals

print("test_metrics OK")
