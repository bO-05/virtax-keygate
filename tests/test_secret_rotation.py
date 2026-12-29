"""Upstream secret rotation without restart (atomic queue).

Incumbents (Vault/Doppler/Infisical) rotate the real key centrally;
machines pick it up on next fetch -- and a fork copies whatever was
fetched. Keygate machines never hold the real key, so rotation should
be even cleaner: operator swaps the secret at the gateway, every
machine's dummy keeps working untouched, the next forwarded call
carries the NEW key, and the old key is never injected again. An
upstream echoing the OLD key back must still be blocked (retired
secrets stay in the leak scan). A machine dummy must never rotate.
Honest limit: the rotated value lives in gateway memory; a restart
reverts to the secret-store value, so the operator must update the
store too -- the CLI and README say so plainly.
"""
import json, os, sys, threading, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
os.environ["KEYGATE_OPERATOR_TOKEN"] = "op-token-for-tests-0123456789"
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from keygate import Keygate

SEEN = {}
class Upstream(BaseHTTPRequestHandler):
    def _go(self):
        SEEN["auth"] = self.headers.get("Authorization", "")
        if self.path == "/v1/echo-old":
            body = b'{"echo":"old-real-secret-aaa"}'
        elif self.path == "/v1/echo-new":
            body = b'{"echo":"new-real-secret-bbb"}'
        else:
            body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    do_GET = _go
    def log_message(self, *a): pass

up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
threading.Thread(target=up.serve_forever, daemon=True).start()
d = tempfile.mkdtemp(prefix="kg-rotate-")
cfg = {"upstream": f"http://127.0.0.1:{up.server_address[1]}",
       "allow": [{"method": "GET", "prefix": "/v1/"}],
       "state_path": os.path.join(d, "state.json")}
kg = Keygate(cfg, "old-real-secret-aaa",
             audit_path=os.path.join(d, "audit.jsonl"))
OP = {"authorization": "Bearer op-token-for-tests-0123456789"}

st, a = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 200, a
DUMMY = {"authorization": "Bearer " + a["dummy_token"]}
st, out = kg.handle("GET", "/v1/charges", DUMMY, b"", "10.64.0.1")
assert st == 200 and SEEN["auth"] == "Bearer old-real-secret-aaa", (st, SEEN)

# A machine cannot rotate: dummy / no token / wrong token all refused,
# and the old secret keeps being injected.
for hdrs in ({}, DUMMY, {"authorization": "Bearer wrong-token-0123456789"}):
    st, out = kg.handle("POST", "/keygate/operator/rotate-secret", hdrs,
                        json.dumps({"secret": "attacker-secret-ccc"}).encode(),
                        "10.64.0.1")
    assert st == 403 and out["code"] == "operator_unauthorized", (st, out)
st, out = kg.handle("GET", "/v1/charges", DUMMY, b"", "10.64.0.1")
assert SEEN["auth"] == "Bearer old-real-secret-aaa", SEEN

# Bad shapes are structured 400s, never a half-rotation.
for body in (b"", b"not json", b"{}", b'{"secret": 3}',
             b'{"secret": "short"}',
             b'{"secret": "old-real-secret-aaa"}',
             b'{"secret": "new-real-secret-bbb", "upstream": "nope"}'):
    st, out = kg.handle("POST", "/keygate/operator/rotate-secret", OP,
                        body, "10.64.0.9")
    assert st == 400 and out["code"] == "invalid_operator_request", (body, st, out)

# Operator rotates: same dummy, next call carries the NEW key, and the
# reply names only a fingerprint, never the secret.
st, out = kg.handle("POST", "/keygate/operator/rotate-secret", OP,
                    json.dumps({"secret": "new-real-secret-bbb"}).encode(),
                    "10.64.0.9")
assert st == 200 and out["rotated"] is True, out
assert "new-real-secret-bbb" not in json.dumps(out), out
assert out.get("fingerprint"), out
st, out = kg.handle("GET", "/keygate/check", DUMMY, b"", "10.64.0.1")
assert out["valid"] is True, out  # dummy untouched by rotation
st, out = kg.handle("GET", "/v1/charges", DUMMY, b"", "10.64.0.1")
assert st == 200 and SEEN["auth"] == "Bearer new-real-secret-bbb", (st, SEEN)

# Echo of EITHER key is blocked: retired secrets stay in the leak scan.
for path in ("/v1/echo-old", "/v1/echo-new"):
    st, out = kg.handle("GET", path, DUMMY, b"", "10.64.0.1")
    assert st == 502 and out["code"] == "secret_in_response", (path, st, out)
    assert "real-secret" not in json.dumps(out), out

# Audit: rotation recorded with fingerprints only, no secret material.
raw = open(os.path.join(d, "audit.jsonl")).read()
assert "operator_rotate_secret" in raw, raw[-500:]
for leak in ("old-real-secret-aaa", "new-real-secret-bbb",
             "op-token-for-tests"):
    assert leak not in raw, leak
state = open(os.path.join(d, "state.json")).read()
assert "new-real-secret-bbb" not in state

# Operator page timeline tells it plainly, no secret material.
import operator_page
records = [json.loads(line) for line in
           open(os.path.join(d, "audit.jsonl"))]
html = operator_page.render(records, chain_ok=True,
                            chain_records=len(records))
assert "SECRET ROTATED BY OPERATOR" in html, html[-2000:]
assert "real-secret" not in html

# Multi-upstream: rotate one by name, the other keeps its own secret.
os.environ["KG_ROT_A"] = "multi-secret-aaa1"
os.environ["KG_ROT_B"] = "multi-secret-bbb1"
cfg2 = {"upstreams": [
    {"name": "openai", "upstream": f"http://127.0.0.1:{up.server_address[1]}",
     "secret_env": "KG_ROT_A",
     "allow": [{"method": "GET", "prefix": "/v1/"}]},
    {"name": "anthropic", "upstream": f"http://127.0.0.1:{up.server_address[1]}",
     "secret_env": "KG_ROT_B",
     "allow": [{"method": "GET", "prefix": "/v1/"}]}],
    "state_path": os.path.join(d, "state2.json")}
kg2 = Keygate(cfg2, "", audit_path=os.path.join(d, "audit2.jsonl"))
st, a2 = kg2.handle("POST", "/keygate/register", {}, b"", "10.64.0.2")
D2 = {"authorization": "Bearer " + a2["dummy_token"]}
# Multi mode refuses an unnamed rotation (which secret?).
st, out = kg2.handle("POST", "/keygate/operator/rotate-secret", OP,
                     json.dumps({"secret": "multi-secret-aaa2"}).encode(),
                     "10.64.0.9")
assert st == 400 and out["code"] == "invalid_operator_request", (st, out)
st, out = kg2.handle("POST", "/keygate/operator/rotate-secret", OP,
                     json.dumps({"upstream": "openai",
                                 "secret": "multi-secret-aaa2"}).encode(),
                     "10.64.0.9")
assert st == 200 and out["upstream"] == "openai", out
st, out = kg2.handle("GET", "/openai/v1/charges", D2, b"", "10.64.0.2")
assert SEEN["auth"] == "Bearer multi-secret-aaa2", SEEN
st, out = kg2.handle("GET", "/anthropic/v1/charges", D2, b"", "10.64.0.2")
assert SEEN["auth"] == "Bearer multi-secret-bbb1", SEEN

# The operator token is the kill switch, never an upstream secret:
# pointing secret_env at it (env-name confusion when adding a second
# upstream) would inject it to the provider on every call. Refuse to
# start, and refuse a rotation onto it, secret unchanged.
os.environ["KG_ROT_OP"] = "op-token-for-tests-0123456789"
for bad_cfg, bad_secret in (
        ({"upstreams": [{"name": "mistral",
                         "upstream": "https://api.mistral.ai",
                         "secret_env": "KG_ROT_OP",
                         "allow": [{"method": "POST",
                                    "prefix": "/v1/chat/completions"}]}],
          "state_path": os.path.join(d, "state3.json")}, ""),
        (dict(cfg, state_path=os.path.join(d, "state4.json")),
         "op-token-for-tests-0123456789")):
    try:
        Keygate(bad_cfg, bad_secret,
                audit_path=os.path.join(d, "audit-bad.jsonl"))
        raise AssertionError("operator token accepted as upstream secret")
    except ValueError as e:
        assert "operator token" in str(e), e
st, out = kg2.handle("POST", "/keygate/operator/rotate-secret", OP,
                     json.dumps({"upstream": "openai",
                                 "secret": "op-token-for-tests-0123456789"}).encode(),
                     "10.64.0.9")
assert st == 400, (st, out)
st, out = kg2.handle("GET", "/openai/v1/charges", D2, b"", "10.64.0.2")
assert SEEN["auth"] == "Bearer multi-secret-aaa2", SEEN

print("test_secret_rotation: ALL PASS")
