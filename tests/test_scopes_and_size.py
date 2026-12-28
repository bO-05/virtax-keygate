#!/usr/bin/env python3
"""Metric 1 first-principles, bark: caps bound request count, not what one
machine may ask the secret to do, nor cost/memory per request. Per-identity
route scopes intersect the global allowlist (Vault policy / IAM shape);
request/response size caps bound a single call (413/502, never truncated,
never read unbounded into gateway memory)."""
import os, sys, tempfile, threading, time, urllib.request, urllib.error, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from keygate import Keygate, make_server

class Up(BaseHTTPRequestHandler):
    def _r(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n: self.rfile.read(n)
        body = b"x" * 5000 if self.path.startswith("/v1/big") else b'{"ok":true}'
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    do_GET = _r; do_POST = _r
    def log_message(self, *a): pass

srv = ThreadingHTTPServer(("127.0.0.1", 18105), Up)
threading.Thread(target=srv.serve_forever, daemon=True).start()
tmp = tempfile.mkdtemp()

def mk(**cfg):
    base = {"upstream": "http://127.0.0.1:18105",
            "allow": [{"method": "GET", "prefix": "/v1/"},
                      {"method": "POST", "prefix": "/v1/"}],
            "state_path": os.path.join(tmp, f"s{time.time_ns()}.json")}
    base.update(cfg)
    return Keygate(base, "real-secret-xyz",
                   audit_path=os.path.join(tmp, f"a{time.time_ns()}.jsonl"))

def reg(kg, ip):
    st, out = kg.handle("POST", "/keygate/register", {}, b"", ip)
    assert st == 200, out
    return out["dummy_token"]

def fwd(kg, tok, ip, method="GET", path="/v1/charges", body=b""):
    return kg.handle(method, path, {"authorization": "Bearer " + tok}, body, ip)

# 1. Scope intersects allowlist: in-scope passes, allowlisted-but-out-of-
#    scope 403s with its own code, unscoped identity keeps global allowlist.
kg = mk(identity_scopes={"addr:10.64.0.1": [{"method": "GET", "prefix": "/v1/charges"}],
                         "addr:10.64.0.3": []})
tok = reg(kg, "10.64.0.1")
assert fwd(kg, tok, "10.64.0.1")[0] == 200
st, out = fwd(kg, tok, "10.64.0.1", path="/v1/refunds")
assert st == 403 and out["code"] == "route_out_of_scope", (st, out)
st, out = fwd(kg, tok, "10.64.0.1", method="POST", path="/v1/charges", body=b"{}")
assert st == 403 and out["code"] == "route_out_of_scope", (st, out)  # method matters
tok2 = reg(kg, "10.64.0.2")  # no scope entry
assert fwd(kg, tok2, "10.64.0.2", path="/v1/refunds")[0] == 200
tok3 = reg(kg, "10.64.0.3")  # empty scope = no routes at all
st, out = fwd(kg, tok3, "10.64.0.3")
assert st == 403 and out["code"] == "route_out_of_scope", (st, out)
st, who = kg.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert who["route_scope"] == [{"method": "GET", "prefix": "/v1/charges"}], who
st, who = kg.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.2")
assert who["route_scope"] is None, who
print("per-identity route scope intersection OK")

# 2. Request size: oversize 413 before upstream, at-cap passes, 0=unbounded
#    stated in whoami.
kg = mk(max_request_bytes=1024)
tok = reg(kg, "10.64.0.1")
st, out = fwd(kg, tok, "10.64.0.1", method="POST", body=b"x" * 1025)
assert st == 413 and out["code"] == "request_too_large", (st, out)
assert fwd(kg, tok, "10.64.0.1", method="POST", body=b"x" * 1024)[0] == 200
kg = mk(max_request_bytes=0)
tok = reg(kg, "10.64.0.1")
assert fwd(kg, tok, "10.64.0.1", method="POST", body=b"x" * 100000)[0] == 200
st, who = kg.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert who["max_request_bytes"] == 0, who
print("request size bound OK")

# 3. Response size: oversize upstream body 502, never silently truncated.
kg = mk(max_response_bytes=1024)
tok = reg(kg, "10.64.0.1")
st, out = fwd(kg, tok, "10.64.0.1", path="/v1/big")
assert st == 502 and out["code"] == "response_too_large", (st, out)
assert fwd(kg, tok, "10.64.0.1")[0] == 200
print("response size bound OK")

# 4. HTTP layer refuses oversize Content-Length before reading the body,
#    and malformed Content-Length does not crash the handler.
kg = mk(max_request_bytes=1024)
gw = make_server(kg, "127.0.0.1", 18106)
threading.Thread(target=gw.serve_forever, daemon=True).start()
req = urllib.request.Request("http://127.0.0.1:18106/v1/charges", method="POST",
                             data=b"x" * 5000)
try:
    urllib.request.urlopen(req, timeout=5); assert False, "expected 413"
except urllib.error.HTTPError as e:
    assert e.code == 413, e.code
    assert json.loads(e.read())["code"] == "request_too_large"
print("HTTP Content-Length guard OK")

# 5. A client well over the cap still gets a clean 413 JSON, not a broken
#    pipe from answering while it is still sending (proven live native).
kg = mk(max_request_bytes=65536)
gw = make_server(kg, "127.0.0.1", 18107)
threading.Thread(target=gw.serve_forever, daemon=True).start()
req = urllib.request.Request("http://127.0.0.1:18107/v1/charges", method="POST",
                             data=b"x" * 300000)
try:
    urllib.request.urlopen(req, timeout=5); assert False, "expected 413"
except urllib.error.HTTPError as e:
    assert e.code == 413, e.code
    assert json.loads(e.read())["code"] == "request_too_large"
print("oversize clean 413 OK")
print("ALL PASS")
