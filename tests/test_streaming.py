"""Streaming (atomic, judge-visible): SSE answers arrive as they are made.

Before: the gateway read the whole upstream body before returning, so a
streaming LLM answer looked frozen until the last token (and a stream
over the response cap died whole). Now: an upstream text/event-stream
response is passed through chunk by chunk. The hard part is the promise:
the real secret must never enter the machine, even split across chunks,
so the gateway holds back a tail window (longest secret form - 1) and
scans before releasing; a secret or cap breach mid-stream aborts the
stream (headers already sent, so no error status is possible) and is
audited. That truncation is the honest label.
"""
import json, os, sys, tempfile, threading, time, urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from keygate import Keygate, make_server

SECRET = "sk-stream-test-secret-0123456789"
TMP = tempfile.mkdtemp(prefix="kg-stream-")
RELEASE = threading.Event()

class SSE(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        if self.path == "/v1/split-secret":
            self.wfile.write(b"data: hello " + SECRET[:10].encode())
            self.wfile.flush()
            time.sleep(0.05)
            self.wfile.write(SECRET[10:].encode() + b"\n\n")
            self.wfile.flush()
            return
        if self.path == "/v1/big":
            for _ in range(50):
                self.wfile.write(b"data: " + b"x" * 100 + b"\n\n"); self.wfile.flush()
            return
        self.wfile.write(b"data: first-token\n\n"); self.wfile.flush()
        RELEASE.wait(5)
        self.wfile.write(b"data: second-token\n\n"); self.wfile.flush()

up = ThreadingHTTPServer(("127.0.0.1", 0), SSE)
threading.Thread(target=up.serve_forever, daemon=True).start()
UP = f"http://127.0.0.1:{up.server_address[1]}"

def mk(**kw):
    cfg = {"upstream": UP, "allow": [{"method": "GET", "prefix": "/v1/"}],
           "state_path": os.path.join(TMP, f"s{time.time_ns()}.json"), **kw}
    kg = Keygate(cfg, SECRET, audit_path=os.path.join(TMP, f"a{time.time_ns()}.jsonl"))
    st, out = kg.handle("POST", "/keygate/register", {}, b"{}", "127.0.0.1")
    assert st == 200, out
    return kg, out["dummy_token"]

def call(kg, tok, path="/v1/chat"):
    return kg.handle("GET", path, {"authorization": "Bearer " + tok,
                     "accept": "text/event-stream"}, b"", "127.0.0.1")

# 1. First chunk arrives before the upstream finishes (not buffered whole).
kg, tok = mk()
t0 = time.time(); st, out = call(kg, tok)
assert st == 200 and hasattr(out, "__iter__") and not isinstance(out, (bytes, dict)), (st, type(out))
it = iter(out); first = next(it)
assert b"first-token" in first and time.time() - t0 < 2, first
RELEASE.set()
rest = b"".join(it)
assert b"second-token" in rest, rest
recs = [json.loads(l) for l in open(kg.audit_path)]
allow = [r for r in recs if r.get("event") == "allow"]
assert allow and allow[-1].get("streamed") is True and allow[-1]["bytes"] > 0, recs
print("SSE first chunk before upstream end, audited streamed OK")

# 2. Secret split across chunks never reaches the caller; stream aborts.
kg, tok = mk()
st, out = call(kg, tok, "/v1/split-secret")
got = b"".join(out)
assert SECRET.encode() not in got and SECRET[:10].encode() not in got, got
recs = [json.loads(l) for l in open(kg.audit_path)]
assert any(r.get("reason") == "secret_in_response" for r in recs), recs
print("split-secret stream aborted, no secret bytes delivered OK")

# 3. Cap breach mid-stream aborts instead of delivering over-cap whole.
kg, tok = mk(max_response_bytes=500)
st, out = call(kg, tok, "/v1/big")
got = b"".join(out)
assert len(got) <= 500, len(got)
recs = [json.loads(l) for l in open(kg.audit_path)]
assert any(r.get("reason") == "response_too_large" for r in recs), recs
print("over-cap stream aborted at cap, audited OK")

# 4. HTTP layer: chunked transfer, first event readable live over a socket.
RELEASE.clear()
kg, tok = mk()
srv = make_server(kg, "127.0.0.1", 0)
threading.Thread(target=srv.serve_forever, daemon=True).start()
req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/v1/chat",
        headers={"Authorization": "Bearer " + tok, "Accept": "text/event-stream"})
with urllib.request.urlopen(req, timeout=5) as r:
    assert r.headers.get("Transfer-Encoding") == "chunked", r.headers
    line = r.readline()
    assert b"first-token" in line, line
    RELEASE.set()
    body = line + r.read()
assert b"second-token" in body, body
srv.shutdown()
print("HTTP chunked SSE end-to-end OK")

# 5. Demo upstream itself streams: /v1/stream on upstream_echo sends two
#    events with a gap, first readable before the second exists, and the
#    real secret value is in neither (live demo beat, 2026-12-27).
import upstream_echo
upstream_echo.EXPECTED = SECRET
echo = ThreadingHTTPServer(("127.0.0.1", 0), upstream_echo.H)
threading.Thread(target=echo.serve_forever, daemon=True).start()
cfg = {"upstream": f"http://127.0.0.1:{echo.server_address[1]}",
       "allow": [{"method": "GET", "prefix": "/v1/"}],
       "state_path": os.path.join(TMP, f"s{time.time_ns()}.json")}
kg = Keygate(cfg, SECRET, audit_path=os.path.join(TMP, f"a{time.time_ns()}.jsonl"))
st, out = kg.handle("POST", "/keygate/register", {}, b"{}", "127.0.0.1")
assert st == 200, out
srv = make_server(kg, "127.0.0.1", 0)
threading.Thread(target=srv.serve_forever, daemon=True).start()
req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/v1/stream",
        headers={"Authorization": "Bearer " + out["dummy_token"],
                 "Accept": "text/event-stream"})
t0 = time.time()
with urllib.request.urlopen(req, timeout=5) as r:
    first = r.readline()
    t_first = time.time() - t0
    rest = r.read()
    t_total = time.time() - t0
assert b"first-token" in first, first
assert b"real_secret_received" in first and b"true" in first, first
assert b"second-token" in rest, rest
assert SECRET.encode() not in first + rest
assert t_total - t_first >= 0.3, (t_first, t_total)
srv.shutdown(); echo.shutdown()
print(f"demo upstream /v1/stream SSE OK first={t_first:.2f}s total={t_total:.2f}s")

print("ALL STREAMING TESTS PASS")
