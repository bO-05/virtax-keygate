"""Trust/honest limits (metric 21): the headline promise must hold in
the forms a real upstream would actually leak in.

Before this unit the secret-in-response block matched exact bytes only.
An upstream echoing the secret base64-, hex-, or URL-encoded (debug
endpoints and error pages do exactly this) delivered the real key into
the machine, breaking "real keys never enter" while the README claimed
the echo was blocked. Encoded forms must 502 secret_in_response too,
in the body and in response headers, and a clean response must still
pass (no false-positive shutdown).
"""
import base64, json, os, sys, threading, urllib.parse
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from keygate import Keygate, make_server
import urllib.request, urllib.error

SECRET = "sk-live-TrustProbe-0123456789abcdef"
FORMS = {
    "/v1/leak-exact": SECRET,
    "/v1/leak-b64": base64.b64encode(SECRET.encode()).decode(),
    "/v1/leak-b64-nopad": base64.b64encode(SECRET.encode()).decode().rstrip("="),
    "/v1/leak-b64url": base64.urlsafe_b64encode(SECRET.encode()).decode(),
    "/v1/leak-hex": SECRET.encode().hex(),
    "/v1/leak-hex-upper": SECRET.encode().hex().upper(),
    "/v1/leak-url": urllib.parse.quote(SECRET, safe=""),
}

class Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in FORMS:
            body = json.dumps({"echo": FORMS[self.path]}).encode()
        elif self.path == "/v1/leak-header":
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("x-debug", base64.b64encode(SECRET.encode()).decode())
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body); return
        else:
            body = json.dumps({"ok": True, "note": "nothing sensitive here"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
threading.Thread(target=up.serve_forever, daemon=True).start()
import tempfile
audit = os.path.join(tempfile.mkdtemp(prefix="kg-trust-"), "audit.jsonl")
kg = Keygate({"upstream": f"http://127.0.0.1:{up.server_address[1]}",
              "allow": [{"method": "GET", "prefix": "/v1/"}]},
             SECRET, worker_sock=None, audit_path=audit)
gw = make_server(kg, "127.0.0.1", 0)
threading.Thread(target=gw.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{gw.server_address[1]}"

def call(path, headers=None):
    req = urllib.request.Request(BASE + path, method="GET" if headers else "POST",
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()

st, _, out = call("/keygate/register")
assert st == 200, out
tok = json.loads(out)["dummy_token"]
auth = {"Authorization": "Bearer " + tok}

fails = []
for path, form in FORMS.items():
    st, hdrs, out = call(path, auth)
    ok = st == 502 and b"secret_in_response" in out and form.encode() not in out
    print(("PASS " if ok else "FAIL ") + f"{path} blocked (got {st})")
    if not ok:
        fails.append(path)

st, hdrs, out = call("/v1/leak-header", auth)
leaked = base64.b64encode(SECRET.encode()).decode()
ok = leaked not in json.dumps(hdrs)
print(("PASS " if ok else "FAIL ") + f"encoded secret stripped from response headers (got {st})")
if not ok:
    fails.append("leak-header")

st, hdrs, out = call("/v1/clean", auth)
ok = st == 200 and b'"ok": true' in out
print(("PASS " if ok else "FAIL ") + f"clean response still passes (got {st})")
if not ok:
    fails.append("clean")

print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
