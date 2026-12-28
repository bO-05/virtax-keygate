"""Interoperability: SDK-shaped clients must work with only base_url+dummy.

OpenAI-style SDKs send Authorization: Bearer <key>; Anthropic-style send
x-api-key: <key> plus anthropic-version; Azure-style send api-key: <key>.
All send extra headers (Idempotency-Key, organization, accept) and read
response headers (content-type, request id, Retry-After on 429) for
retries. Before this unit the gateway accepted Bearer only, stripped every
other client header, and returned every upstream response as bare
application/json with no upstream headers.
"""
import json, os, sys, threading
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from keygate import Keygate, make_server
import urllib.request, urllib.error

SEEN = {}
class Upstream(BaseHTTPRequestHandler):
    def _go(self):
        SEEN.clear()
        SEEN.update({k.lower(): v for k, v in self.headers.items()})
        SEEN["_path"] = self.path
        if self.path == "/v1/limited":
            body = b'{"error":"slow down"}'
            self.send_response(429)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", "7")
            self.send_header("x-request-id", "req_upstream_1")
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body); return
        if self.path == "/v1/leaky":
            body = b'{"echo":"real-secret-xyz"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body); return
        body = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.demo+json")
        self.send_header("x-request-id", "req_upstream_2")
        self.send_header("Set-Cookie", "session=should-not-pass")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    do_GET = _go; do_POST = _go
    def log_message(self, *a): pass

up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
threading.Thread(target=up.serve_forever, daemon=True).start()
kg = Keygate({"upstream": f"http://127.0.0.1:{up.server_address[1]}",
              "allow": [{"method": "GET", "prefix": "/v1/"},
                        {"method": "POST", "prefix": "/v1/"},
                        {"method": "POST", "prefix": "/v1beta/"},
                        {"method": "POST", "prefix": "/openai/"}]},
             "real-secret-xyz", worker_sock=None,
             audit_path="/tmp/kg-interop-audit.jsonl")
gw = make_server(kg, "127.0.0.1", 0)
threading.Thread(target=gw.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{gw.server_address[1]}"

def call(method, path, headers=None, data=None):
    req = urllib.request.Request(BASE + path, method=method, data=data,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()

st, _, out = call("POST", "/keygate/register")
assert st == 200, out
tok = json.loads(out)["dummy_token"]

# Anthropic shape: dummy in x-api-key, version header must reach upstream,
# real secret injected in the SAME header style, dummy never forwarded.
st, hdrs, out = call("POST", "/v1/messages",
                     {"x-api-key": tok, "anthropic-version": "2023-06-01",
                      "Idempotency-Key": "idem-1", "Content-Type": "application/json"},
                     b"{}")
assert st == 200, (st, out)
assert SEEN.get("x-api-key") == "real-secret-xyz", SEEN
assert "authorization" not in SEEN, SEEN
assert SEEN.get("anthropic-version") == "2023-06-01", SEEN
assert SEEN.get("idempotency-key") == "idem-1", SEEN
assert tok not in json.dumps(SEEN), SEEN
# Upstream response headers survive (SDK retry/typing), cookies do not.
assert hdrs.get("content-type") == "application/vnd.demo+json", hdrs
assert hdrs.get("x-request-id") == "req_upstream_2", hdrs
assert "set-cookie" not in hdrs, hdrs

# Current Anthropic shape (SDKs since 2026-10-21): dummy as Bearer,
# anthropic-version forwarded, real key injected as Bearer upstream,
# no x-api-key added. Claude API accepts either header (checked
# platform.claude.com 2026-12-28); x-api-key above is legacy fallback.
st, hdrs, out = call("POST", "/v1/messages",
                     {"Authorization": "Bearer " + tok,
                      "anthropic-version": "2026-10-21",
                      "Content-Type": "application/json"},
                     b"{}")
assert st == 200, (st, out)
assert SEEN.get("authorization") == "Bearer " + "real" + "-secret-xyz", SEEN
assert "x-api-key" not in SEEN, SEEN
assert SEEN.get("anthropic-version") == "2026-10-21", SEEN
assert tok not in json.dumps(SEEN), SEEN

# Azure legacy shape: AzureOpenAI client posts the deployment path
# with an api-version query and api-key header (Microsoft Learn
# checked 2026-12-28). Path+query must reach upstream unchanged,
# real key injected in api-key, dummy never forwarded.
st, _, out = call("POST",
                  "/openai/deployments/chat-main/chat/completions"
                  "?api-version=2024-10-21",
                  {"api-key": tok, "Content-Type": "application/json"},
                  b"{}")
assert st == 200, (st, out)
assert SEEN.get("_path") == ("/openai/deployments/chat-main/"
                             "chat/completions?api-version=2024-10-21"), SEEN
assert SEEN.get("api-key") == "real-secret-xyz", SEEN
assert "authorization" not in SEEN, SEEN
assert tok not in json.dumps(SEEN), SEEN

# Azure v1 shape: plain OpenAI() client, base_url .../openai/v1/,
# Bearer dummy, no api-version. Real key injected as Bearer.
st, _, out = call("POST", "/openai/v1/chat/completions",
                  {"Authorization": "Bearer " + tok,
                   "Content-Type": "application/json"}, b"{}")
assert st == 200, (st, out)
assert SEEN.get("_path") == "/openai/v1/chat/completions", SEEN
assert SEEN.get("authorization") == "Bearer " + "real" + "-secret-xyz", SEEN
assert "api-key" not in SEEN, SEEN
assert tok not in json.dumps(SEEN), SEEN

# Gemini shape: native google-genai SDK sends the key in
# x-goog-api-key (checked 2026-12-28). Dummy there must be accepted,
# real secret injected in the same header, dummy never forwarded.
st, _, out = call("POST", "/v1beta/models/gemini:generateContent",
                  {"x-goog-api-key": tok,
                   "Content-Type": "application/json"}, b"{}")
assert st == 200, (st, out)
assert SEEN.get("x-goog-api-key") == "real-secret-xyz", SEEN
assert tok not in json.dumps(SEEN), SEEN

# OpenAI shape still Bearer, organization header forwarded, spoofed
# x-keygate-* and cookie stripped.
st, _, out = call("GET", "/v1/charges",
                  {"Authorization": "Bearer " + tok,
                   "OpenAI-Organization": "org-demo",
                   "Cookie": "session=abc", "X-Keygate-Machine": "mch_spoof"})
assert st == 200, (st, out)
assert SEEN.get("authorization") == "Bearer real-secret-xyz", SEEN
assert SEEN.get("openai-organization") == "org-demo", SEEN
assert "cookie" not in SEEN, SEEN
assert SEEN.get("x-keygate-machine") != "mch_spoof", SEEN

# check/revoke accept the same header styles the SDK uses.
st, _, out = call("GET", "/keygate/check", {"x-api-key": tok})
assert st == 200 and json.loads(out)["valid"] is True, out

# Upstream 429: Retry-After + request id reach the SDK retry loop.
st, hdrs, out = call("GET", "/v1/limited", {"Authorization": "Bearer " + tok})
assert st == 429 and hdrs.get("retry-after") == "7", (st, hdrs)
assert hdrs.get("x-request-id") == "req_upstream_1", hdrs

# An upstream that echoes the real secret back must not deliver it.
st, _, out = call("GET", "/v1/leaky", {"Authorization": "Bearer " + tok})
assert st == 502 and b"real-secret-xyz" not in out, (st, out)
assert json.loads(out)["code"] == "secret_in_response", out

# OpenAI-compatible path-prefix shape (Groq api.groq.com/openai/v1,
# OpenRouter openrouter.ai/api/v1; checked 2026-12-28): prefix rides
# on the upstream URL, allowlist/base stay /v1, gateway joins them.
kg2 = Keygate({"upstream": f"http://127.0.0.1:{up.server_address[1]}/openai",
               "allow": [{"method": "POST", "prefix": "/v1/"}]},
              "real-secret-xyz", worker_sock=None,
              audit_path="/tmp/kg-interop-audit2.jsonl")
gw2 = make_server(kg2, "127.0.0.1", 0)
threading.Thread(target=gw2.serve_forever, daemon=True).start()
BASE2 = f"http://127.0.0.1:{gw2.server_address[1]}"
req = urllib.request.Request(BASE2 + "/keygate/register", method="POST")
with urllib.request.urlopen(req, timeout=5) as r:
    tok2 = json.loads(r.read())["dummy_token"]
req = urllib.request.Request(
    BASE2 + "/v1/chat/completions", method="POST", data=b"{}",
    headers={"Authorization": "Bearer " + tok2,
             "Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=5) as r:
    assert r.status == 200, r.status
assert SEEN.get("_path") == "/openai/v1/chat/completions", SEEN
assert SEEN.get("authorization") == "Bearer " + "real" + "-secret-xyz", SEEN
assert tok2 not in json.dumps(SEEN), SEEN

print("ALL TESTS PASS")
