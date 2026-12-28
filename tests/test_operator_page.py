"""Visual operator surface: audit log -> one self-contained HTML page.

Judge-visible rule: machines as cards, allow green / deny red with a
plain reason, audit timeline, dummy-vs-real-key picture. The page is
rendered host-side by the operator from the audit file; it is never
served to machines, and audit fields are untrusted text (a path or
identity could carry markup), so everything rendered is escaped and
hash/prev/token material never appears.
"""
import importlib.util, json, os, sys, tempfile

ROOT = os.path.join(os.path.dirname(__file__), "..")
spec = importlib.util.spec_from_file_location(
    "operator_page", os.path.join(ROOT, "scripts", "operator_page.py"))
op = importlib.util.module_from_spec(spec)
spec.loader.exec_module(op)

fails = []
def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

REC = [
    {"ts": 1798300000, "event": "gateway_start", "bindings_loaded": 2,
     "state_status": "loaded", "prev": "genesis", "hash": "h0"},
    {"ts": 1798300010, "event": "register", "identity": "mch_parent",
     "prev": "h0", "hash": "h1"},
    {"ts": 1798300020, "event": "allow", "identity": "mch_parent",
     "method": "GET", "path": "/v1/charges", "status": 200,
     "latency_ms": 2.5, "prev": "h1", "hash": "h2"},
    {"ts": 1798300030, "event": "deny", "identity": "mch_fork",
     "method": "GET", "path": "/v1/charges",
     "reason": "token_bound_to_other_machine", "prev": "h2", "hash": "h3"},
    {"ts": 1798300040, "event": "allow", "identity": "mch_fork",
     "method": "GET", "path": "/v1/charges", "status": 200,
     "latency_ms": 1.9, "prev": "h3", "hash": "h4"},
    {"ts": 1798300050, "event": "deny", "identity": "mch_parent",
     "method": "GET", "path": "/admin/keys",
     "reason": "route_not_allowlisted", "prev": "h4", "hash": "h5"},
]

html = op.render(REC, chain_ok=True, chain_records=6)
check("north star picture: dummy in machine, real key outside",
      "dummy" in html and "never enters" in html)
check("machine cards for both identities",
      "mch_parent" in html and "mch_fork" in html)
check("allow shown green, deny shown red",
      'class="allow"' in html and 'class="deny"' in html)
check("deny carries plain reason, not only a code",
      "belongs to another machine" in html)
check("route deny plain reason", "not on the allowed list" in html)
check("chain status stated", "audit chain OK" in html)
check("no hash/prev material rendered", "h5" not in html and "genesis" not in html)
check("self-contained: no external assets",
      "http://" not in html and "https://" not in html
      and "<script" not in html)

evil = [dict(REC[2], identity="<script>alert(1)</script>",
             path="/v1/<img src=x onerror=alert(1)>")]
html2 = op.render(evil, chain_ok=False, chain_records=1,
                  chain_error="line 1: hash mismatch (edited?)")
check("audit text escaped (no markup injection)",
      "<script>alert" not in html2 and "&lt;script&gt;" in html2
      and "<img" not in html2)
check("broken chain banner says counts untrusted",
      "BROKEN" in html2 and "untrusted" in html2)

demo = op.render(op.demo_records(), chain_ok=True, chain_records=0, demo=True)
check("demo page labelled demo data", "DEMO DATA" in demo)
check("demo tells fork story", "fork" in demo.lower()
      and "belongs to another machine" in demo)

with tempfile.TemporaryDirectory() as d:
    p = os.path.join(d, "audit.jsonl")
    with open(p, "w") as f:
        for r in REC:
            f.write(json.dumps(r) + "\n")
    out = os.path.join(d, "page.html")
    rc = op.main([p, "--out", out])
    page = open(out).read()
    check("CLI renders page from audit file", rc == 0 and "mch_fork" in page)
    rc = op.main([os.path.join(d, "missing.jsonl"), "--out", out])
    check("missing audit file fails loudly, no page overwrite claim", rc != 0)

# --- interactive serve mode: revoke button, token never on the page ---
import threading, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REC2 = REC + [
    {"ts": 1798300060, "event": "operator_revoke", "identity": "mch_fork",
     "prev": "h5", "hash": "h6"},
]
act = op.render(REC2, chain_ok=True, chain_records=7, actions=True,
                nonce="NONCE123")
check("cards show ACTIVE / REVOKED state from audit",
      "ACTIVE" in act and "REVOKED" in act)
check("revoked machine offers Unrevoke, active offers Revoke",
      'data-action="unrevoke"' in act and 'data-action="revoke"' in act)
check("each card offers Reset spend",
      'data-action="reset-spend"' in act and "Reset spend" in act)
reset_rec = op.render(REC2 + [{"ts": 1798300120,
    "event": "operator_reset_spend", "identity": "mch_parent",
    "cleared_usd": 0.3, "prev": "h6", "hash": "h7"}],
    chain_ok=True, chain_records=8)
check("timeline shows spend reset in plain words",
      "SPEND RESET BY OPERATOR" in reset_rec
      and "operator reset this machine" in reset_rec)
check("action page carries nonce, never an operator token",
      "NONCE123" in act and "KEYGATE_OPERATOR_TOKEN" not in act
      and "Bearer" not in act)
static = op.render(REC2, chain_ok=True, chain_records=7)
check("static render stays script-free with no buttons",
      "<script" not in static and "data-action" not in static)
# Screen-reader / keyboard: identical button text on every card is
# ambiguous out of context, so each button names its machine; the
# timeline table is captioned with scoped headers; keyboard focus is
# visible; decorative arrows are hidden from assistive tech.
check("each button names its machine for screen readers",
      'aria-label="Revoke machine mch_parent"' in act
      and 'aria-label="Unrevoke machine mch_fork"' in act
      and 'aria-label="Reset spend for machine mch_parent"' in act
      and 'aria-label="Reset spend for machine mch_fork"' in act)
check("timeline table captioned, headers scoped",
      "<caption>" in act and act.count('scope="col"') == 5)
check("keyboard focus visible, arrows decorative",
      "button:focus-visible" in act
      and act.count('aria-hidden="true"') == 2)
evil_act = op.render(evil, chain_ok=False, chain_records=1,
                     actions=True, nonce="N")
check("aria-label identity escaped like every other field",
      'aria-label="Revoke machine &lt;script&gt;' in evil_act)

seen = {}
class FakeGateway(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        seen["path"] = self.path
        seen["auth"] = self.headers.get("Authorization")
        seen["body"] = json.loads(self.rfile.read(
            int(self.headers["Content-Length"])))
        out = json.dumps({"ok": True, "revoked_tokens": 1}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers(); self.wfile.write(out)

gw = ThreadingHTTPServer(("127.0.0.1", 0), FakeGateway)
threading.Thread(target=gw.serve_forever, daemon=True).start()
with tempfile.TemporaryDirectory() as d:
    p = os.path.join(d, "audit.jsonl")
    with open(p, "w") as f:
        for r in REC2:
            f.write(json.dumps(r) + "\n")
    srv = op.make_server(p, gateway=f"http://127.0.0.1:{gw.server_port}",
                         token="op-secret-value", port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    page = urllib.request.urlopen(base + "/").read().decode()
    check("served page has buttons, no operator token value",
          "data-action=" in page and "op-secret-value" not in page)
    import re
    nonce = re.search(r'data-nonce="([^"]+)"', page).group(1)

    def post(payload):
        req = urllib.request.Request(
            base + "/operator-action",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    code, _ = post({"identity": "mch_parent", "action": "revoke"})
    check("post without nonce refused (cross-site guard)", code == 403
          and "path" not in seen)
    code, out = post({"identity": "mch_parent", "action": "revoke",
                      "nonce": nonce})
    check("button post proxies revoke with host-side token",
          code == 200 and seen.get("path") == "/keygate/operator/revoke"
          and seen.get("auth") == "Bearer op-secret-value"
          and seen.get("body") == {"identity": "mch_parent"})
    code, out = post({"identity": "mch_parent", "action": "reset-spend",
                      "nonce": nonce})
    check("button post proxies reset-spend with host-side token",
          code == 200 and seen.get("path") == "/keygate/operator/reset-spend"
          and seen.get("body") == {"identity": "mch_parent"})
    code, _ = post({"identity": "mch_parent", "action": "explode",
                    "nonce": nonce})
    check("unknown action refused, not proxied", code == 400)
    srv.shutdown()
gw.shutdown()

print(f"\n{len(fails)} failures" if fails else "\nALL PASS")
sys.exit(1 if fails else 0)
