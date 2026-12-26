import json, os, sys, tempfile, threading
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["EXPECTED_SECRET"] = "real-secret-xyz"
import upstream_echo
from http.server import ThreadingHTTPServer
from keygate import Keygate, verify_audit

srv = ThreadingHTTPServer(("127.0.0.1", 18098), upstream_echo.H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
d = tempfile.mkdtemp()
audit = os.path.join(d, "audit.jsonl")
cfg = {"upstream": "http://127.0.0.1:18098",
       "allow": [{"method": "GET", "prefix": "/v1/"}],
       "state_path": os.path.join(d, "state.json")}

kg = Keygate(cfg, "real-secret-xyz", audit_path=audit)
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
tok1 = out["dummy_token"]

# restart: bindings survive, token still works, chain continues
kg2 = Keygate(cfg, "real-secret-xyz", audit_path=audit)
st, out = kg2.handle("GET", "/v1/charges", {"authorization": "Bearer " + tok1}, b"", "10.64.0.1")
assert st == 200, out

# rotation: re-register revokes the old token for same identity
st, out = kg2.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
tok2 = out["dummy_token"]
st, out = kg2.handle("GET", "/v1/charges", {"authorization": "Bearer " + tok1}, b"", "10.64.0.1")
assert st == 403 and "revoked" in out["error"], out
st, out = kg2.handle("GET", "/v1/charges", {"authorization": "Bearer " + tok2}, b"", "10.64.0.1")
assert st == 200, out

# self-revoke; another machine cannot revoke it first
st, _ = kg2.handle("POST", "/keygate/revoke", {"authorization": "Bearer " + tok2}, b"", "10.64.0.2")
assert st == 403
st, out = kg2.handle("POST", "/keygate/revoke", {"authorization": "Bearer " + tok2}, b"", "10.64.0.1")
assert st == 200 and out["revoked"] is True, out
st, _ = kg2.handle("GET", "/v1/charges", {"authorization": "Bearer " + tok2}, b"", "10.64.0.1")
assert st == 403

# audit: hash chain verifies, intent precedes allow under same req id
ok, n, err = verify_audit(audit)
assert ok and n >= 8, (ok, n, err)
recs = [json.loads(l) for l in open(audit)]
intents = {r["req"] for r in recs if r["event"] == "forward_intent"}
allows = {r["req"] for r in recs if r["event"] == "allow"}
assert allows and allows <= intents, (intents, allows)
assert "real-secret-xyz" not in open(audit).read()
assert "real-secret-xyz" not in open(cfg["state_path"]).read()
assert tok1 not in open(cfg["state_path"]).read()  # hashes only at rest

# tamper: editing one line breaks verification
lines = open(audit).read().splitlines()
rec = json.loads(lines[1]); rec["identity"] = "addr:evil"
lines[1] = json.dumps(rec, sort_keys=True)
open(audit, "w").write("\n".join(lines) + "\n")
ok, n, err = verify_audit(audit)
assert not ok and err, (ok, n, err)

print("ALL DURABLE TESTS PASS")
