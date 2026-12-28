#!/usr/bin/env python3
"""Metric 1 first-principles, bounded open registration: a dummy is a bearer
credential, so its lifetime, the number of identities, and aggregate use must
all be bounded even when registration is open (fork-just-works). Per-identity
rate alone does not bound spend when identities are free to mint by forking.
Incumbent shape: Vault leases / AWS sessions expire; renewal is re-register,
which `keygate run` and the guest wake hook already do automatically."""
import hashlib, os, sys, tempfile, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from keygate import Keygate

class Up(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

srv = ThreadingHTTPServer(("127.0.0.1", 18104), Up)
threading.Thread(target=srv.serve_forever, daemon=True).start()
tmp = tempfile.mkdtemp()

def mk(**cfg):
    base = {"upstream": "http://127.0.0.1:18104",
            "allow": [{"method": "GET", "prefix": "/v1/"}],
            "state_path": os.path.join(tmp, f"s{time.time_ns()}.json")}
    base.update(cfg)
    return Keygate(base, "real-secret-xyz",
                   audit_path=os.path.join(tmp, f"a{time.time_ns()}.jsonl"))

def reg(kg, ip):
    return kg.handle("POST", "/keygate/register", {}, b"", ip)

def fwd(kg, tok, ip):
    return kg.handle("GET", "/v1/charges", {"authorization": "Bearer " + tok}, b"", ip)

# 1. TTL: register states expiry; expired token cannot forward or check valid;
#    re-register (what keygate run / wake hook do) restores access.
kg = mk(token_ttl_seconds=60)
st, out = reg(kg, "10.64.0.1"); assert st == 200, out
assert out.get("expires_at") and out["expires_at"] > time.time(), out
tok = out["dummy_token"]
st, _ = fwd(kg, tok, "10.64.0.1"); assert st == 200, st
# age the binding past expiry (as a long-lived / snapshotted machine would)
th = hashlib.sha256(tok.encode()).hexdigest()
kg.bindings[th]["expires"] = time.time() - 1
st, out = kg.handle("GET", "/keygate/check", {"authorization": "Bearer " + tok}, b"", "10.64.0.1")
assert out["valid"] is False and out["code"] == "token_expired", out
st, out = fwd(kg, tok, "10.64.0.1")
assert st == 403 and out["code"] == "token_expired", (st, out)
st, out = reg(kg, "10.64.0.1"); assert st == 200, out
st, _ = fwd(kg, out["dummy_token"], "10.64.0.1"); assert st == 200, st
print("TTL expiry + re-register renewal OK")

# 2. Legacy binding without expires (pre-TTL state file) is bounded by
#    created+ttl, not immortal.
kg = mk(token_ttl_seconds=60)
st, out = reg(kg, "10.64.0.1"); tok = out["dummy_token"]
th = hashlib.sha256(tok.encode()).hexdigest()
del kg.bindings[th]["expires"]; kg.bindings[th]["created"] = time.time() - 3600
st, out = fwd(kg, tok, "10.64.0.1")
assert st == 403 and out["code"] == "token_expired", (st, out)
print("legacy binding bounded by created+ttl OK")

# 3. Identity capacity: open registration cannot mint identities without
#    bound; existing identity re-registering (rotation) is never locked out.
kg = mk(max_identities=2)
assert reg(kg, "10.64.0.1")[0] == 200
assert reg(kg, "10.64.0.2")[0] == 200
st, out = reg(kg, "10.64.0.3")
assert st == 403 and out["code"] == "identity_capacity", (st, out)
assert reg(kg, "10.64.0.1")[0] == 200  # rotation of known identity
print("identity capacity OK")

# 4. Aggregate rate: per-identity limits do not bound total spend when forks
#    mint identities, so a global per-minute cap applies across identities.
kg = mk(rate_limit_per_min=100, global_rate_limit_per_min=3)
toks = []
for i in (1, 2, 3):
    st, out = reg(kg, f"10.64.0.{i}"); toks.append((out["dummy_token"], f"10.64.0.{i}"))
for tok, ip in toks:
    st, _ = fwd(kg, tok, ip); assert st == 200, st
st, out = fwd(kg, toks[0][0], toks[0][1])
assert st == 429 and out["code"] == "global_rate_limit", (st, out)
print("aggregate rate cap OK")

# 5. Bounds are stated, not fine print: whoami carries them for doctor/noob.
st, out = kg.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert out["token_ttl_seconds"] == kg.token_ttl_seconds, out
assert out["max_identities"] == kg.max_identities, out
assert out["global_rate_limit_per_min"] == 3, out
print("whoami states bounds OK")
print("ALL BOUNDED-REGISTRATION TESTS PASS")
