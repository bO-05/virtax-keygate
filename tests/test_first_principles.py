"""First-principles unit: the allowlist judges routes not strings, identity
never silently downgrades, registration/use policy is explicit, and the
gateway refuses to run protecting nothing."""
import hashlib, json, os, subprocess, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["EXPECTED_SECRET"] = "real-secret-xyz"
import upstream_echo
from http.server import ThreadingHTTPServer
from keygate import Keygate, normalize_path, route_allowed

srv = ThreadingHTTPServer(("127.0.0.1", 18103), upstream_echo.H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
AUDIT = "/tmp/kg-fp-audit2.jsonl"
try: os.unlink(AUDIT)
except FileNotFoundError: pass
try: os.unlink("/tmp/keygate-state.json")
except FileNotFoundError: pass

def make(**cfg):
    base = {"upstream": "http://127.0.0.1:18103",
            "allow": [{"method": "GET", "prefix": "/v1/"}],
            "state_path": "/tmp/kg-fp-state.json"}
    base.update(cfg)
    return Keygate(base, "real-secret-xyz", audit_path=AUDIT)

kg = make()
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 200, out
tok = out["dummy_token"]
auth = {"authorization": "Bearer " + tok}

# 1. Traversal escapes the string prefix but must not escape the route.
for p in ["/v1/../admin/keys", "/v1/%2e%2e/admin/keys", "/v1/%2E%2E%2fadmin",
          "/v1//../admin", "/v1/./charges", "/v1\\..\\admin", "//v1/charges",
          "http://evil.example/v1/charges"]:
    st, out = kg.handle("GET", p, auth, b"", "10.64.0.1")
    assert st == 403 and out["code"] in ("invalid_path", "route_not_allowlisted"), (p, st, out)
# Legit route + query still works; query secret never reaches the audit log.
st, out = kg.handle("GET", "/v1/charges?api_key=QUERYSECRET", auth, b"", "10.64.0.1")
assert st == 200, out
assert "QUERYSECRET" not in open(AUDIT).read(), "query string leaked into audit"
assert normalize_path("/v1/charges?x=1") == ("/v1/charges", "x=1")
assert normalize_path("/v1/../admin") is None

# 1b. Encoded traversal variants some upstreams decode differently than
#     Python: overlong/invalid UTF-8 (%c0%ae is '.' to a lax decoder),
#     double/triple-encoded dot segments (an upstream that decodes twice
#     resolves them), and semicolon dot segments (..; is ../ to Java
#     containers that strip matrix params). All refused before forwarding,
#     never forwarded mangled for the upstream to reinterpret.
for p in ["/v1/%c0%ae%c0%ae/admin", "/v1/%c0%afadmin",
          "/v1/%e0%80%ae%e0%80%ae/admin", "/v1/%ff/admin",
          "/v1/%252e%252e/admin", "/v1/%252e%252e%252fadmin",
          "/v1/%252e/admin", "/v1/charges%252f..%252fadmin",
          "/v1/%255c..%255cadmin", "/v1/%25252e%25252e/admin",
          "/v1/..;/admin", "/v1/%2e%2e;/admin", "/v1/.;/charges"]:
    st, out = kg.handle("GET", p, auth, b"", "10.64.0.1")
    assert st == 403 and out["code"] == "invalid_path", (p, st, out)
    assert normalize_path(p) is None, p
# Legit encodings still pass, and what upstream sees is the judged route:
# a literal %20 in a name, a UTF-8 segment, a matrix param on a real
# segment, and legacy %uXXXX (forwarded as inert literal text, never '.').
for p, seen in [("/v1/files/a%2520b", "/v1/files/a%2520b"),
                ("/v1/caf%c3%a9", "/v1/caf%C3%A9"),
                ("/v1/charges;v=2", "/v1/charges;v=2"),
                ("/v1/%u002e%u002e/admin", "/v1/%25u002e%25u002e/admin")]:
    st, out = kg.handle("GET", p, auth, b"", "10.64.0.1")
    assert st == 200 and json.loads(out)["path"] == seen, (p, st, out)

# 2. Prefix matches on segment boundaries: /v1 must not bless /v1evil.
allow = [{"method": "GET", "prefix": "/v1"}]
assert route_allowed(allow, "GET", "/v1") and route_allowed(allow, "GET", "/v1/x")
assert not route_allowed(allow, "GET", "/v1evil")
assert not route_allowed([{"method": "GET", "prefix": "/v1/"}], "GET", "/v1")

# 3. Use policy: allowed_identities restricts who may register AND forward.
kg2 = make(allowed_identities=["addr:10.64.0.9"])
st, out = kg2.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 403 and out["code"] == "identity_not_allowed" and out["hint"], out
st, out = kg2.handle("POST", "/keygate/register", {}, b"", "10.64.0.9")
assert st == 200, out
tok9 = out["dummy_token"]
kg2.allowed_identities = {"addr:someone-else"}  # operator removes the machine
st, out = kg2.handle("GET", "/v1/charges", {"authorization": "Bearer " + tok9}, b"", "10.64.0.9")
assert st == 403 and out["code"] == "identity_not_allowed", out
st, out = kg2.handle("GET", "/keygate/check", {"authorization": "Bearer " + tok9}, b"", "10.64.0.9")
assert out["valid"] is False and out["code"] == "identity_not_allowed", out

# 4. Identity never silently downgrades: worker configured + WhoIs down
#    = refuse to bind/forward, unless the operator opts into fallback.
kg3 = Keygate({"upstream": "http://127.0.0.1:18103",
               "allow": [{"method": "GET", "prefix": "/v1/"}],
               "state_path": "/tmp/kg-fp-state3.json"},
              "real-secret-xyz", worker_sock="/tmp/no-such-worker.sock", audit_path=AUDIT)
st, out = kg3.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 503 and out["code"] == "identity_unverified", out
kg3.allow_address_fallback = True
st, out = kg3.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 200, out  # explicit opt-in still works (local/demo)

# 5. One identity lookup per request (register used to re-run WhoIs and
#    could bind a different identity than the one it reported).
calls = []
orig = kg.identity
kg.identity = lambda ip: (calls.append(ip), orig(ip))[1]
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 200 and len(calls) == 1, calls
kg.identity = orig

# 6. Long-revoked bindings are pruned; recent revocations stay explainable.
old = hashlib.sha256(b"dmy_old").hexdigest()
recent = hashlib.sha256(b"dmy_recent").hexdigest()
kg.bindings[old] = {"identity": "addr:10.64.0.1", "created": time.time() - 8 * 86400, "revoked": True}
kg.bindings[recent] = {"identity": "addr:10.64.0.1", "created": time.time(), "revoked": True}
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 200 and old not in kg.bindings and recent in kg.bindings

# 7. Gateway refuses to start protecting nothing (empty REAL_SECRET).
env = {**os.environ, "REAL_SECRET": ""}
env.pop("KEYGATE_ALLOW_EMPTY_SECRET", None)
r = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "..", "src", "keygate.py"),
                    "--listen=127.0.0.1", "--port=0"],
                   env=env, capture_output=True, text=True, timeout=10)
assert r.returncode == 2 and "REAL_SECRET is empty" in r.stderr, (r.returncode, r.stderr)

# 8. whoami states the policy plainly (doctor renders it for noobs).
st, out = kg.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert out["registration"] == "open" and out["allowed"] is True and out["identity_trusted"] is True, out
st, out = kg2.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.9")
assert out["registration"] == "allowlist" and out["allowed"] is False, out

# 9. Empty allowlist fails CLOSED: absent = open (stated), [] = deny all.
#    Regression: `set(allowed) if allowed else None` turned an operator
#    lockdown into open-any-machine registration.
kg4 = make(allowed_identities=[])
assert kg4.allowed_identities == set(), kg4.allowed_identities
st, out = kg4.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 403 and out["code"] == "identity_not_allowed", out
st, out = kg4.handle("GET", "/keygate/check", {"authorization": "Bearer " + tok}, b"", "10.64.0.1")
assert out["valid"] is False and out["code"] == "identity_not_allowed", out
st, out = kg4.handle("GET", "/v1/charges", auth, b"", "10.64.0.1")
assert st == 403 and out["code"] == "identity_not_allowed", out
st, out = kg4.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert out["registration"] == "allowlist" and out["allowed"] is False, out
# Env present but naming nobody refuses to start (never silently open).
for val in ("", ",", " , ,"):
    env = {**os.environ, "REAL_SECRET": "real-secret-xyz",
           "KEYGATE_ALLOWED_IDENTITIES": val}
    r = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "..", "src", "keygate.py"),
                        "--listen=127.0.0.1", "--port=0"],
                       env=env, capture_output=True, text=True, timeout=10)
    assert r.returncode == 2 and "KEYGATE_ALLOWED_IDENTITIES is set" in r.stderr, (val, r.returncode, r.stderr)

print("FIRST-PRINCIPLES TESTS PASS")
