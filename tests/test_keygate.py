import json, os, sys, threading
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["EXPECTED_SECRET"] = "real-secret-xyz"
import upstream_echo
from http.server import ThreadingHTTPServer
from keygate import Keygate

srv = ThreadingHTTPServer(("127.0.0.1", 18099), upstream_echo.H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
kg = Keygate({"upstream": "http://127.0.0.1:18099",
              "allow": [{"method": "GET", "prefix": "/v1/"}]},
             "real-secret-xyz", worker_sock=None, audit_path="/tmp/kg-audit.jsonl")

# register parent, call allowlisted route
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 200, out
tok = out["dummy_token"]; assert tok.startswith("dmy_")
st, out = kg.handle("GET", "/v1/charges", {"authorization": "Bearer " + tok}, b"", "10.64.0.1")
assert st == 200 and json.loads(out)["real_secret_received"] is True, out
assert b"real-secret-xyz" not in out
# fork: same token, different caller identity -> rejected
st, out = kg.handle("GET", "/v1/charges", {"authorization": "Bearer " + tok}, b"", "10.64.0.2")
assert st == 403 and "different machine" in out["error"], out
# fork registers own token -> works
st, out2 = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.2")
st, out = kg.handle("GET", "/v1/charges", {"authorization": "Bearer " + out2["dummy_token"]}, b"", "10.64.0.2")
assert st == 200, out
# non-allowlisted route + unknown token
st, _ = kg.handle("GET", "/admin/keys", {"authorization": "Bearer " + tok}, b"", "10.64.0.1")
assert st == 403
st, _ = kg.handle("GET", "/v1/charges", {"authorization": "Bearer dmy_nope"}, b"", "10.64.0.1")
assert st == 403
print("ALL TESTS PASS")
