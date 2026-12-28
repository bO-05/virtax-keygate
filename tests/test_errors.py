import json, os, socket, subprocess, sys, threading, urllib.request, urllib.error
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["EXPECTED_SECRET"] = "real-secret-xyz"
import upstream_echo
from http.server import ThreadingHTTPServer
from keygate import Keygate, make_server

up = ThreadingHTTPServer(("127.0.0.1", 18121), upstream_echo.H)
threading.Thread(target=up.serve_forever, daemon=True).start()
kg = Keygate({"upstream": "http://127.0.0.1:18121",
              "allow": [{"method": "GET", "prefix": "/v1/"},
                        {"method": "PUT", "prefix": "/v1/"}],
              "rate_limit_per_min": 3},
             "real-secret-xyz", audit_path="/tmp/kg-err-audit.jsonl")
srv = make_server(kg, "127.0.0.1", 18122)
threading.Thread(target=srv.serve_forever, daemon=True).start()

def http(method, path, token=None, body=None, port=18122):
    req = urllib.request.Request(f"http://127.0.0.1:{port}" + path, method=method,
        data=body, headers={"Content-Type": "application/json",
                            **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, dict(e.headers), json.loads(raw or b"{}")
        except Exception: return e.code, dict(e.headers), {"_raw": raw[:200].decode(errors="replace")}

st, _, out = http("POST", "/keygate/register", body=b"{}")
assert st == 200, out
tok = out["dummy_token"]

# every gateway error: stable code + plain error + next-step hint + request_id
# (header matches body, so a user can quote one id and the operator finds the audit line)
st, hdrs, out = http("GET", "/admin/keys", tok)
assert st == 403 and out["code"] == "route_not_allowlisted" and out["hint"], out
assert out.get("request_id") and hdrs.get("X-Keygate-Request-Id") == out["request_id"], (out, hdrs)

# PUT/PATCH/DELETE reach the allowlist instead of bare HTML 501:
# allowlisted PUT forwards, non-allowlisted DELETE is a structured deny
st, _, out = http("PUT", "/v1/charges", tok, b"{}")
assert st == 200 and out.get("real_secret_received") is True, (st, out)
st, _, out = http("DELETE", "/v1/charges", tok)
assert st == 403 and out["code"] == "route_not_allowlisted" and "DELETE /v1/charges" in out["error"], (st, out)
st, hdrs, out = http("OPTIONS", "/v1/charges", tok)
assert st == 405 and out["code"] == "method_not_supported" and out["hint"], (st, out)
assert hdrs.get("X-Keygate-Request-Id") == out["request_id"], (out, hdrs)
# HEAD has no body by HTTP rules, so the request_id must survive in the header
st, hdrs, out = http("HEAD", "/v1/charges", tok)
assert st == 405 and hdrs.get("X-Keygate-Request-Id"), (st, hdrs)

# wrong method / unknown route under /keygate/ say what exists, not unknown_token
st, _, out = http("GET", "/keygate/register")
assert st == 405 and out["code"] == "method_not_allowed" and "POST" in out["hint"], (st, out)
st, _, out = http("GET", "/keygate/nope", tok)
assert st == 404 and out["code"] == "unknown_keygate_route" and "doctor" in out["hint"], (st, out)

# malformed Content-Length is a 400 naming the header, not a misleading 413
s = socket.create_connection(("127.0.0.1", 18122), timeout=5)
s.sendall(b"POST /v1/charges HTTP/1.1\r\nHost: x\r\nContent-Length: banana\r\n"
          b"Authorization: Bearer " + tok.encode() + b"\r\n\r\n")
resp = b""
while b"invalid_content_length" not in resp:
    chunk = s.recv(4096)
    if not chunk:
        break
    resp += chunk
resp = resp.decode(errors="replace"); s.close()
assert " 400 " in resp.splitlines()[0] and "invalid_content_length" in resp, resp[:300]
assert "X-Keygate-Request-Id:" in resp, resp[:300]

# oversize 413 (early refusal, before handle) also carries header == body id
kg3 = Keygate({"upstream": "http://127.0.0.1:18121", "max_request_bytes": 64,
               "allow": [{"method": "POST", "prefix": "/v1/"}]},
              "real-secret-xyz", audit_path="/tmp/kg-err3-audit.jsonl")
srv3 = make_server(kg3, "127.0.0.1", 18124)
threading.Thread(target=srv3.serve_forever, daemon=True).start()
st, _, out = http("POST", "/keygate/register", body=b"{}", port=18124)
st, hdrs, out = http("POST", "/v1/charges", out["dummy_token"], b"x" * 300, port=18124)
assert st == 413 and out["code"] == "request_too_large", (st, out)
assert hdrs.get("X-Keygate-Request-Id") == out["request_id"], (out, hdrs)

# 429 tells the caller exactly when to retry: body field + Retry-After header agree
for _ in range(3):
    http("GET", "/v1/charges", tok)
st, hdrs, out = http("GET", "/v1/charges", tok)
assert st == 429 and out["code"] == "rate_limit", (st, out)
assert 1 <= out["retry_after_seconds"] <= 60, out
assert int(hdrs["Retry-After"]) == out["retry_after_seconds"], (hdrs, out)
assert str(out["retry_after_seconds"]) in out["hint"], out

# CLI surfaces code + hint on register failure (allowlist-denied gateway),
# instead of dropping the next step the gateway sent
kg2 = Keygate({"upstream": "http://127.0.0.1:18121", "allowed_identities": ["mch_someone_else"]},
              "real-secret-xyz", audit_path="/tmp/kg-err2-audit.jsonl")
srv2 = make_server(kg2, "127.0.0.1", 18123)
threading.Thread(target=srv2.serve_forever, daemon=True).start()
CLI = [sys.executable, os.path.join(os.path.dirname(__file__), "..", "src", "keygate_cli.py")]
env = {**os.environ, "KEYGATE_URL": "http://127.0.0.1:18123", "KEYGATE_TOKEN_FILE": "/tmp/kg-err-token"}
r = subprocess.run(CLI + ["register"], env=env, capture_output=True, text=True)
assert r.returncode == 1 and "identity_not_allowed" in r.stderr and "ask the operator" in r.stderr, (r.stdout, r.stderr)
# ensure_token path (run) must not mask an allowlist deny as a fresh-register loop
r = subprocess.run(CLI + ["run", "--", sys.executable, "-c", "pass"], env=env, capture_output=True, text=True)
assert r.returncode == 1 and "identity_not_allowed" in r.stderr, (r.stdout, r.stderr)
# check prints the stable code next to the plain message
open("/tmp/kg-err-token", "w").write("dmy_deadbeef")
env["KEYGATE_URL"] = "http://127.0.0.1:18122"
r = subprocess.run(CLI + ["check"], env=env, capture_output=True, text=True)
assert r.returncode == 1 and "unknown_token" in r.stdout and "keygate register" in r.stdout, (r.stdout, r.stderr)
print("test_errors PASS")
