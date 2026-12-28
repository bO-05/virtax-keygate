"""Operator revoke-one-machine: the kill switch must stick.

Self-revoke alone is theatre for a compromised/runaway machine: the
guest wake hook and `keygate run` auto re-register. The operator (host
side, holding KEYGATE_OPERATOR_TOKEN -- never inside a machine) revokes
ONE identity: its dummies die AND re-register is refused until the
operator unrevokes. Other machines are untouched. No operator token
configured = operator routes disabled, stated, never open.
"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
os.environ["KEYGATE_OPERATOR_TOKEN"] = "op-token-for-tests-0123456789"
from keygate import Keygate

d = tempfile.mkdtemp()
cfg = {"upstream": "http://127.0.0.1:9", "allow": [{"method": "GET", "prefix": "/v1/"}],
       "state_path": os.path.join(d, "state.json")}
kg = Keygate(cfg, "real-secret-value", audit_path=os.path.join(d, "audit.jsonl"))
OP = {"authorization": "Bearer op-token-for-tests-0123456789"}

def reg(ip):
    st, out = kg.handle("POST", "/keygate/register", {}, b"", ip)
    return st, out

st, a = reg("10.64.0.1"); assert st == 200, a
st, b = reg("10.64.0.2"); assert st == 200, b
ident_a, ident_b = a["identity"], b["identity"]

# A machine cannot operator-revoke: no token / dummy token / wrong token.
for hdrs in ({}, {"authorization": "Bearer " + a["dummy_token"]},
             {"authorization": "Bearer wrong-token-wrong-token"}):
    st, out = kg.handle("POST", "/keygate/operator/revoke", hdrs,
                        json.dumps({"identity": ident_b}).encode(), "10.64.0.1")
    assert st == 403 and out["code"] == "operator_unauthorized", (st, out)
# ...and B still works (check valid).
st, out = kg.handle("GET", "/keygate/check",
                    {"authorization": "Bearer " + b["dummy_token"]}, b"", "10.64.0.2")
assert out["valid"] is True, out

# Bad body shapes are structured, not crashes.
for body in (b"", b"not json", b"{}", b'{"identity": 3}', b'{"identity": ""}'):
    st, out = kg.handle("POST", "/keygate/operator/revoke", OP, body, "10.64.0.9")
    assert st == 400 and out["code"] == "invalid_operator_request", (body, st, out)

# Operator revokes A: dummy dies, re-register refused, forward refused.
st, out = kg.handle("POST", "/keygate/operator/revoke", OP,
                    json.dumps({"identity": ident_a}).encode(), "10.64.0.9")
assert st == 200 and out["revoked"] is True and out["identity"] == ident_a, out
assert out["revoked_tokens"] >= 1, out
st, out = kg.handle("GET", "/keygate/check",
                    {"authorization": "Bearer " + a["dummy_token"]}, b"", "10.64.0.1")
assert out["valid"] is False and out["code"] == "identity_revoked", out
st, out = reg("10.64.0.1")
assert st == 403 and out["code"] == "identity_revoked", (st, out)
st, out = kg.handle("GET", "/v1/charges",
                    {"authorization": "Bearer " + a["dummy_token"]}, b"", "10.64.0.1")
assert st == 403 and out["code"] == "identity_revoked", (st, out)
st, out = kg.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert out["revoked"] is True and out["operator_revoke"] is True, out

# Idempotent; B untouched throughout.
st, out = kg.handle("POST", "/keygate/operator/revoke", OP,
                    json.dumps({"identity": ident_a}).encode(), "10.64.0.9")
assert st == 200 and out["already_revoked"] is True, out
st, out = kg.handle("GET", "/keygate/check",
                    {"authorization": "Bearer " + b["dummy_token"]}, b"", "10.64.0.2")
assert out["valid"] is True, out

# Revocation survives gateway restart (persisted), tokens stay dead.
kg2 = Keygate(cfg, "real-secret-value", audit_path=os.path.join(d, "audit.jsonl"))
st, out = kg2.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 403 and out["code"] == "identity_revoked", (st, out)

# Unrevoke: block lifts, old dummy stays dead, fresh register works.
st, out = kg2.handle("POST", "/keygate/operator/unrevoke", OP,
                     json.dumps({"identity": ident_a}).encode(), "10.64.0.9")
assert st == 200 and out["revoked"] is False, out
st, out = kg2.handle("GET", "/keygate/check",
                     {"authorization": "Bearer " + a["dummy_token"]}, b"", "10.64.0.1")
assert out["valid"] is False, out
st, a2 = kg2.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 200 and a2["dummy_token"] != a["dummy_token"], a2

# Audit: operator actions chained, no operator token material anywhere.
raw = open(os.path.join(d, "audit.jsonl")).read()
assert "operator_revoke" in raw and "operator_unrevoke" in raw, raw[-500:]
assert "op-token-for-tests" not in raw
state = open(os.path.join(d, "state.json")).read()
assert "op-token-for-tests" not in state

# Operator page shows it in plain words.
import operator_page
page = operator_page.render([json.loads(l) for l in raw.splitlines() if l.strip()])
assert "REVOKED BY OPERATOR" in page, page[:2000]
assert "operator revoked this machine" in page

# No operator token configured: routes disabled, stated, not open.
del os.environ["KEYGATE_OPERATOR_TOKEN"]
d2 = tempfile.mkdtemp()
kg3 = Keygate({"upstream": "http://127.0.0.1:9",
               "state_path": os.path.join(d2, "state.json")},
              "real-secret-value", audit_path=os.path.join(d2, "audit.jsonl"))
st, out = kg3.handle("POST", "/keygate/operator/revoke", OP,
                     json.dumps({"identity": ident_a}).encode(), "10.64.0.9")
assert st == 403 and out["code"] == "operator_disabled", (st, out)
st, out = kg3.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert out["operator_revoke"] is False and out["revoked"] is False, out

# Weak operator token refuses to start (fail closed, like half-TLS).
os.environ["KEYGATE_OPERATOR_TOKEN"] = "short"
try:
    Keygate(cfg, "real-secret-value", audit_path=os.path.join(d, "audit.jsonl"))
    raise AssertionError("short operator token accepted")
except ValueError:
    pass
del os.environ["KEYGATE_OPERATOR_TOKEN"]
print("test_operator_revoke OK")
