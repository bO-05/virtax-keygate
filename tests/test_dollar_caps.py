"""Dollar caps: a runaway/forked machine must stop at a money bound.

Rate caps bound calls per minute, not spend: a fork minting identities
at 60/min each still burns the real key's budget all day. The operator
sets a flat estimated cost per forwarded call plus a per-machine and a
gateway-wide dollar budget. The charge is reserved BEFORE forwarding
(the upstream may bill even when the reply is lost) and persisted, so
neither a gateway restart nor a fresh fork identity resets spend.
Denied routes never charge. A budget with no cost-per-call is a
configuration lie and refuses to start.
"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from keygate import Keygate
import operator_page

d = tempfile.mkdtemp()
os.environ["KEYGATE_OPERATOR_TOKEN"] = "operator-test-token-123"
# Upstream port 9 is unreachable: calls that pass the budget get 502,
# calls stopped by the budget get 429 and never reach upstream.
cfg = {"upstream": "http://127.0.0.1:9",
       "allow": [{"method": "GET", "prefix": "/v1/"}],
       "cost_per_call_usd": 0.10,
       "budget_usd_per_machine": 0.30,
       "budget_usd_total": 0.40,
       "state_path": os.path.join(d, "state.json")}
kg = Keygate(cfg, "real-secret-value", audit_path=os.path.join(d, "audit.jsonl"))

def reg(ip):
    st, out = kg.handle("POST", "/keygate/register", {}, b"", ip)
    assert st == 200, out
    return out

def call(tok, ip, path="/v1/charges"):
    return kg.handle("GET", path, {"authorization": "Bearer " + tok}, b"", ip)

a = reg("10.64.0.1")
# A denied route is free: no charge for what never forwards.
st, out = call(a["dummy_token"], "10.64.0.1", "/admin/keys")
assert st == 403 and out["code"] == "route_not_allowlisted", (st, out)
st, who = kg.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert who["spent_usd_this_machine"] == 0, who
assert who["cost_per_call_usd"] == 0.10, who
assert who["budget_usd_per_machine"] == 0.30, who
assert who["budget_usd_total"] == 0.40, who

# Three calls fit the $0.30 machine budget (502 = reached upstream).
for i in range(3):
    st, out = call(a["dummy_token"], "10.64.0.1")
    assert st == 502, (i, st, out)
# The fourth would exceed it: stopped before upstream, plain reason.
st, out = call(a["dummy_token"], "10.64.0.1")
assert st == 429 and out["code"] == "budget_exceeded", (st, out)
assert out["spent_usd"] == 0.30 and out["budget_usd"] == 0.30, out
assert "operator" in out["hint"], out

# A fork (new identity) gets its own machine budget but cannot multiply
# the gateway-wide total: $0.40 total, $0.30 spent, one $0.10 call fits.
b = reg("10.64.0.2")
st, out = call(b["dummy_token"], "10.64.0.2")
assert st == 502, (st, out)
st, out = call(b["dummy_token"], "10.64.0.2")
assert st == 429 and out["code"] == "budget_exceeded_total", (st, out)
assert out["spent_usd"] == 0.40 and out["budget_usd"] == 0.40, out

# Spend survives a gateway restart: no reset by redeploy.
kg2 = Keygate(cfg, "real-secret-value", audit_path=os.path.join(d, "audit.jsonl"))
st, who = kg2.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert who["spent_usd_this_machine"] == 0.30, who
assert who["spent_usd_total"] == 0.40, who
st, out = kg2.handle("GET", "/v1/charges",
                     {"authorization": "Bearer " + a["dummy_token"]},
                     b"", "10.64.0.1")
assert st == 429 and out["code"] == "budget_exceeded", (st, out)

# Audit carries the money trail; operator page says it in plain words.
raw = open(os.path.join(d, "audit.jsonl")).read()
assert '"budget_exceeded"' in raw and '"cost_usd": 0.1' in raw, raw[-800:]
assert "spent its dollar budget" in operator_page.plain_reason("budget_exceeded")
assert "gateway-wide dollar budget" in operator_page.plain_reason(
    "budget_exceeded_total")

# A budget without a cost per call would never trip: refuse to start.
for bad in ({"budget_usd_per_machine": 5},
            {"budget_usd_total": 5, "cost_per_call_usd": 0},
            {"cost_per_call_usd": -0.01},
            {"budget_usd_per_machine": -1, "cost_per_call_usd": 0.1},
            {"cost_per_call_usd": "ten cents"}):
    try:
        Keygate({"upstream": "http://127.0.0.1:9",
                 "allow": [{"method": "GET", "prefix": "/v1/"}],
                 "state_path": os.path.join(d, "bad.json"), **bad},
                "real-secret-value",
                audit_path=os.path.join(d, "bad-audit.jsonl"))
        raise AssertionError(f"bad budget config accepted: {bad!r}")
    except ValueError:
        pass


# Operator spend-reset: the only way spend goes back to zero. A machine
# dummy must never reset its own budget (that would undo the cap).
st, out = kg2.handle("POST", "/keygate/operator/reset-spend",
                     {"authorization": "Bearer " + a["dummy_token"]},
                     json.dumps({"identity": a["identity"]}).encode(),
                     "10.64.0.1")
assert st == 403 and out["code"] == "operator_unauthorized", (st, out)
op = {"authorization": "Bearer operator-test-token-123"}
st, out = kg2.handle("POST", "/keygate/operator/reset-spend", op,
                     json.dumps({"identity": 123}).encode(), "10.64.0.9")
assert st == 400 and out["code"] == "invalid_operator_request", (st, out)
st, out = kg2.handle("POST", "/keygate/operator/reset-spend", op,
                     json.dumps({"identity": a["identity"]}).encode(),
                     "10.64.0.9")
assert st == 200 and out["cleared_usd"] == 0.30, (st, out)
assert out["spent_usd_total"] == 0.10, out  # fork b's spend untouched
st, out = kg2.handle("GET", "/v1/charges",
                     {"authorization": "Bearer " + a["dummy_token"]},
                     b"", "10.64.0.1")
assert st == 502, (st, out)  # budget room again, reached upstream
st, out = kg2.handle("POST", "/keygate/operator/reset-spend", op,
                     b"{}", "10.64.0.9")
assert st == 200 and out["scope"] == "all" and out["cleared_usd"] == 0.20, (st, out)
assert out["spent_usd_total"] == 0, out
kg2b = Keygate(cfg, "real-secret-value",
               audit_path=os.path.join(d, "audit.jsonl"))
st, who = kg2b.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.1")
assert who["spent_usd_total"] == 0, who  # reset persists, not in-memory
assert '"operator_reset_spend"' in open(os.path.join(d, "audit.jsonl")).read()

# No budget configured = unbounded, stated as 0 in whoami (never silent).
kg3 = Keygate({"upstream": "http://127.0.0.1:9",
               "allow": [{"method": "GET", "prefix": "/v1/"}],
               "state_path": os.path.join(d, "plain.json")},
              "real-secret-value", audit_path=os.path.join(d, "plain.jsonl"))
st, who = kg3.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.3")
assert who["budget_usd_per_machine"] == 0 and who["budget_usd_total"] == 0, who
assert who["cost_per_call_usd"] == 0, who

# Budget window: "$1 a day", not "$1 forever". With
# budget_window_seconds set, spend clears itself when the window rolls
# (audited), the denial says when budget returns, and the anchor
# persists so a restart cannot shift the window. No window = the
# operator-only reset above, unchanged.
import time as _time
wcfg = dict(cfg, budget_window_seconds=3600,
            state_path=os.path.join(d, "window.json"))
kgw = Keygate(wcfg, "real-secret-value",
              audit_path=os.path.join(d, "window.jsonl"))
w = reg_w = None
st, w = kgw.handle("POST", "/keygate/register", {}, b"", "10.64.0.7")
assert st == 200, w
for i in range(3):
    st, out = kgw.handle("GET", "/v1/charges",
                         {"authorization": "Bearer " + w["dummy_token"]},
                         b"", "10.64.0.7")
    assert st == 502, (i, st, out)
st, out = kgw.handle("GET", "/v1/charges",
                     {"authorization": "Bearer " + w["dummy_token"]},
                     b"", "10.64.0.7")
assert st == 429 and out["code"] == "budget_exceeded", (st, out)
assert 0 < out["retry_after_seconds"] <= 3600, out
assert "resets in" in out["hint"], out
st, who = kgw.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.7")
assert who["budget_window_seconds"] == 3600, who
assert 0 < who["budget_resets_in_seconds"] <= 3600, who
# Window rolls: spend clears without the operator, audited.
kgw.spend_window_started_at = _time.time() - 3601
st, out = kgw.handle("GET", "/v1/charges",
                     {"authorization": "Bearer " + w["dummy_token"]},
                     b"", "10.64.0.7")
assert st == 502, (st, out)  # fresh window, reached upstream
st, who = kgw.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.7")
assert who["spent_usd_this_machine"] == 0.10, who
assert '"budget_window_reset"' in open(
    os.path.join(d, "window.jsonl")).read()
# Anchor persists across restart (no window-shifting by redeploy).
kgw2 = Keygate(wcfg, "real-secret-value",
               audit_path=os.path.join(d, "window.jsonl"))
st, who = kgw2.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.7")
assert who["spent_usd_this_machine"] == 0.10, who
assert 3500 < who["budget_resets_in_seconds"] <= 3600, who
# A window with no budget bounds nothing: refuse to start.
for bad in ({"budget_window_seconds": 3600},
            {"budget_window_seconds": -5, "cost_per_call_usd": 0.1,
             "budget_usd_total": 1},
            {"budget_window_seconds": "daily", "cost_per_call_usd": 0.1,
             "budget_usd_total": 1}):
    try:
        Keygate({"upstream": "http://127.0.0.1:9",
                 "allow": [{"method": "GET", "prefix": "/v1/"}],
                 "state_path": os.path.join(d, "badw.json"), **bad},
                "real-secret-value",
                audit_path=os.path.join(d, "badw.jsonl"))
        raise AssertionError(f"bad window config accepted: {bad!r}")
    except ValueError:
        pass


# Rate-limited calls never forward, so they must never charge either
# (found live 2026-12-27: 90 allowed + 10 rate-limited = $1.00 cleared).
rcfg = {"upstream": "http://127.0.0.1:9",
        "allow": [{"method": "GET", "prefix": "/v1/"}],
        "cost_per_call_usd": 0.10, "budget_usd_per_machine": 10.0,
        "rate_limit_per_min": 2,
        "state_path": os.path.join(d, "rate-state.json")}
kgr = Keygate(rcfg, "real-secret-value",
              audit_path=os.path.join(d, "rate.jsonl"))
st, out = kgr.handle("POST", "/keygate/register", {}, b"", "10.64.0.9")
assert st == 200, out
tok = out["dummy_token"]
for _ in range(2):
    st, _ = kgr.handle("GET", "/v1/charges",
                       {"authorization": "Bearer " + tok}, b"", "10.64.0.9")
    assert st == 502, st  # passed budget+rate, upstream unreachable
st, out = kgr.handle("GET", "/v1/charges",
                     {"authorization": "Bearer " + tok}, b"", "10.64.0.9")
assert st == 429 and out["code"] == "rate_limit", (st, out)
st, who = kgr.handle("GET", "/keygate/whoami", {}, b"", "10.64.0.9")
assert who["spent_usd_this_machine"] == 0.20, who
print("rate-limited call not charged OK")

print("ALL TESTS PASS")
