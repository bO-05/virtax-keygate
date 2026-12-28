import json, os, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from keygate import Keygate, audit_report, format_audit_report

d = tempfile.mkdtemp()
audit = os.path.join(d, "audit.jsonl")
kg = Keygate({"state_path": os.path.join(d, "state.json")}, "s",
             audit_path=audit)
kg.audit(event="gateway_start", bindings_loaded=0, state_status="fresh")
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.0.0.1")
assert st == 200, out
tok = out["dummy_token"]
# route deny (real path) + allow/intent/outcome + unresolved intent
st, out = kg.handle("GET", "/admin/keys",
                    {"authorization": "Bearer " + tok}, b"", "10.0.0.1")
assert st == 403 and out["code"] == "route_not_allowlisted", out
deny_req = out["request_id"]
kg.audit(event="forward_intent", req="reqallow1", identity="addr:10.0.0.1",
         method="GET", path="/v1/charges")
kg.audit(event="allow", req="reqallow1", identity="addr:10.0.0.1",
         method="GET", path="/v1/charges", status=200, latency_ms=2.5)
kg.audit(event="forward_intent", req="reqstuck1", identity="addr:10.0.0.2",
         method="POST", path="/v1/charges")

rep = audit_report(audit)
assert rep["chain_ok"] and rep["records_total"] == 6, rep
assert rep["events"]["allow"] == 1 and rep["events"]["deny"] == 1, rep
assert rep["deny_reasons"] == {"route_not_allowlisted": 1}, rep
assert rep["identities"]["addr:10.0.0.1"] >= 3, rep
assert rep["allow_routes"] == {"GET /v1/charges": 1}, rep
assert rep["allow_latency_ms"]["p50"] == 2.5, rep
assert rep["unresolved_intents"] == ["reqstuck1"], rep
assert rep["last_gateway_start"]["state_status"] == "fresh", rep
txt = format_audit_report(rep)
for needle in ("chain OK", "denied why: route_not_allowlisted=1",
               "who (identity)", "UNRESOLVED forward_intent",
               "reqstuck1", "last gateway_start"):
    assert needle in txt, (needle, txt)
assert tok not in txt and '"hash"' not in txt

# filter by the request_id a user quotes from an error
rep = audit_report(audit, req=deny_req)
assert rep["records_selected"] == 1, rep
assert rep["matching"][0]["reason"] == "route_not_allowlisted", rep
assert rep["unresolved_intents"] == [], rep
# filter by identity + since window
rep = audit_report(audit, identity="addr:10.0.0.2")
assert rep["records_selected"] == 1 and rep["matching"][0]["req"] == "reqstuck1", rep
rep = audit_report(audit, since_minutes=60, now=time.time() + 7200)
assert rep["records_selected"] == 0, rep

# missing file is loud, not an empty healthy log
try:
    audit_report(os.path.join(d, "nope.jsonl"))
    raise AssertionError("missing audit file accepted")
except FileNotFoundError:
    pass

# CLI: summary rc0, --json parseable, missing rc2, bad option rc2
src = os.path.join(os.path.dirname(__file__), "..", "src", "keygate.py")
r = subprocess.run([sys.executable, src, "--audit-report", audit,
                    "--req=" + deny_req], capture_output=True, text=True)
assert r.returncode == 0 and "route_not_allowlisted" in r.stdout, r
r = subprocess.run([sys.executable, src, "--audit-report", audit, "--json"],
                   capture_output=True, text=True)
assert r.returncode == 0 and json.loads(r.stdout)["chain_ok"], r
r = subprocess.run([sys.executable, src, "--audit-report",
                    os.path.join(d, "nope.jsonl")],
                   capture_output=True, text=True)
assert r.returncode == 2 and "no audit file" in r.stderr, r
r = subprocess.run([sys.executable, src, "--audit-report", audit, "--bogus"],
                   capture_output=True, text=True)
assert r.returncode == 2 and "unknown" in r.stderr, r

# broken chain: summary still shown but labelled untrusted, CLI rc1
lines = open(audit).read().splitlines()
rec = json.loads(lines[1]); rec["identity"] = "addr:evil"
lines[1] = json.dumps(rec, sort_keys=True)
open(audit, "w").write("\n".join(lines) + "\n")
rep = audit_report(audit)
assert not rep["chain_ok"] and "untrusted" in format_audit_report(rep), rep
r = subprocess.run([sys.executable, src, "--audit-report", audit],
                   capture_output=True, text=True)
assert r.returncode == 1 and "BROKEN" in r.stdout, r

# whoami exposes audit health
st, out = kg.handle("GET", "/keygate/whoami", {}, b"", "10.0.0.1")
assert out["audit_write_failures"] == 0 and out["audit_records"] >= 6, out
print("test_audit_report PASS")
