import json, os, stat, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from keygate import Keygate, verify_audit, unresolved_intents

d = tempfile.mkdtemp()
audit = os.path.join(d, "audit.jsonl")
state = os.path.join(d, "state.json")
cfg = {"state_path": state}

# fresh -> loaded; state file 0600
kg = Keygate(cfg, "s", audit_path=audit)
assert kg.state_status == "fresh", kg.state_status
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.0.0.1")
tok = out["dummy_token"]
assert stat.S_IMODE(os.stat(state).st_mode) == 0o600
kg = Keygate(cfg, "s", audit_path=audit)
assert kg.state_status == "loaded" and len(kg.bindings) == 1
st, out = kg.handle("GET", "/keygate/whoami", {}, b"", "10.0.0.1")
assert out["state_status"] == "loaded" and out["audit_records"] >= 1, out

# corrupt state: quarantined loudly, old token fails closed, register works
open(state, "w").write('{"bindings": {"abc": ')
kg = Keygate(cfg, "s", audit_path=audit)
assert kg.state_status.startswith("quarantined:"), kg.state_status
assert os.path.exists(os.path.join(d, kg.state_status.split(":", 1)[1]))
st, out = kg.handle("GET", "/keygate/check",
                    {"authorization": "Bearer " + tok}, b"", "10.0.0.1")
assert out["valid"] is False and out["code"] == "unknown_token", out
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.0.0.1")
assert st == 200, out

# malformed entries dropped+counted, valid kept, no crash
data = json.load(open(state))
data["bindings"]["deadbeef"] = {"created": 1}
data["bindings"]["cafef00d"] = "not-a-dict"
json.dump(data, open(state, "w"))
kg = Keygate(cfg, "s", audit_path=audit)
assert kg.state_status == "loaded+dropped:2", kg.state_status
st, out = kg.handle("POST", "/keygate/register", {}, b"", "10.0.0.2")
assert st == 200, out

# crash mid-audit-append: non-JSON tail truncated, chain resumes + verifies
with open(audit, "a") as f:
    f.write('{"event":"allow","req":"x","prev":"')
kg = Keygate(cfg, "s", audit_path=audit)
assert kg.audit_tail_recovered_bytes > 0, kg.audit_tail_recovered_bytes
kg.audit(event="register", identity="addr:10.0.0.1")
ok, n, err = verify_audit(audit)
assert ok, (ok, n, err)

# tampered complete record: refuse to append onto a broken chain
lines = open(audit).read().splitlines()
rec = json.loads(lines[0]); rec["identity"] = "addr:evil"
lines[0] = json.dumps(rec, sort_keys=True)
open(audit, "w").write("\n".join(lines) + "\n")
try:
    Keygate(cfg, "s", audit_path=audit)
    raise AssertionError("tampered audit chain was accepted")
except RuntimeError as e:
    assert "refusing to append" in str(e), e

# audit write failure must not leave a permanent prev gap
audit2 = os.path.join(d, "a2.jsonl")
kg = Keygate({"state_path": os.path.join(d, "s2.json")}, "s", audit_path=audit2)
kg.audit(event="register", identity="x")
kg.audit_path = os.path.join(d, "nope", "a.jsonl")
kg.audit(event="register", identity="y")
assert kg.audit_write_failures == 1
kg.audit_path = audit2
kg.audit(event="register", identity="z")
ok, n, err = verify_audit(audit2)
assert ok and n == 2, (ok, n, err)

# unresolved forward_intent: crash mid-forward is listable by req id
audit3 = os.path.join(d, "a3.jsonl")
kg = Keygate({"state_path": os.path.join(d, "s3.json")}, "s", audit_path=audit3)
kg.audit(event="forward_intent", req="done1", identity="x", path="/v1/charges")
kg.audit(event="allow", req="done1", identity="x", path="/v1/charges")
kg.audit(event="forward_intent", req="stuck1", identity="x", path="/v1/charges")
assert unresolved_intents(audit3) == ["stuck1"]
r = subprocess.run([sys.executable, os.path.join(
    os.path.dirname(__file__), "..", "src", "keygate.py"),
    "--verify-audit", audit3], capture_output=True, text=True)
assert r.returncode == 0 and "stuck1" in r.stdout, (r.returncode, r.stdout)

# overlapping instances (old+new during redeploy) keep one chain
audit4 = os.path.join(d, "a4.jsonl")
ka = Keygate({"state_path": os.path.join(d, "s4.json")}, "s", audit_path=audit4)
kb = Keygate({"state_path": os.path.join(d, "s4.json")}, "s", audit_path=audit4)
ka.audit(event="register", identity="a")
kb.audit(event="register", identity="b")
ka.audit(event="register", identity="a")
ok, n, err = verify_audit(audit4)
assert ok and n == 3, (ok, n, err)

# named-but-missing config refuses start (exit 2), never silent defaults
env = dict(os.environ, REAL_SECRET="s")
r = subprocess.run([sys.executable, os.path.join(
    os.path.dirname(__file__), "..", "src", "keygate.py"),
    "--config=" + os.path.join(d, "missing.json")],
    capture_output=True, text=True, env=env)
assert r.returncode == 2 and "refusing to start" in r.stderr, (r.returncode, r.stderr)

print("ALL RESTART TESTS PASS")
