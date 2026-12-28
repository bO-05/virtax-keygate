"""External audit anchor: a wholesale chain rewrite must fail.

The hash chain alone cannot stop a host operator who rewrites the whole
file consistently. An anchor (head hash + record count) copied somewhere
that operator cannot rewrite can: verify requires the anchored head to
still be the prefix of today's log, however much it grew since.
"""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from keygate import Keygate, verify_audit

ROOT = os.path.join(os.path.dirname(__file__), "..")
SCRIPT = os.path.join(ROOT, "scripts", "audit_anchor.py")
d = tempfile.mkdtemp()
audit = os.path.join(d, "audit.jsonl")
anchor = os.path.join(d, "anchor.json")
kg = Keygate({"state_path": os.path.join(d, "state.json")}, "s3cret-value",
             audit_path=audit)
kg.audit(event="gateway_start", bindings_loaded=0)
kg.audit(event="deny", reason="route_not_allowlisted",
         identity="addr:10.0.0.1", method="GET", path="/admin/keys")

def run(*args):
    return subprocess.run([sys.executable, SCRIPT, *args],
                          capture_output=True, text=True)

# create: anchor carries head+count, never secret/dummy material
r = run("create", audit, "--out", anchor, "--label", "demo-host")
assert r.returncode == 0, r
a = json.load(open(anchor))
assert a["kind"] == "keygate-audit-anchor" and a["records"] == 2, a
assert len(a["head_hash"]) == 64 and a["label"] == "demo-host", a
assert "s3cret-value" not in open(anchor).read()
# refuse to clobber an existing anchor copy by accident
r = run("create", audit, "--out", anchor)
assert r.returncode == 2 and "exists" in r.stderr, r

# log grows after anchoring: prefix still matches, verify passes
kg.audit(event="allow", identity="addr:10.0.0.1", method="GET",
         path="/v1/charges", status=200)
r = run("verify", audit, anchor)
assert r.returncode == 0 and "ANCHOR OK" in r.stdout, r
assert "grew by 1" in r.stdout, r

# wholesale rewrite: same shape, identity changed, chain internally OK...
lines = [json.loads(x) for x in open(audit)]
for rec in lines:
    if rec.get("identity"):
        rec["identity"] = "addr:evil"
    rec.pop("hash", None); rec.pop("prev", None)
d2 = tempfile.mkdtemp()
audit2 = os.path.join(d2, "audit.jsonl")
kg2 = Keygate({"state_path": os.path.join(d2, "state.json")}, "s3cret-value",
              audit_path=audit2)
for rec in lines:
    rec.pop("ts", None)
    kg2.audit(**rec)
ok, n, err = verify_audit(audit2)
assert ok and n == 3, (ok, n, err)  # chain alone calls the rewrite fine
r = run("verify", audit2, anchor)
assert r.returncode == 1 and "ANCHOR BROKEN" in r.stdout, r

# truncation below the anchored count fails too
open(audit2, "w").write("\n".join(open(audit).read().splitlines()[:1]) + "\n")
r = run("verify", audit2, anchor)
assert r.returncode == 1 and "ANCHOR BROKEN" in r.stdout, r

# broken chain / missing files are loud, never an empty healthy anchor
bad = os.path.join(d, "bad.jsonl")
open(bad, "w").write('{"event":"x","prev":"genesis","hash":"deadbeef"}\n')
r = run("create", bad, "--out", os.path.join(d, "a2.json"))
assert r.returncode == 1 and "broken" in (r.stdout + r.stderr), r
r = run("create", os.path.join(d, "nope.jsonl"), "--out",
        os.path.join(d, "a3.json"))
assert r.returncode == 2, r
r = run("verify", audit, os.path.join(d, "nope.json"))
assert r.returncode == 2, r
# tampered anchor shape refused
open(os.path.join(d, "fake.json"), "w").write('{"kind":"other"}')
r = run("verify", audit, os.path.join(d, "fake.json"))
assert r.returncode == 2, r

print("audit anchor OK: rewrite + truncation caught, growth allowed")

# watch (cron one-shot): anchors only on change, verifies previous first
wd = os.path.join(d, "anchors")
r = run("watch", audit, "--dir", wd, "--label", "demo-host")
assert r.returncode == 0 and "anchored" in r.stdout, r
files = sorted(os.listdir(wd))
assert len(files) == 1 and files[0].startswith("anchor-"), files
r = run("watch", audit, "--dir", wd)
assert r.returncode == 0 and "unchanged" in r.stdout, r
assert sorted(os.listdir(wd)) == files  # no duplicate anchor spam
kg.audit(event="allow", identity="addr:10.0.0.1", method="GET",
         path="/v1/charges", status=200)
r = run("watch", audit, "--dir", wd)
assert r.returncode == 0 and "anchored" in r.stdout, r
files2 = sorted(os.listdir(wd))
assert len(files2) == 2, files2
newest = json.load(open(os.path.join(wd, files2[-1])))
assert newest["records"] == 4 and newest["prev_anchor_records"] == 3, newest
# rewritten history: watch refuses to anchor over a broken previous anchor
r = run("watch", audit2, "--dir", wd)
assert r.returncode == 1 and "ANCHOR BROKEN" in r.stdout, r
assert sorted(os.listdir(wd)) == files2
print("audit anchor watch OK: cron anchors on change only, refuses rewrite")
