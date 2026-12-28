"""Backup/restore (atomic queue): lose the host, keep the bindings.

Vault/Infisical/Doppler survive a lost host because state is backed
up. Keygate's durable state is two files -- bindings/revocations/spend
(state) and the hash-chained audit log -- and until now copying them
was folklore. scripts/backup_restore.py bundles both (plus rotated
audit archives) with a sha256 manifest, refuses to back up a broken
audit chain or corrupt state, and refuses to restore anything whose
hashes, chain, or state shape do not verify -- before touching the
live files. The real secret is never in the bundle (it lives in the
secret store); dummy tokens appear only as their stored hashes, so
the bundle is still credential material: 0700 dir, 0600 files.
"""
import json, os, stat, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["KEYGATE_OPERATOR_TOKEN"] = "op-token-for-tests-0123456789"
from keygate import Keygate, verify_audit

ROOT = os.path.join(os.path.dirname(__file__), "..")
SCRIPT = os.path.join(ROOT, "scripts", "backup_restore.py")
OP = {"authorization": "Bearer " + os.environ["KEYGATE_OPERATOR_TOKEN"]}
d = tempfile.mkdtemp(prefix="kg-backup-")
state = os.path.join(d, "state.json")
audit = os.path.join(d, "audit.jsonl")
cfg = {"upstream": "http://127.0.0.1:9",
       "allow": [{"method": "GET", "prefix": "/v1/"}],
       "cost_per_call_usd": 0.01, "state_path": state}
kg = Keygate(cfg, "backup-real-secret-zzz", audit_path=audit)
st, a = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 200, a
st, b = kg.handle("POST", "/keygate/register", {}, b"", "10.64.0.2")
assert st == 200, b
# Revoke A and charge B some spend, so restore must bring back all three
# kinds of state, not just bindings.
st, out = kg.handle("POST", "/keygate/operator/revoke", OP,
                    json.dumps({"identity": a["identity"]}).encode(),
                    "10.64.0.9")
assert st == 200, out
kg.spend_micro[b["identity"]] = 123456
kg._save_state()
# A rotated audit archive beside the live log rides along.
with open(audit + ".1700000000", "w") as f:
    f.write(open(audit).read())

def run(*args):
    return subprocess.run([sys.executable, SCRIPT, *args],
                          capture_output=True, text=True)

bundle = os.path.join(d, "bundle1")
r = run("backup", "--state", state, "--audit", audit, "--out", bundle)
assert r.returncode == 0, (r.stdout, r.stderr)
assert "bindings" in r.stdout and "audit" in r.stdout, r.stdout
man = json.load(open(os.path.join(bundle, "manifest.json")))
assert man["format"] == "keygate-backup/1", man
roles = {v["role"] for v in man["files"].values()}
assert roles == {"state", "audit", "audit_archive"}, man
blob = ""
for name in os.listdir(bundle):
    blob += open(os.path.join(bundle, name)).read()
assert "backup-real-secret-zzz" not in blob
assert a["dummy_token"] not in blob and b["dummy_token"] not in blob
assert stat.S_IMODE(os.stat(bundle).st_mode) == 0o700
for name in os.listdir(bundle):
    assert stat.S_IMODE(os.stat(os.path.join(bundle, name)).st_mode) == 0o600, name

# Backup refuses to overwrite an existing bundle.
r = run("backup", "--state", state, "--audit", audit, "--out", bundle)
assert r.returncode != 0 and "exists" in (r.stdout + r.stderr), r

# Disaster: state wiped, audit truncated. Restore without --force
# refuses (targets exist); with --force it brings everything back and
# keeps pre-restore copies of the damaged files.
open(state, "w").write('{"bindings": {}}')
open(audit, "w").write("")
r = run("restore", "--from", bundle, "--state", state, "--audit", audit)
assert r.returncode != 0 and "--force" in (r.stdout + r.stderr), r
r = run("restore", "--from", bundle, "--state", state, "--audit", audit,
        "--force")
assert r.returncode == 0, (r.stdout, r.stderr)
assert os.path.exists(audit + ".1700000000")
pre = [n for n in os.listdir(d) if ".pre-restore-" in n]
assert len(pre) >= 2, os.listdir(d)
ok, n, err = verify_audit(audit)
assert ok and n > 0, (ok, n, err)
kg2 = Keygate(cfg, "backup-real-secret-zzz", audit_path=audit)
st, out = kg2.handle("GET", "/keygate/check",
                     {"authorization": "Bearer " + b["dummy_token"]},
                     b"", "10.64.0.2")
assert out["valid"] is True, out
st, out = kg2.handle("POST", "/keygate/register", {}, b"", "10.64.0.1")
assert st == 403 and out["code"] == "identity_revoked", (st, out)
assert kg2.spend_micro.get(b["identity"]) == 123456, kg2.spend_micro

# Tampered bundle: restore refuses BEFORE touching live files.
bad = os.path.join(d, "bundle-bad")
r = run("backup", "--state", state, "--audit", audit, "--out", bad)
assert r.returncode == 0, (r.stdout, r.stderr)
with open(os.path.join(bad, "state.json"), "a") as f:
    f.write(" ")
before = open(state, "rb").read()
r = run("restore", "--from", bad, "--state", state, "--audit", audit,
        "--force")
assert r.returncode != 0 and "sha256" in (r.stdout + r.stderr), r
assert open(state, "rb").read() == before

# Broken audit chain: backup refuses, no bundle left behind.
with open(audit, "a") as f:
    f.write('{"event": "forged", "prev": "x", "hash": "y"}\n')
broken = os.path.join(d, "bundle-broken")
r = run("backup", "--state", state, "--audit", audit, "--out", broken)
assert r.returncode != 0 and "chain" in (r.stdout + r.stderr), r
assert not os.path.exists(broken)

# Corrupt state: backup refuses too.
lines = open(audit).read().splitlines()[:-1]
open(audit, "w").write("\n".join(lines) + "\n")
open(state, "w").write("not json")
r = run("backup", "--state", state, "--audit", audit,
        "--out", os.path.join(d, "bundle-corrupt"))
assert r.returncode != 0 and "state" in (r.stdout + r.stderr), r

# verify subcommand: good bundle passes, tampered fails.
r = run("verify", "--from", bundle)
assert r.returncode == 0, (r.stdout, r.stderr)
r = run("verify", "--from", bad)
assert r.returncode != 0, r

print("backup/restore ok")
