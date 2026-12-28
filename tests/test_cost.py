import glob, json, os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from keygate import Keygate, verify_audit

d = tempfile.mkdtemp(prefix="kg-cost-")
audit = os.path.join(d, "audit.jsonl")
cfg = {"upstream": "http://127.0.0.1:9",
       "allow": [{"method": "GET", "prefix": "/v1/"}],
       "max_audit_bytes": 1200, "max_audit_files": 2,
       "state_path": os.path.join(d, "state.json")}
kg = Keygate(cfg, "s3cret", worker_sock=None, audit_path=audit)
for i in range(30):
    kg.audit(event="deny", reason="probe", n=i)
archives = sorted(glob.glob(audit + ".*"))
assert 1 <= len(archives) <= 2, archives
assert os.path.getsize(audit) <= 2400, os.path.getsize(audit)
ok, n, err = verify_audit(audit)
assert ok, err
# counter tracks the current file, not lifetime appends (doctor honesty)
assert kg.audit_records == n, (kg.audit_records, n)
first = json.loads(open(audit).readline())
assert first["event"] == "audit_rotated", first
# archive tail hash == marker prev: chain continues across rotation
tail = json.loads(open(archives[-1]).read().strip().splitlines()[-1])
assert tail["hash"] == first["prev"], (tail, first)
ok, _, err = verify_audit(archives[-1])
assert ok, err
# restart resumes rotated chain without refusing
kg2 = Keygate(cfg, "s3cret", worker_sock=None, audit_path=audit)
kg2.audit(event="deny", reason="after-restart")
ok, _, err = verify_audit(audit)
assert ok, err
# malformed allow refuses at construction (main turns this into exit 2),
# never a dropped connection at request time
for bad in ([["GET", "/v1/"]], [{"method": "GET"}], [{"prefix": "/v1/"}],
            [{"method": "GET", "prefix": "v1"}], "GET /v1/"):
    try:
        Keygate({"allow": bad, "state_path": os.path.join(d, "s2.json")},
                "s3cret", worker_sock=None,
                audit_path=os.path.join(d, "a2.jsonl"))
        raise AssertionError(f"bad allow accepted: {bad!r}")
    except ValueError:
        pass
print("ALL TESTS PASS")
