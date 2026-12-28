"""Secure defaults for a stranger's first install (real-user pivot).

The gateway injects the REAL secret into the upstream call. If that
upstream is plain http on a public host, the real key crosses the
internet in cleartext -- the exact leak Keygate exists to prevent,
one hop later. Before this unit the single-upstream path was not
validated at all and multi-upstream accepted any http URL.

Rule: https anywhere; http only to loopback/private/link-local IP
literals or localhost (the demo echo, a LAN box). A public hostname
over http refuses to start unless the operator explicitly sets
allow_insecure_upstream (lab only, stated). fresh_cluster.py must
refuse to render the dangerous file in the first place.
"""
import os, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from keygate import Keygate

ROOT = os.path.join(os.path.dirname(__file__), "..")
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" ({detail})" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def build(config):
    audit = os.path.join(tempfile.mkdtemp(prefix="kg-sd-"), "audit.jsonl")
    return Keygate(config, "sk-test-secret-123456", worker_sock=None,
                   audit_path=audit)


def refused(config):
    try:
        build(config)
        return ""
    except ValueError as e:
        return str(e)


allow = [{"method": "GET", "prefix": "/v1/"}]

msg = refused({"upstream": "http://api.example.com", "allow": allow})
check("public http upstream refuses to start", "https" in msg, msg or "started")

msg = refused({"upstream": "http://8.8.8.8:8080", "allow": allow})
check("public-IP http upstream refuses to start", "https" in msg, msg or "started")

msg = refused({"upstream": "ftp://api.example.com", "allow": allow})
check("non-http(s) upstream refuses to start", bool(msg), "started")

msg = refused({"upstream": "https://user:pw@api.example.com", "allow": allow})
check("embedded credentials refuse to start", bool(msg), "started")

for url in ("https://api.example.com", "http://127.0.0.1:18080",
            "http://localhost:18080", "http://10.0.0.5:8080",
            "http://192.168.1.9", "http://169.254.169.254:9000"):
    check(f"allowed upstream starts: {url}",
          not refused({"upstream": url, "allow": allow}))

check("explicit lab opt-out starts public http",
      not refused({"upstream": "http://api.example.com", "allow": allow,
                   "allow_insecure_upstream": True}))

os.environ["KG_SD_SECRET"] = "sk-test-secret-123456"
msg = refused({"upstreams": [{"name": "openai",
                              "upstream": "http://api.example.com",
                              "secret_env": "KG_SD_SECRET",
                              "allow": allow}]})
check("multi-upstream public http refuses", "https" in msg, msg or "started")

# fresh_cluster refuses to render the dangerous file, writes nothing.
with tempfile.TemporaryDirectory() as tmp:
    out = os.path.join(tmp, "cluster.toml")
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "fresh_cluster.py"),
         "--ssh", "op@myhost", "--at", "10.0.0.5",
         "--upstream", "http://api.example.com", "--out", out],
        capture_output=True, text=True)
    check("fresh_cluster refuses public http upstream",
          proc.returncode == 2 and "https" in proc.stderr
          and not os.path.exists(out),
          f"rc={proc.returncode} err={proc.stderr.strip()[:120]}")

print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
