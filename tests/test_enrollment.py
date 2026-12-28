"""Operator enrollment: secure-default registration a fork can still use.

Registration used to be open by default in a fresh render, and the
allowlist alternative meant editing config + restarting for every new
machine/fork (whose id does not exist until it is created). Now a fresh
render is deny-all (allowed_identities = []) unless the operator
explicitly picks --open-registration or pre-lists --allowed-identity,
and the operator enrolls each machine/fork live from the host:
POST /keygate/operator/allow {identity}. A machine dummy cannot enroll
anyone; an unenrolled machine cannot register or spend; enrollment
persists across a gateway restart; unallow removes it again.
"""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from keygate import Keygate

ROOT = os.path.join(os.path.dirname(__file__), "..")
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name
          + (f" ({detail})" if detail and not ok else ""))
    if not ok:
        fails.append(name)


os.environ["KEYGATE_OPERATOR_TOKEN"] = "operator-token-0123456789"
tmp = tempfile.mkdtemp(prefix="kg-enroll-")
cfg = {"upstream": "https://api.example.com",
       "allow": [{"method": "GET", "prefix": "/v1/"}],
       "allowed_identities": [],
       "state_path": os.path.join(tmp, "state.json")}


def build():
    return Keygate(dict(cfg), "real-secret-0123456789", worker_sock=None,
                   audit_path=os.path.join(tmp, "audit.jsonl"))


kg = build()
# Address identity in local dev: src_ip is the identity.
code, out = kg.handle("POST", "/keygate/register", {}, b"", "10.0.0.9")
check("unenrolled machine cannot register (deny-all default)",
      code == 403 and out.get("code") == "identity_not_allowed", f"{code} {out}")
# Stranger friction (2026-12-28 export sim): the deny hint is the first
# enroll instruction a new operator sees; it must be copy-paste runnable
# on the host (script path + token env), not a bare filename.
check("deny hint is a runnable host enroll command",
      "KEYGATE_OPERATOR_TOKEN=" in out.get("hint", "")
      and "python3 scripts/operator_revoke.py allow addr:10.0.0.9" in out.get("hint", ""),
      f"hint={out.get('hint')}")

code, out = kg.handle(
    "POST", "/keygate/operator/allow",
    {"authorization": "Bearer dmy_whatever"},
    json.dumps({"identity": "addr:10.0.0.9"}).encode(), "10.0.0.9")
check("machine dummy cannot enroll itself",
      code == 403 and out.get("code") == "operator_unauthorized", f"{code} {out}")

code, out = kg.handle(
    "POST", "/keygate/operator/allow",
    {"authorization": "Bearer operator-token-0123456789"},
    json.dumps({"identity": "addr:10.0.0.9"}).encode(), "127.0.0.1")
check("operator enrolls the fork/machine live",
      code == 200 and out.get("allowed") is True, f"{code} {out}")

code, out = kg.handle("POST", "/keygate/register", {}, b"", "10.0.0.9")
check("enrolled machine registers its own dummy",
      code == 200 and out.get("dummy_token", "").startswith("dmy_"),
      f"{code} {out}")
dummy = out.get("dummy_token", "")

code, out = kg.handle("POST", "/keygate/register", {}, b"", "10.0.0.10")
check("unrelated unenrolled machine still denied",
      code == 403 and out.get("code") == "identity_not_allowed", f"{code} {out}")

# Parent dummy presented by the unrelated machine: fork guard unchanged.
code, out = kg.handle("GET", "/keygate/check",
                      {"authorization": "Bearer " + dummy}, b"", "10.0.0.10")
check("parent dummy in another machine denied",
      out.get("valid") is False, f"{code} {out}")

# Persistence: a fresh gateway object on the same state keeps enrollment.
kg2 = build()
code, out = kg2.handle("GET", "/keygate/whoami", {}, b"", "10.0.0.9")
check("enrollment persists across restart",
      out.get("registration") == "allowlist" and out.get("allowed") is True,
      f"{code} {out}")

code, out = kg2.handle(
    "POST", "/keygate/operator/unallow",
    {"authorization": "Bearer operator-token-0123456789"},
    json.dumps({"identity": "addr:10.0.0.9"}).encode(), "127.0.0.1")
check("operator unallows", code == 200 and out.get("allowed") is False,
      f"{code} {out}")
code, out = kg2.handle("POST", "/keygate/register", {}, b"", "10.0.0.9")
check("unallowed machine cannot register again",
      code == 403 and out.get("code") == "identity_not_allowed", f"{code} {out}")

# Open mode: enrollment is meaningless and must say so, not pretend.
cfg_open = dict(cfg, state_path=os.path.join(tmp, "state2.json"))
del cfg_open["allowed_identities"]
kg3 = Keygate(cfg_open, "real-secret-0123456789", worker_sock=None,
              audit_path=os.path.join(tmp, "audit2.jsonl"))
code, out = kg3.handle(
    "POST", "/keygate/operator/allow",
    {"authorization": "Bearer operator-token-0123456789"},
    json.dumps({"identity": "addr:10.0.0.9"}).encode(), "127.0.0.1")
check("allow in open mode refused plainly (registration_open)",
      code == 409 and out.get("code") == "registration_open", f"{code} {out}")

# fresh_cluster: deny-all by default, explicit open opt-out, pre-list.
with tempfile.TemporaryDirectory() as td:
    def render(*extra):
        out_p = os.path.join(td, "cluster.toml")
        if os.path.exists(out_p):
            os.remove(out_p)
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts", "fresh_cluster.py"),
             "--ssh", "op@myhost", "--at", "10.0.0.5",
             "--upstream", "https://api.example.com", "--out", out_p, *extra],
            capture_output=True, text=True)
        text = open(out_p).read() if os.path.exists(out_p) else ""
        return proc, text

    proc, text = render()
    check("fresh render defaults deny-all until enrolled",
          proc.returncode == 0 and "allowed_identities = []" in text
          and "KEYGATE_OPERATOR_TOKEN=" in proc.stdout
          and "python3 scripts/operator_revoke.py allow <identity>" in proc.stdout,
          f"rc={proc.returncode} out={proc.stdout[-200:]} err={proc.stderr[:200]}")
    out_s = proc.stdout
    check("printed next steps in working order: rehearse, whoami, enroll, doctor",
          -1 < out_s.find("fresh_boot_rehearsal.py") < out_s.find("keygate whoami")
          < out_s.find("operator_revoke.py allow") < out_s.find("keygate doctor --wait"),
          f"out={out_s[-400:]}")
    proc, text = render("--allowed-identity", "mch_abc123")
    check("fresh render pre-lists an identity",
          proc.returncode == 0 and 'allowed_identities = ["mch_abc123"]' in text,
          f"rc={proc.returncode} err={proc.stderr[:200]}")
    proc, text = render("--open-registration")
    check("fresh render open only when explicitly chosen",
          proc.returncode == 0 and "allowed_identities" not in text
          and "open" in proc.stdout.lower(),
          f"rc={proc.returncode} err={proc.stderr[:200]}")
    proc, text = render("--open-registration", "--allowed-identity", "mch_x")
    check("open + pre-list together refused",
          proc.returncode == 2 and not text, f"rc={proc.returncode}")

print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
