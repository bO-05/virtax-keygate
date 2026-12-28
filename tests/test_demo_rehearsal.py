"""Demo rehearsal one-command: the storyboard story, locally, asserted.

Runs scripts/demo_rehearsal.py end to end against the real gateway code
with a fake upstream and fake local identities. This is a rehearsal,
not live-cluster proof, and the output must say so. The operator page
must come from the rehearsal's own audit file (both machine cards,
REVOKED fork, plain reasons), never from sample demo records, and no
secret, dummy, or hash material may reach stdout or the page.
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.join(os.path.dirname(__file__), "..")
SCRIPT = os.path.join(ROOT, "scripts", "demo_rehearsal.py")

fails = []
def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name
          + (f"  {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

check("scripts/demo_rehearsal.py exists", os.path.exists(SCRIPT))

with tempfile.TemporaryDirectory() as d:
    out_page = os.path.join(d, "rehearsal-operator.html")
    proc = subprocess.run(
        [sys.executable, SCRIPT, "--out", out_page],
        cwd=ROOT, capture_output=True, text=True, timeout=120)
    out = proc.stdout + proc.stderr
    check("rehearsal exits 0", proc.returncode == 0, out[-1500:])
    check("labelled LOCAL REHEARSAL, not live-cluster proof",
          "LOCAL REHEARSAL" in out and "not live-cluster proof" in out)
    for n in range(1, 9):
        check(f"beat {n} printed with a timing",
              re.search(rf"beat {n}/8 .*\(\d+(\.\d+)? ?m?s\)", out) is not None,
              out[-1500:])
    for code in ("token_bound_to_other_machine", "route_not_allowlisted",
                 "identity_revoked", "budget_exceeded"):
        check(f"deny code shown: {code}", code in out)
    check("plain story words present",
          "parent" in out and "fork" in out and "revoke" in out.lower())
    check("streaming beat: first token before upstream finished",
          "first token" in out and "before the upstream finished" in out)
    check("dollar beat: plain money bound with amounts",
          "$0.30" in out and "dollar budget" in out)
    check("no fake secret value printed",
          "fake-rehearsal-secret" not in out)
    check("no dummy token printed",
          re.search(r"dmy_[A-Za-z0-9_-]{8,}", out) is None)
    check("no audit hash printed",
          re.search(r"\b[0-9a-f]{64}\b", out) is None)
    check("operator page written to --out", os.path.exists(out_page))
    page = open(out_page).read() if os.path.exists(out_page) else ""
    check("page shows both machine cards",
          "addr:10.64.0.1" in page and "addr:10.64.0.2" in page)
    check("page shows REVOKED fork", "REVOKED" in page)
    check("page plain reasons, not only codes",
          "belongs to another machine" in page
          and "not on the allowed list" in page
          and "spent its dollar budget" in page)
    check("page is not sample demo data", "DEMO DATA" not in page)
    check("page carries no secret/dummy/hash material",
          "fake-rehearsal-secret" not in page
          and re.search(r"dmy_[A-Za-z0-9_-]{8,}", page) is None
          and re.search(r"\b[0-9a-f]{64}\b", page) is None)

print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
