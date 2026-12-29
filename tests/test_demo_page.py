"""Demo page: filmable one-screen frames, truthful live/local labels.

The 30 Dec demo is picture-first (visual demo rule): machine cards,
dummy vs real key, green allow / red deny with plain reason, audit
timeline, terminal only as proof inset. This suite pins that the
generated page tells that story in order, labels every beat live or
local honestly (revoke, streaming and cap-exhaustion denial all went
live 2026-12-27, TLS app call live 2026-12-28), carries storyboard time cues for pacing, carries
no secret/token/hash material, and stays readable on a phone.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(__file__), "..")
SCRIPT = os.path.join(ROOT, "scripts", "demo_page.py")

fails = []
def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

check("scripts/demo_page.py exists", os.path.exists(SCRIPT))
if fails:
    print(f"\n{len(fails)} FAILURES")
    sys.exit(1)

spec = importlib.util.spec_from_file_location("demo_page", SCRIPT)
demo_page = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo_page)

page = demo_page.render()

# Story order: incumbent break -> difference -> allow -> fork deny ->
# fork own dummy -> route deny -> operator revoke -> money/stream ->
# close. Each frame is a section the camera can step through.
order = ["Copy the machine", "never holds the real key",
         "ALLOWED", "token_bound_to_other_machine",
         "its own dummy", "route_not_allowlisted",
         "REVOKED BY OPERATOR", "Fork safely."]
pos = [page.find(s) for s in order]
check("frames tell the fork story in order",
      all(p >= 0 for p in pos) and pos == sorted(pos), str(pos))
check("incumbents named first (Vault/Infisical/Doppler)",
      all(n in page for n in ("Vault", "Infisical", "Doppler")))
check("dummy vs real key shown as picture, not prose only",
      "dmy_" in page and "real key" in page and 'class="card' in page)
check("allow green / deny red with plain reasons",
      "ALLOWED" in page and "DENIED" in page
      and "belongs to another machine" in page)
check("audit timeline present", "audit" in page.lower()
      and "hash-chained" in page)

# Truthful labels: what is live says live with its date; what is only
# local says local. No beat may borrow another beat's proof.
check("revoke labelled live 2026-12-27",
      "REVOKED BY OPERATOR" in page and "live 2026-12-27" in page)
check("streaming labelled live 2026-12-27",
      "stream" in page.lower() and "2026-12-27" in page)
check("cap-exhaustion denial labelled live 2026-12-27",
      "budget_exceeded" in page and "2026-12-27" in page)
check("page itself labelled as frames, not live data",
      "not live data" in page)
check("TLS labelled live 2026-12-28, plain HTTP refused, not re-staged",
      "verified HTTPS" in page and "plain HTTP refused" in page
      and "live 2026-12-28" in page)
check("fresh-host install labelled live 2026-12-28, echo limit kept",
      "fresh host" in page and "deny-all" in page
      and "echo upstream" in page)
check("real-provider Mistral proof labelled live 2026-12-29",
      "real provider" in page and "Mistral" in page
      and "2026-12-29" in page and "not a real provider yet" not in page)
check("limits stated once (explicit proxy, no teams/federation)",
      "explicit proxy" in page and "federation" in page)

# No secret material, self-contained, phone-readable, steppable.
for bad in ("sk-", "Bearer ", "operator token is", "sha256:"):
    check(f"no secret material {bad!r}", bad not in page)
check("no external assets", "http://" not in page and "https://" not in page
      and "<link" not in page and "src=" not in page)
check("mobile viewport + responsive cards",
      'name="viewport"' in page and "@media" in page)
check("keyboard stepping for filming",
      "ArrowRight" in page and "ArrowLeft" in page)
check("frame counter for the camera", 'id="counter"' in page)

# Filming time cues: storyboard beats inside the 3-minute limit, in
# order, one per frame, so the presenter can pace without a stopwatch
# script beside the camera. Last cue leaves room to close by 3:00.
cues = ["0:00", "0:20", "0:35", "1:05", "1:30", "1:55", "2:15",
        "2:40", "2:55"]
cue_pos = [page.find(f'class="cue">{c}<') for c in cues]
check("every frame carries its storyboard time cue in order",
      all(p >= 0 for p in cue_pos) and cue_pos == sorted(cue_pos),
      str(cue_pos))
check("time cues labelled as pacing, not proof",
      "time cue" in page.lower())

# CLI writes the same page to --out and prints where.
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "demo.html")
    r = subprocess.run([sys.executable, SCRIPT, "--out", out],
                       capture_output=True, text=True, timeout=60)
    check("CLI exit 0", r.returncode == 0, r.stderr[-300:])
    written = open(out).read() if os.path.exists(out) else ""
    check("CLI page matches render()", written == page)

# Screen-reader / keyboard pass (mirrors operator page): stepping
# announces the frame, sections are named, decorative arrows are
# hidden, the audit table is captioned with scoped headers, and
# smooth scrolling respects reduced-motion.
check("counter announces frame changes (aria-live)",
      'id="counter" aria-live="polite"' in page)
check("every frame section named for screen readers",
      page.count('aria-label="Frame ') == 9
      and 'aria-label="Frame 1 of 9: The break, 0:00"' in page)
check("decorative arrows hidden from screen readers",
      page.count('aria-hidden="true"') >= 5
      and '&rarr;' not in page.replace(
          '<span aria-hidden="true">&rarr;</span>', ''))
check("audit table captioned with scoped headers",
      '<caption>' in page and page.count('scope="col"') == 4)
check("smooth scroll respects prefers-reduced-motion",
      'prefers-reduced-motion' in page)

print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILURES'}")
sys.exit(1 if fails else 0)
