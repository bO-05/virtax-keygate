#!/usr/bin/env python3
"""Demo page: the fork story as filmable one-screen frames.

Vault/Infisical/Doppler hand the real secret to the machine; copy the
machine, copy the real secret. Keygate never does: the machine holds a
dummy, the gateway outside checks who asks and injects the real key
into allowed calls only, and a fork gets a new dummy.

This renders that story as large picture-first frames for the 3-minute
demo (machine cards changing state, green allow / red deny with the
plain reason, audit timeline; terminal text only as a small proof
inset). Arrow keys step frame by frame for filming; it also reads as
one scrolling page on a phone.

  python3 scripts/demo_page.py --out demo.html

Honesty rule: these are frames, not live data. Every frame carries
its own proof label -- live with its date, or local-only -- so a beat
never borrows another beat's proof. No secret, dummy value, token, or
hash material appears anywhere on the page.
"""
import argparse
import html

# Each frame: (kicker, headline, picture_html, proof_inset, proof_label,
# spoken line). Proof labels are the truth table from the README proof
# index as of 2026-12-28; update them only when a proof actually lands.
# Time cues pace the 3-minute filming (storyboard beats, last cue
# 2:55 leaves room to close by 3:00); they are pacing, not proof.
CUES = ["0:00", "0:20", "0:35", "1:05", "1:30", "1:55", "2:15",
        "2:40", "2:55"]
FRAMES = [
    ("The break",
     "They hand the real secret to the machine.",
     '<div class="strip"><div class="box"><b>Vault / Infisical / '
     'Doppler</b>store secrets safely</div><div class="arrow">'
     '<span aria-hidden="true">&rarr;</span> real key <span aria-hidden="true">&rarr;</span></div><div class="box bad-box"><b>agent '
     'machine</b>holds the real key</div></div>'
     '<p class="cap">Copy the machine and you copy the real secret '
     'with it. Snapshot it, fork it, hand it to untrusted code -- the '
     'key goes along.</p>',
     "no proof needed: this is how fetch-the-secret managers work",
     "context",
     "They store secrets safely, then hand the real secret to the "
     "machine. Copy the machine, copy the secret."),
    ("The difference",
     "The machine never holds the real key.",
     '<div class="strip"><div class="box"><b>agent machine</b>'
     '<span class="pill dummy">dmy_&hellip; dummy only</span></div>'
     '<div class="arrow"><span aria-hidden="true">&rarr;</span> asks <span aria-hidden="true">&rarr;</span></div>'
     '<div class="box gate"><b>Keygate gateway</b>outside the machine: '
     'checks who asks, injects the real key into allowed calls only'
     '</div><div class="arrow"><span aria-hidden="true">&rarr;</span></div>'
     '<div class="box"><b>the real API</b>sees the real key; the '
     'machine never does</div></div>'
     '<p class="cap">A fork gets a new dummy instead of a copy of '
     'the key.</p>',
     "grep inside a live machine: real key absent, only dmy_...",
     "live 2026-12-26",
     "Keygate: the machine never holds the real key."),
    ("It works",
     "Allowed call, real key never inside.",
     '<div class="cards"><div class="card"><div class="id">'
     'machine 1</div><span class="pill allow">ALLOWED</span>'
     '<p>GET /v1/charges</p><p class="why">dummy bound to this '
     'machine, route on the allowed list</p></div></div>',
     "keygate doctor all-good; upstream: real_secret_received=true, "
     "secret_value_returned=false",
     "live 2026-12-27",
     "It works, and the real key was never inside."),
    ("The fork",
     "A fork copying the dummy gets nothing.",
     '<div class="cards"><div class="card"><div class="id">'
     'machine 1</div><span class="pill allow">ACTIVE</span>'
     '<p class="why">its dummy, bound to it</p></div>'
     '<div class="card"><div class="id">fork of machine 1</div>'
     '<span class="pill deny">DENIED</span>'
     '<p>GET /v1/charges with the copied dummy</p>'
     '<p class="why">that dummy belongs to another machine (a fork '
     'must register its own)</p></div></div>',
     "403 token_bound_to_other_machine",
     "live 2026-12-26",
     "A fork copying the dummy gets nothing."),
    ("Fork freely",
     "The fork registers its own dummy and works.",
     '<div class="cards"><div class="card"><div class="id">'
     'machine 1</div><span class="pill allow">ACTIVE</span></div>'
     '<div class="card"><div class="id">fork of machine 1</div>'
     '<span class="pill allow">ALLOWED</span>'
     '<p>GET /v1/charges</p><p class="why">its own dummy, bound to '
     'the fork -- same call, now allowed</p></div></div>',
     "fork doctor all-good, call returns 200",
     "live 2026-12-26",
     "The fork gets its own dummy. Fork freely."),
    ("Checked and logged",
     "Off-list route: denied, with the reason on record.",
     '<div class="cards"><div class="card"><div class="id">'
     'fork of machine 1</div><span class="pill deny">DENIED</span>'
     '<p>GET /admin/keys</p><p class="why">that route is not on the '
     'allowed list</p></div></div>'
     '<table><caption>Audit timeline (illustrative times)</caption>'
     '<tr><th scope="col">time</th><th scope="col">decision</th>'
     '<th scope="col">who</th><th scope="col">why</th></tr>'
     '<tr><td>14:02:11</td><td class="allow"><b>ALLOWED</b></td>'
     '<td>machine 1</td><td class="why">/v1/charges</td></tr>'
     '<tr><td>14:02:19</td><td class="deny"><b>DENIED</b></td>'
     '<td>fork</td><td class="why">copied dummy</td></tr>'
     '<tr><td>14:02:24</td><td class="deny"><b>DENIED</b></td>'
     '<td>fork</td><td class="why">route not allowed</td></tr>'
     '</table><p class="cap">Every decision in the hash-chained '
     'audit log: who asked, what was decided, why. No secret values, '
     'ever.</p>',
     "403 route_not_allowlisted; audit chain OK",
     "live 2026-12-27",
     "Every use is checked and logged per machine."),
    ("Kill one machine",
     "Operator revokes the fork. The parent keeps working.",
     '<div class="cards"><div class="card"><div class="id">'
     'machine 1</div><span class="pill allow">ACTIVE</span>'
     '<p class="why">untouched</p></div>'
     '<div class="card"><div class="id">fork of machine 1</div>'
     '<span class="pill deny">REVOKED BY OPERATOR</span>'
     '<p class="why">dummy dead, re-register refused until the '
     'operator unrevokes</p></div></div>',
     "revoke from the operator page, doctor then reports "
     "identity_revoked; unrevoke + re-register all-good",
     "live 2026-12-27",
     "Kill one machine, the rest keep working."),
    ("Money bound, streaming answers",
     "Spend stops at a dollar bound forks cannot multiply.",
     '<div class="cards"><div class="card"><div class="id">'
     'any machine</div><span class="pill deny">DENIED</span>'
     '<p class="why">this machine spent its dollar budget; the call '
     'never left the gateway</p></div>'
     '<div class="card"><div class="id">streaming answer</div>'
     '<span class="pill allow">STREAMING</span>'
     '<p class="why">first token arrives before the upstream '
     'finishes; the secret scan runs behind a holdback</p></div>'
     '</div>',
     "429 budget_exceeded at the $1.00 machine cap and SSE first "
     "token at 0.02s of a 0.62s stream, both in a real machine "
     "2026-12-27; rate-limited calls never charge (fixed live "
     "the same day)",
     "live 2026-12-27",
     "Spend has a money bound forks cannot multiply; answers "
     "stream token by token. Both proven live."),
    ("Close",
     "Fork safely.",
     '<div class="cards"><div class="card"><div class="id">'
     'machine 1</div><span class="pill allow">ACTIVE</span></div>'
     '<div class="card"><div class="id">fork of machine 1</div>'
     '<span class="pill deny">REVOKED BY OPERATOR</span></div></div>'
     '<p class="cap">Also proven live 2026-12-28: a stranger-style '
     'install on a fresh host from the public repo -- deny-all '
     'registration, operator enroll, fork denied with the parent '
     'dummy, revoke and dollar cap stopping spend (echo upstream). '
     'And proven live 2026-12-29 against a real provider: Mistral '
     'streamed through a dummy-only machine, fork parent-dummy '
     'denied, fork own dummy allowed, revoke and dollar cap '
     'stopped it. And the gateway over verified '
     'HTTPS with an embedded CA -- plain HTTP refused. Filmed '
     'plain here for simplicity; neither re-staged on camera.</p>'
     '<p class="cap">Honest limits, once: Keygate is an explicit '
     'proxy (base-URL swap, not transparent interception), one '
     'worker, no teams/RBAC and no federation yet. The claim is '
     'narrow: on a virtax cluster you operate, a forked agent '
     'machine cannot inherit a usable credential.</p>',
     "TLS app call 200 over verified HTTPS, plain HTTP refused, "
     "2026-12-28; proof index in the README, every claim labelled "
     "live or local",
     "live 2026-12-28",
     "Fork safely."),
]

CSS = """
body{font-family:system-ui,-apple-system,sans-serif;margin:0 auto;
 max-width:960px;padding:24px 18px 48px;color:#1a1d21;background:#f7f7f5;
 line-height:1.45}
header{display:flex;justify-content:space-between;align-items:baseline;
 gap:12px;flex-wrap:wrap}
h1{font-size:20px;margin:0}.sub{color:#5a6068;margin:4px 0 0}
#counter{font-family:ui-monospace,monospace;color:#5a6068}
section.frame{background:#fff;border:1px solid #ddd8d0;border-radius:14px;
 padding:26px 26px 20px;margin:22px 0}
.kicker{font-size:13px;font-weight:700;letter-spacing:.08em;
 text-transform:uppercase;color:#8a6d1f;margin:0 0 6px}
h2{font-size:32px;line-height:1.15;margin:0 0 18px}
.strip{display:flex;gap:10px;flex-wrap:wrap;align-items:stretch}
.box{flex:1 1 200px;border:1px solid #ddd8d0;border-radius:10px;
 padding:14px 16px;background:#fbfaf8}
.box b{display:block;margin-bottom:4px}
.bad-box{border-color:#f3c2bd;background:#fdecea}
.gate{border-color:#b7dfc2;background:#e6f4ea}
.arrow{align-self:center;color:#8a8f96;font-size:15px;white-space:nowrap}
.cards{display:flex;gap:12px;flex-wrap:wrap}
.card{flex:1 1 240px;border:1px solid #ddd8d0;border-radius:12px;
 padding:16px 18px;background:#fbfaf8}
.card .id{font-family:ui-monospace,monospace;font-size:15px;
 margin-bottom:8px}
.pill{display:inline-block;font-size:13px;font-weight:700;
 letter-spacing:.04em;padding:3px 10px;border-radius:999px}
.allow{color:#137333}.deny{color:#b3261e}
.pill.allow{background:#e6f4ea}.pill.deny{background:#fdecea}
.pill.dummy{background:#fff4d6;color:#7a5b00;
 font-family:ui-monospace,monospace}
.why{color:#5a6068}.cap{color:#3c4147;max-width:62ch}
table{width:100%;border-collapse:collapse;margin-top:16px;font-size:15px}
td,th{padding:8px 10px;text-align:left;border-top:1px solid #eee9e2}
th{border-top:none;color:#5a6068}
caption{text-align:left;font-weight:700;padding:8px 10px}
.inset{margin-top:18px;border-top:1px dashed #ddd8d0;padding-top:12px;
 display:flex;gap:12px;flex-wrap:wrap;align-items:baseline}
.proof{font-family:ui-monospace,monospace;font-size:13px;color:#3c4147}
.label{font-size:12px;font-weight:700;letter-spacing:.05em;
 text-transform:uppercase;padding:2px 8px;border-radius:999px;
 background:#eef0f2;color:#3c4147}
.label.live{background:#e6f4ea;color:#137333}
.label.local{background:#fff4d6;color:#7a5b00}
.spoken{font-style:italic;color:#5a6068;margin:10px 0 0}
.cue{font-family:ui-monospace,monospace;color:#5a6068;font-weight:400}
footer{color:#5a6068;font-size:14px}
@media(max-width:560px){h2{font-size:24px}.arrow{display:none}
 section.frame{padding:18px 16px}}
"""


def _esc(v):
    return html.escape(str(v), quote=True)


def render():
    if len(CUES) != len(FRAMES):
        raise ValueError('every frame needs exactly one time cue')
    sections = []
    for i, ((kicker, headline, picture, proof, label, spoken), cue) in \
            enumerate(zip(FRAMES, CUES), 1):
        cls = ("live" if label.startswith("live")
               else "local" if label == "local-only" else "")
        sections.append(
            f'<section class="frame" id="frame-{i}" '
            f'aria-label="Frame {i} of {len(FRAMES)}: '
            f'{_esc(kicker)}, {_esc(cue)}">'
            f'<p class="kicker">{i}. {_esc(kicker)} '
            f'<span class="cue">{_esc(cue)}</span></p>'
            f'<h2>{_esc(headline)}</h2>{picture}'
            f'<div class="inset"><span class="label {cls}">'
            f'{_esc(label)}</span>'
            f'<span class="proof">{_esc(proof)}</span></div>'
            f'<p class="spoken">&ldquo;{_esc(spoken)}&rdquo;</p>'
            f'</section>')
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, '
        'initial-scale=1"><title>Keygate demo -- fork safely</title>'
        f'<style>{CSS}</style></head><body>'
        '<header><div><h1>Keygate demo frames</h1>'
        '<p class="sub">Picture first, terminal only as proof inset. '
        'These are frames for filming, not live data; each frame '
        'labels its own proof live or local. The time cue on each '
        'frame paces the 3-minute filming.</p></div>'
        f'<div id="counter" aria-live="polite">frame 1 / '
        f'{len(FRAMES)}</div></header>'
        + "".join(sections)
        + '<footer>Arrow keys step frame by frame. Limits and the '
          'full proof index live in the README.</footer>'
        '<script>\n'
        'var frames=document.querySelectorAll("section.frame"),cur=0;\n'
        'function show(i){cur=Math.max(0,Math.min(frames.length-1,i));'
        'var rm=window.matchMedia("(prefers-reduced-motion: reduce)")'
        '.matches;'
        'frames[cur].scrollIntoView({behavior:rm?"auto":"smooth",'
        'block:"start"});'
        'document.getElementById("counter").textContent='
        '"frame "+(cur+1)+" / "+frames.length;}\n'
        'document.addEventListener("keydown",function(e){'
        'if(e.key==="ArrowRight")show(cur+1);'
        'if(e.key==="ArrowLeft")show(cur-1);});\n'
        '</script></body></html>\n')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="demo.html",
                    help="where to write the demo frames page")
    a = ap.parse_args(argv)
    with open(a.out, "w") as f:
        f.write(render())
    print(f"wrote {a.out} ({len(FRAMES)} frames, labelled live/local; "
          "frames, not live data)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
