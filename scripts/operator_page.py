#!/usr/bin/env python3
"""Visual operator page: audit log -> one self-contained HTML file.

Vault/Infisical/Doppler give operators a dashboard; Keygate's operator
surface was JSONL and grep. This renders the same audit chain as a
picture a judge (or a tired operator at 3am) gets in seconds: machine
cards, green allows, red denies with the plain reason, and a timeline.

Trust boundary: run host-side by the operator on the audit file. The
page is never served to machines (a machine must not see other
machines), contains no secret/token/hash material, and every audit
field is escaped -- paths and identities are untrusted text.

  python3 scripts/operator_page.py audit.jsonl --out operator.html
  python3 scripts/operator_page.py --demo --out operator-demo.html
  KEYGATE_OPERATOR_TOKEN=... python3 scripts/operator_page.py audit.jsonl --serve

--serve is the interactive dashboard: localhost only, re-reads the
audit log per view, each machine card gets a Revoke/Unrevoke button.
The operator token stays in this host process's environment -- it is
never written into the page -- and button posts must carry a per-run
nonce only this served page knows, so another website cannot post
revocations to your localhost dashboard.
"""
import argparse, html, hmac, json, os, secrets, sys, time
import urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PLAIN_REASON = {
    "token_bound_to_other_machine":
        "that dummy belongs to another machine (a fork must register its own)",
    "route_not_allowlisted": "that route is not on the allowed list",
    "route_out_of_scope": "that route is outside this machine's scope",
    "identity_not_allowed": "this machine is not on the operator allowlist",
    "identity_revoked": "the operator revoked this machine; it cannot register or call until unrevoked",
    "identity_unverified": "the gateway could not verify who is asking",
    "unknown_token": "unknown dummy -- never registered, or already rotated",
    "token_revoked": "that dummy was revoked",
    "token_expired": "that dummy expired; register again",
    "identity_capacity": "too many machines registered; operator cap reached",
    "invalid_path": "the path tried to escape the allowed route",
    "unknown_upstream": "that API name is not configured",
    "secret_in_response": "the upstream echoed the real key back; blocked",
    "upstream_unreachable": "the upstream API could not be reached",
    "budget_exceeded": "this machine spent its dollar budget; the call never left the gateway",
    "budget_exceeded_total": "the gateway-wide dollar budget is spent; forks cannot multiply it",
    "upstream_timeout": "the upstream API took too long",
    "request_too_large": "the request body was over the size cap",
    "response_too_large": "the upstream response was over the size cap",
    "method_not_allowed": "wrong method for that route",
    "unknown_keygate_route": "no such Keygate route",
}


def plain_reason(code):
    if not code:
        return ""
    if code in PLAIN_REASON:
        return PLAIN_REASON[code]
    if "rate_limit" in code:
        return "too many calls too fast; slow down and retry"
    return code.replace("_", " ")


def _esc(v):
    return html.escape("" if v is None else str(v), quote=True)


def _when(ts):
    return time.strftime("%H:%M:%S", time.gmtime(ts)) if ts else "--:--:--"


def demo_records():
    """Labelled sample data telling the fork story, for demo/README.
    Not live data; render(demo=True) says so on the page."""
    t = 1798300000
    rows = [
        ("register", "mch_agent_a", None, None, None),
        ("allow", "mch_agent_a", "GET", "/v1/charges", None),
        ("deny", "mch_agent_a", "GET", "/admin/keys", "route_not_allowlisted"),
        ("deny", "mch_fork_of_a", "GET", "/v1/charges",
         "token_bound_to_other_machine"),
        ("register", "mch_fork_of_a", None, None, None),
        ("allow", "mch_fork_of_a", "GET", "/v1/charges", None),
        ("operator_revoke", "mch_fork_of_a", None, None, None),
        ("deny", "mch_fork_of_a", "POST", "/keygate/register",
         "identity_revoked"),
    ]
    return [{"ts": t + 10 * i, "event": e, "identity": ident,
             "method": m, "path": p, "reason": r,
             "status": 200 if e == "allow" else None,
             "latency_ms": 2.1 if e == "allow" else None}
            for i, (e, ident, m, p, r) in enumerate(rows)]


CSS = """
body{font-family:system-ui,-apple-system,sans-serif;margin:0 auto;
 max-width:880px;padding:20px 16px 40px;color:#1a1d21;background:#f7f7f5;
 line-height:1.45}
h1{font-size:22px;margin:0 0 4px} h2{font-size:15px;margin:26px 0 10px}
.sub{color:#5a6068;margin:0 0 16px}
.strip{display:flex;gap:8px;flex-wrap:wrap;align-items:stretch}
.box{flex:1 1 180px;background:#fff;border:1px solid #ddd8d0;
 border-radius:10px;padding:12px 14px}
.box b{display:block;margin-bottom:2px}
.arrow{align-self:center;color:#8a8f96;font-size:18px}
.banner{border-radius:8px;padding:10px 14px;margin:16px 0;font-size:14px}
.ok{background:#e6f4ea;border:1px solid #b7dfc2}
.bad{background:#fdecea;border:1px solid #f3c2bd}
.demo{background:#fff4d6;border:1px solid #ecd28a}
.cards{display:flex;gap:10px;flex-wrap:wrap}
.card{flex:1 1 200px;background:#fff;border:1px solid #ddd8d0;
 border-radius:10px;padding:12px 14px}
.card .id{font-family:ui-monospace,monospace;font-size:13px;
 word-break:break-all}
.nums{display:flex;gap:16px;margin-top:8px}
.nums b{font-size:20px;display:block}
.allow{color:#137333}.deny{color:#b3261e}
table{width:100%;border-collapse:collapse;background:#fff;
 border:1px solid #ddd8d0;border-radius:10px;overflow:hidden;font-size:14px}
td,th{padding:8px 10px;text-align:left;border-top:1px solid #eee9e2;
 vertical-align:top}
th{border-top:none;color:#5a6068;font-weight:600}
.mono{font-family:ui-monospace,monospace;font-size:13px;word-break:break-all}
.why{color:#5a6068}
.pill{font-size:12px;font-weight:700;letter-spacing:.04em}
button{margin-top:10px;font:inherit;font-size:14px;padding:7px 12px;
 border-radius:8px;border:1px solid #c9c2b8;background:#fff;cursor:pointer}
button:hover{border-color:#8a8f96} button:disabled{opacity:.55;cursor:wait}
button:focus-visible{outline:3px solid #1a56db;outline-offset:2px}
caption{text-align:left;padding:8px 10px;color:#5a6068;font-weight:600}
#actmsg{margin:12px 0;font-size:14px}
@media(max-width:560px){td,th{padding:7px 8px} .arrow{display:none}}
"""


def render(records, chain_ok=True, chain_records=0, chain_error=None,
           demo=False, limit=50, actions=False, nonce=""):
    machines = {}
    for r in records:
        ident = r.get("identity")
        if not ident:
            continue
        m = machines.setdefault(ident, {"allow": 0, "deny": 0, "last": 0,
                                        "revoked": False})
        if r.get("event") in ("allow", "deny"):
            m[r["event"]] += 1
        elif r.get("event") == "operator_revoke":
            m["revoked"] = True
        elif r.get("event") == "operator_unrevoke":
            m["revoked"] = False
        m["last"] = max(m["last"], r.get("ts") or 0)

    def card(ident, m):
        state = ('<span class="pill deny">REVOKED</span>' if m["revoked"]
                 else '<span class="pill allow">ACTIVE</span>')
        button = ""
        if actions:
            act = "unrevoke" if m["revoked"] else "revoke"
            label = ("Unrevoke this machine" if m["revoked"]
                     else "Revoke this machine")
            verb = "Unrevoke" if m["revoked"] else "Revoke"
            button = (f'<button data-action="{act}" '
                      f'data-identity="{_esc(ident)}" '
                      f'aria-label="{verb} machine {_esc(ident)}">'
                      f'{label}</button> '
                      f'<button data-action="reset-spend" '
                      f'data-identity="{_esc(ident)}" '
                      f'aria-label="Reset spend for machine '
                      f'{_esc(ident)}">Reset spend</button>')
        return (f'<div class="card"><div class="id">{_esc(ident)}</div>'
                f'{state}'
                f'<div class="nums"><span><b class="allow">{m["allow"]}</b>allowed</span>'
                f'<span><b class="deny">{m["deny"]}</b>denied</span>'
                f'<span><b>{_when(m["last"])}</b>last seen (UTC)</span></div>'
                f'{button}</div>')

    cards = "".join(
        card(ident, m)
        for ident, m in sorted(machines.items(),
                               key=lambda kv: -kv[1]["last"])) \
        or '<p class="why">No machines in this audit log yet.</p>'

    rows = []
    for r in reversed([r for r in records
                       if r.get("event") in ("allow", "deny", "register",
                                             "revoke", "operator_revoke",
                                             "operator_unrevoke",
                                             "operator_reset_spend", "budget_window_reset",
                                             "operator_rotate_secret",
                                             "upstream_error")][-limit:]):
        ev = r["event"]
        cls = "allow" if ev in ("allow", "operator_unrevoke", "operator_reset_spend", "budget_window_reset", "operator_rotate_secret") else "deny" if ev in ("deny", "upstream_error", "operator_revoke") else ""
        label = {"allow": "ALLOWED", "deny": "DENIED", "register": "REGISTERED",
                 "revoke": "REVOKED", "operator_revoke": "REVOKED BY OPERATOR",
                 "operator_unrevoke": "UNREVOKED BY OPERATOR",
                 "operator_reset_spend": "SPEND RESET BY OPERATOR",
                 "budget_window_reset": "BUDGET WINDOW RESET",
                 "operator_rotate_secret": "SECRET ROTATED BY OPERATOR",
                 "upstream_error": "UPSTREAM ERROR"}[ev]
        route = " ".join(x for x in (r.get("method"), r.get("path")) if x)
        why = plain_reason(r.get("reason"))
        if ev == "register":
            why = "got its own dummy, bound to this machine"
        elif ev == "operator_revoke":
            why = "operator revoked this machine: dummy dead, re-register refused"
        elif ev == "operator_unrevoke":
            why = "operator lifted the revocation; machine registers fresh"
        elif ev == "budget_window_reset":
            why = ("budget window rolled; every machine's dollar "
                   "spend cleared"
                   + (f" (cleared ${r['cleared_usd']:.2f})"
                      if isinstance(r.get("cleared_usd"), (int, float))
                      else ""))
        elif ev == "operator_rotate_secret":
            why = ("operator swapped the real key at the gateway; "
                   "machines keep their dummies, the old key is "
                   "never injected again")
        elif ev == "operator_reset_spend":
            why = ("operator reset this machine's dollar spend"
                   + (f" (cleared ${r['cleared_usd']:.2f})"
                      if isinstance(r.get("cleared_usd"), (int, float))
                      else ""))
        rows.append(
            f'<tr><td class="mono">{_when(r.get("ts"))}</td>'
            f'<td class="{cls}"><b>{label}</b></td>'
            f'<td class="mono">{_esc(r.get("identity"))}</td>'
            f'<td class="mono">{_esc(route)}</td>'
            f'<td class="why">{_esc(why)}</td></tr>')
    timeline = "".join(rows) or \
        '<tr><td colspan="5" class="why">No calls yet.</td></tr>'

    if demo:
        banner = ('<div class="banner demo"><b>DEMO DATA</b> -- sample '
                  'records showing the fork story, not a live cluster.</div>')
    elif chain_ok:
        banner = (f'<div class="banner ok">audit chain OK '
                  f'({chain_records} records, hash-chained, tamper-evident)</div>')
    else:
        banner = (f'<div class="banner bad"><b>audit chain BROKEN</b> '
                  f'({_esc(chain_error)}) -- counts below are untrusted; '
                  f'the log was edited, deleted from, or reordered.</div>')

    script = ""
    if actions:
        # No token here by design: the host-side server adds it when it
        # proxies the button post to the gateway. The nonce proves the
        # post came from this served page, not another website.
        script = """<script>
document.querySelectorAll("button[data-action]").forEach(function(b){
 b.addEventListener("click",function(){
  var act=b.dataset.action,id=b.dataset.identity;
  if(!confirm(act+" "+id+"?"))return;
  b.disabled=true;
  var msg=document.getElementById("actmsg");
  msg.textContent="Working...";
  fetch("/operator-action",{method:"POST",
   headers:{"Content-Type":"application/json"},
   body:JSON.stringify({identity:id,action:act,
    nonce:document.body.dataset.nonce})})
  .then(function(r){return r.json().then(function(j){
    return {ok:r.ok,j:j};});})
  .then(function(x){
    msg.textContent=x.ok?(act==="revoke"
      ?"Revoked "+id+": its dummy is dead and re-register is refused."
      :act==="reset-spend"
      ?"Spend reset for "+id+": its dollar budget is fresh."
      :"Unrevoked "+id+": it can register fresh.")
      :("Failed: "+((x.j&&x.j.error)||"unknown error"));
    if(x.ok)setTimeout(function(){location.reload();},900);
    else b.disabled=false;})
  .catch(function(e){msg.textContent="Failed: "+e;b.disabled=false;});
 });});
</script>"""
    body_attr = f' data-nonce="{_esc(nonce)}"' if actions else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Keygate operator page</title><style>{CSS}</style></head><body{body_attr}>
<h1>Keygate operator page</h1>
<p class="sub">Fork the machine, not the key. Every call below was
checked outside the machine that asked.</p>
<div class="strip">
<div class="box"><b>Inside the machine</b>only a dummy
<span class="mono">dmy_...</span> -- copy or fork the machine and
that is all you copy.</div>
<div class="arrow" aria-hidden="true">&rarr;</div>
<div class="box"><b>Gateway (outside)</b>checks who is asking,
which route, how often -- then injects the real key into
allowed calls only.</div>
<div class="arrow" aria-hidden="true">&rarr;</div>
<div class="box"><b>Real key</b>stays in the host secret store.
It never enters any machine.</div>
</div>
{banner}
<h2>Machines</h2>
<div id="actmsg" role="status"></div>
<div class="cards">{cards}</div>
<h2>Latest calls</h2>
<table><caption>Latest gateway decisions, newest first</caption>
<tr><th scope="col">time</th><th scope="col">decision</th>
<th scope="col">machine</th><th scope="col">route</th>
<th scope="col">why</th></tr>{timeline}</table>
<p class="why">Rendered host-side from the audit log. No secret,
dummy, or hash material is on this page.</p>
{script}</body></html>
"""


def _load_audit(path):
    with open(path) as f:
        records = [json.loads(line) for line in f if line.strip()]
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
    from keygate import verify_audit
    ok, n, err = verify_audit(path)
    return records, ok, n, err


def make_server(audit_path, gateway="http://169.254.169.254", token="",
                port=8765, limit=50):
    """Localhost-only interactive dashboard. Binds 127.0.0.1, never a
    machine-facing address; the operator token lives only in this
    process and is added host-side when proxying a button post."""
    nonce = secrets.token_urlsafe(24)
    gateway = gateway.rstrip("/")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path not in ("/", "/index.html"):
                return self._send(404, {"error": "no such page"})
            try:
                records, ok, n, err = _load_audit(audit_path)
            except (OSError, ValueError) as e:
                return self._send(500, {"error": f"cannot read audit: {e}"})
            page = render(records, chain_ok=ok, chain_records=n,
                          chain_error=err, limit=limit, actions=True,
                          nonce=nonce)
            self._send(200, page, "text/html; charset=utf-8")

        def do_POST(self):
            if self.path != "/operator-action":
                return self._send(404, {"error": "no such route"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(min(length, 4096)))
            except (ValueError, TypeError):
                return self._send(400, {"error": "body must be JSON"})
            if not hmac.compare_digest(str(payload.get("nonce", "")), nonce):
                return self._send(403, {"error": "bad or missing nonce; "
                                        "reload the operator page"})
            action = payload.get("action")
            identity = payload.get("identity")
            if action not in ("revoke", "unrevoke", "reset-spend") or \
                    not isinstance(identity, str) or not identity.strip() \
                    or len(identity) > 200:
                return self._send(400, {"error": "action must be revoke, "
                                        "unrevoke or reset-spend, with a "
                                        "machine identity"})
            if not token:
                return self._send(503, {"error": "operator token not set "
                                        "on the host; restart --serve with "
                                        "it in the environment"})
            req = urllib.request.Request(
                f"{gateway}/keygate/operator/{action}",
                data=json.dumps({"identity": identity}).encode(),
                headers={"Authorization": "Bearer " + token,
                         "Content-Type": "application/json"}, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    self._send(r.status, r.read(65536))
            except urllib.error.HTTPError as e:
                self._send(e.code, e.read(65536) or
                           b'{"error": "gateway refused"}')
            except Exception as e:
                self._send(502, {"error": f"cannot reach gateway: {e}"})

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("audit", nargs="?", help="path to audit.jsonl")
    ap.add_argument("--demo", action="store_true",
                    help="render labelled sample data instead")
    ap.add_argument("--out", default="operator.html")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--serve", action="store_true",
                    help="interactive localhost dashboard with "
                         "Revoke/Unrevoke buttons (token from env)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--gateway",
                    default=os.environ.get("KEYGATE_GATEWAY_URL",
                                           "http://169.254.169.254"))
    a = ap.parse_args(argv)
    if a.serve:
        if not a.audit:
            ap.error("--serve needs an audit.jsonl path")
        token = os.environ.get("KEYGATE_OPERATOR_TOKEN", "").strip()
        if not token:
            print("operator_page: KEYGATE_OPERATOR_TOKEN is not set; "
                  "get it from the secret store on the host (never "
                  "inside a machine)", file=sys.stderr)
            return 2
        srv = make_server(a.audit, gateway=a.gateway, token=token,
                          port=a.port, limit=a.limit)
        print(f"operator page on http://127.0.0.1:{a.port}/ "
              f"(localhost only, Ctrl-C to stop)")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    if a.demo:
        page = render(demo_records(), demo=True, limit=a.limit)
    else:
        if not a.audit:
            ap.error("give an audit.jsonl path, or --demo")
        try:
            with open(a.audit) as f:
                records = [json.loads(line) for line in f if line.strip()]
        except (OSError, ValueError) as e:
            print(f"operator_page: cannot read {a.audit}: {e}",
                  file=sys.stderr)
            return 1
        sys.path.insert(0, os.path.join(os.path.dirname(__file__),
                                        "..", "src"))
        from keygate import verify_audit
        ok, n, err = verify_audit(a.audit)
        page = render(records, chain_ok=ok, chain_records=n,
                      chain_error=err, limit=a.limit)
    with open(a.out, "w") as f:
        f.write(page)
    print(f"wrote {a.out} ({len(page)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
