#!/usr/bin/env python3
"""Real-provider proof: one streaming chat call through Keygate, fork-safe.

Vault/Infisical/Doppler hand the real key to the machine; copy the
machine, copy the key. Keygate keeps the real key on the host: the
machine holds a dummy, the gateway checks who asks and injects the
real key only into allowlisted calls, and a fork gets a new dummy.

Two modes:

  python3 scripts/provider_proof.py --local-fake [--json proof.json]
      The whole proof sequence against a fake OpenAI-style provider
      through the real gateway code, in the exact one-wake topology
      (demo upstream marked default, provider as named second
      upstream): deny-all before enroll, parent
      streams a chat answer (time to first token + usage measured),
      fork presenting the parent dummy denied, fork enrolled with its
      own dummy allowed, operator revoke stops the fork, dollar cap
      stops the parent, off-list route 403. LOCAL FAKE only -- this
      proves the harness, not a real provider.

  python3 scripts/provider_proof.py --plan --model <model> \
      --price-input-per-mtok P --price-output-per-mtok Q --cap-probe 8
      No network, no token, no spend: sizes the gateway dollar-cap
      variables so the cap trips inside --cap-probe on the one wake
      (hand arithmetic there risks a wasted wake or a shared total
      budget blocking the fork beat), and prints the exact beat
      order with a worst-case provider-spend estimate.

  keygate run --as KEYGATE_TOKEN -- keygate-provider-proof \
      --live --model <provider-model> [--json proof.json]
      Inside an enrolled machine, with the real provider key only in
      the host secret store: streams one small real chat completion
      with the dummy, measures first-token/total time, reads usage
      when the provider sends it, probes an off-list route, with
      --cap-probe N also proves the dollar cap stopping use (bounded
      tiny calls until the gateway 429), and prints the exact
      host-side fork/revoke steps still owed. Those beats are also
      machine-checked, not eyeballed: inside the fork,
      --expect-denied token_bound_to_other_machine (parent dummy) and
      after operator revoke --expect-denied identity_revoked (fork
      dummy) each make one tiny call that must be denied 403 with
      exactly that code before upstream (zero provider spend on a
      pass; an unexpected 200 fails loudly as a spent real call).
      The dummy comes from the environment, never argv, and neither
      dummy nor real key is ever printed.

  python3 scripts/provider_proof.py --verify parent.json \
      fork-denied.json fork.json revoke-denied.json [--json verdict.json]
      No network, no spend: assembles the four one-wake JSON pieces
      into one verdict -- every required beat ok, denied beats spent
      zero, same model/upstream, no local-fake/plan piece passed off
      as live, no duplicated piece counted as two beats, no
      secret-shaped string in any file. Fails naming
      exactly what is still owed, so a missing beat cannot become a
      false real-provider claim.
"""
import argparse, contextlib, hashlib, http.client, io, json, math, os, re, ssl, sys, tempfile, threading, time
import urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

FAKE_SECRET = "fake-provider-secret-for-local-proof"
FAKE_OPERATOR = "fake-operator-token-for-local-proof"
FAKE_DEMO_SECRET = "fake-demo-secret-for-local-proof"
PARENT, FORK, HOST = "10.64.1.1", "10.64.1.2", "10.64.1.9"
CHAT = "/v1/chat/completions"
PROMPT = [{"role": "user", "content": "Reply with exactly: keygate proof ok"}]


def parse_sse(raw):
    """OpenAI-style SSE bytes -> (content, usage or None)."""
    content, usage = [], None
    for line in raw.decode("utf-8", "replace").splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if data == "[DONE]":
            break
        try:
            obj = json.loads(data)
        except ValueError:
            continue
        for choice in obj.get("choices") or []:
            piece = (choice.get("delta") or {}).get("content")
            if isinstance(piece, list):  # Mistral-native text parts
                piece = "".join(part.get("text", "") for part in piece
                                if isinstance(part, dict))
            if piece:
                content.append(piece)
        if isinstance(obj.get("usage"), dict):
            usage = {k: obj["usage"].get(k) for k in
                     ("prompt_tokens", "completion_tokens", "total_tokens")}
    return "".join(content), usage


class FakeProvider(BaseHTTPRequestHandler):
    """OpenAI-style streaming chat that only answers the real key."""
    calls = 0
    seen_auth = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        FakeProvider.calls += 1
        FakeProvider.seen_auth.append(self.headers.get("Authorization", ""))
        body = json.loads(self.rfile.read(
            int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path != CHAT or \
                self.headers.get("Authorization") != "Bearer " + FAKE_SECRET:
            payload = b'{"error":{"message":"bad key or route"}}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers(); self.wfile.write(payload); return
        assert body.get("stream") is True and body.get("model")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        chunks = [
            {"choices": [{"delta": {"role": "assistant"}}]},
            {"choices": [{"delta": {"content": "keygate "}}]},
            {"choices": [{"delta": {"content": "proof ok"}}]},
            {"choices": [], "usage": {"prompt_tokens": 11,
             "completion_tokens": 4, "total_tokens": 15}},
        ]
        for i, chunk in enumerate(chunks):
            self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
            self.wfile.flush()
            if i == 1:
                time.sleep(0.05)  # first content exists before stream ends
        self.wfile.write(b"data: [DONE]\n\n"); self.wfile.flush()


class FakeDemo(BaseHTTPRequestHandler):
    """Demo charges upstream: only answers its own secret, bare path."""
    seen_auth = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        FakeDemo.seen_auth.append(self.headers.get("Authorization", ""))
        ok = self.path == "/v1/charges" and \
            self.headers.get("Authorization") == "Bearer " + FAKE_DEMO_SECRET
        payload = json.dumps(
            {"charges": [], "real_secret_received": ok}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers(); self.wfile.write(payload)


def local_fake(json_path):
    from keygate import Keygate
    provider = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    demo = ThreadingHTTPServer(("127.0.0.1", 0), FakeDemo)
    threading.Thread(target=demo.serve_forever, daemon=True).start()
    os.environ["KEYGATE_OPERATOR_TOKEN"] = FAKE_OPERATOR
    os.environ["KEYGATE_FAKE_PROVIDER_SECRET"] = FAKE_SECRET
    os.environ["KEYGATE_FAKE_DEMO_SECRET"] = FAKE_DEMO_SECRET
    tmp = tempfile.mkdtemp(prefix="keygate-provider-proof-")
    # Exact one-wake topology: demo stays default so bare /v1 demo
    # paths keep working, provider rides as named second upstream.
    cfg = {"upstreams": [
               {"name": "demo", "default": True,
                "upstream": f"http://127.0.0.1:{demo.server_port}",
                "secret_env": "KEYGATE_FAKE_DEMO_SECRET",
                "allow": [{"method": "GET", "prefix": "/v1/charges"}]},
               {"name": "mistral",
                "upstream": f"http://127.0.0.1:{provider.server_port}",
                "secret_env": "KEYGATE_FAKE_PROVIDER_SECRET",
                "allow": [{"method": "POST", "prefix": CHAT}]}],
           "allowed_identities": [],  # deny-all until operator enrolls
           "cost_per_call_usd": 0.01, "budget_usd_per_machine": 0.04,
           "budget_usd_total": 1.00,
           "state_path": os.path.join(tmp, "state.json")}
    with contextlib.redirect_stdout(io.StringIO()):
        kg = Keygate(cfg, "", worker_sock=None,
                     audit_path=os.path.join(tmp, "audit.jsonl"))
    beats, meas = [], {}

    def call(method, path, headers, body, src):
        with contextlib.redirect_stdout(io.StringIO()):
            return kg.handle(method, path, headers, body, src)

    def beat(name, ok, detail, **extra):
        beats.append({"beat": name, "ok": bool(ok), "detail": detail, **extra})
        print(f"{'✓' if ok else '✗'} {name}: {detail}")
        if not ok:
            raise SystemExit(f"provider proof failed at {name}: {detail}")

    def stream(dummy, src):
        body = json.dumps({"model": "fake-model", "messages": PROMPT,
                           "max_tokens": 16, "stream": True,
                           "stream_options": {"include_usage": True}}).encode()
        t0 = time.perf_counter()
        st, out = call("POST", "/mistral" + CHAT,
                       {"authorization": "Bearer " + dummy,
                        "content-type": "application/json",
                        "accept": "text/event-stream"}, body, src)
        if st != 200:
            return st, out, None, None, None
        raw, ttft = b"", None
        with contextlib.redirect_stdout(io.StringIO()):
            for chunk in out:
                raw += chunk
                if ttft is None and b"keygate" in raw:
                    ttft = (time.perf_counter() - t0) * 1000
        total = (time.perf_counter() - t0) * 1000
        content, usage = parse_sse(raw)
        assert FAKE_SECRET.encode() not in raw and dummy.encode() not in raw
        return st, content, usage, ttft, total

    def enroll(ident):
        st, out = call("POST", "/keygate/operator/allow",
                       {"authorization": "Bearer " + FAKE_OPERATOR},
                       json.dumps({"identity": ident}).encode(), HOST)
        assert st == 200, (st, out)

    print("LOCAL FAKE provider proof -- real gateway code, fake provider; "
          "not a real provider call.")
    st, who = call("GET", "/keygate/whoami", {}, b"", PARENT)
    st, out = call("POST", "/keygate/register", {}, b"", PARENT)
    beat("deny_all_before_enroll",
         st == 403 and out.get("code") == "identity_not_allowed",
         "unenrolled machine cannot register (403 identity_not_allowed)",
         status=st, code=out.get("code"))
    enroll(who["identity"])
    st, reg = call("POST", "/keygate/register", {}, b"", PARENT)
    assert st == 200, (st, reg)
    parent_dummy, parent_id = reg["dummy_token"], reg["identity"]
    st, content, usage, ttft, total = stream(parent_dummy, PARENT)
    meas.update(parent_ttft_ms=round(ttft, 1), parent_total_ms=round(total, 1),
                usage=usage)
    beat("parent_stream_200",
         st == 200 and content == "keygate proof ok"
         and FakeProvider.seen_auth[-1] == "Bearer " + FAKE_SECRET,
         f"streamed {content!r}, first token {ttft:.0f} ms, "
         f"total {total:.0f} ms, usage {usage}", status=st)

    st, out = call("GET", "/v1/charges",
                   {"authorization": "Bearer " + parent_dummy}, b"", PARENT)
    if isinstance(out, (bytes, bytearray)):
        out = json.loads(out)
    beat("bare_demo_default_200",
         st == 200 and isinstance(out, dict)
         and out.get("real_secret_received") is True
         and FakeDemo.seen_auth[-1] == "Bearer " + FAKE_DEMO_SECRET
         and all(FAKE_DEMO_SECRET not in a
                 for a in FakeProvider.seen_auth)
         and all(FAKE_SECRET not in a for a in FakeDemo.seen_auth),
         "bare /v1/charges still routes to the default demo upstream "
         "with only the demo secret; provider secret never crossed",
         status=st)

    # Enroll the fork first: deny-all checks enrollment before token
    # binding, so an unenrolled fork hears identity_not_allowed; the
    # copied-dummy denial is what an enrolled fork must get.
    st, who_f = call("GET", "/keygate/whoami", {}, b"", FORK)
    enroll(who_f["identity"])
    st, out = call("POST", "/mistral" + CHAT,
                   {"authorization": "Bearer " + parent_dummy,
                    "content-type": "application/json"},
                   json.dumps({"model": "fake-model", "messages": PROMPT,
                               "stream": True}).encode(), FORK)
    beat("fork_parent_dummy_denied",
         st == 403 and out.get("code") == "token_bound_to_other_machine",
         "fork presenting the parent dummy denied 403 "
         "token_bound_to_other_machine", status=st, code=out.get("code"))

    st, reg_f = call("POST", "/keygate/register", {}, b"", FORK)
    assert st == 200 and reg_f["dummy_token"] != parent_dummy, (st, reg_f)
    fork_dummy, fork_id = reg_f["dummy_token"], reg_f["identity"]
    st, content, usage, _, _ = stream(fork_dummy, FORK)
    beat("fork_own_dummy_200", st == 200 and content == "keygate proof ok",
         "enrolled fork streams with its own dummy, 200", status=st)

    st, out = call("POST", "/mistral/v1/embeddings",
                   {"authorization": "Bearer " + parent_dummy,
                    "content-type": "application/json"}, b"{}", PARENT)
    beat("off_list_route_403",
         st == 403 and out.get("code") == "route_not_allowlisted",
         "off-list route denied 403 route_not_allowlisted",
         status=st, code=out.get("code"))

    st, out = call("POST", "/keygate/operator/revoke",
                   {"authorization": "Bearer " + FAKE_OPERATOR},
                   json.dumps({"identity": fork_id}).encode(), HOST)
    assert st == 200, (st, out)
    st, out, *_ = stream(fork_dummy, FORK)
    beat("operator_revoke_stops_fork", st == 403,
         f"revoked fork call denied {st} {out.get('code') if isinstance(out, dict) else ''}",
         status=st, code=out.get("code") if isinstance(out, dict) else None)

    for _ in range(2):  # demo 1 + chat 3 reach the $0.04 cap exactly
        st, content, *_ = stream(parent_dummy, PARENT)
        assert st == 200, (st, content)
    st, out, *_ = stream(parent_dummy, PARENT)
    meas["provider_calls"] = FakeProvider.calls
    beat("dollar_cap_stops_parent",
         st == 429 and out.get("code") == "budget_exceeded"
         and FakeProvider.calls == 4,
         "parent spent its $0.04 cap ($0.01/call); next call 429 "
         "budget_exceeded before the provider (4 provider calls total)",
         status=st, code=out.get("code") if isinstance(out, dict) else None)
    provider.shutdown(); demo.shutdown()
    report = {"mode": "local-fake", "live_provider": False,
              "beats": beats, "measurements": meas,
              "note": "harness proof only; real-provider call still owed "
                      "with a capped disposable key in the secret store"}
    if json_path:
        with open(json_path, "w") as f:
            json.dump(report, f, indent=2)
    print("All provider-proof beats passed (LOCAL FAKE). Live run: put a "
          "capped disposable key in the secret store, enroll the machine, "
          "then --live inside it.")
    return 0


def gateway_ca():
    """Same CA resolution as the CLI: $KEYGATE_CA, else ca.pem embedded
    beside this script or the CLI. A TLS gateway + no CA pin is the
    CERTIFICATE_VERIFY_FAILED that doctor-green apps died on live."""
    ca = os.environ.get("KEYGATE_CA")
    if ca:
        return ca
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "ca.pem"),
                 os.path.join(here, "..", "src", "ca.pem")):
        if os.path.isfile(cand) and os.path.getsize(cand):
            return cand
    return None


class _Rejected:
    """An already-read error response, replayed once."""
    def __init__(self, code, body):
        self.code = self.status = code
        self._body = body
    def read(self):
        return self._body


def refusal(json_path, model, upstream, price_in, price_out, beat, msg):
    """One wake must leave evidence for EVERY --live failure,
    argument refusals included, and never claim a live provider
    was reached. Returns the exit code (2: operator fix, retry)."""
    print(f"✗ {msg}", file=sys.stderr)
    if json_path:
        with open(json_path, "w") as f:
            json.dump({"mode": "live", "live_provider": False,
                       "provider_reached": "not_attempted",
                       "error_code": None,
                       "model": model, "upstream": upstream,
                       "beats": [{"beat": beat, "ok": False,
                                  "detail": msg}],
                       "measurements": {
                           "ttft_ms": None, "total_ms": None,
                           "usage": None,
                           "stream_options_retry": False,
                           "estimated_cost_usd": None,
                           "price_input_per_mtok_usd": price_in,
                           "price_output_per_mtok_usd": price_out},
                       "error_status": None,
                       "error_excerpt": msg}, f, indent=2)
    return 2


def expect_denied(model, json_path, base, token_env, upstream, code):
    """Fork/revoke beats as machine-checked JSON, not eyeballed curl.

    Inside the fork (parent dummy in env) or after operator revoke
    (fork dummy in env): one tiny chat call must be denied by the
    gateway with exactly `code` before any upstream call, so a pass
    spends zero provider money and proves the guard, not the
    provider. An unexpected 200 means the guard failed AND a real
    provider call was spent; the JSON says both plainly."""
    token = os.environ.get(token_env, "")
    if not token:
        return refusal(json_path, model, upstream, None, None,
                       "dummy_present",
                       f"no dummy in ${token_env}: run inside the "
                       f"machine via keygate run --as {token_env} -- "
                       f"keygate-provider-proof --live "
                       f"--model {model} --expect-denied {code}")
    ca = gateway_ca()
    if base is None:
        base = os.environ.get("KEYGATE_URL") or (
            "https://169.254.169.254" if ca else "http://169.254.169.254")
    if not base.startswith(("http://", "https://")):
        return refusal(json_path, model, upstream, None, None,
                       "gateway_base",
                       f"gateway base {base!r} has no http:// or "
                       f"https:// scheme: set KEYGATE_URL or --base "
                       f"to the full gateway URL")
    ctx = ssl.create_default_context(cafile=ca) if ca and \
        base.startswith("https://") else None
    path = (f"/{upstream}" if upstream else "") + CHAT
    req = urllib.request.Request(base.rstrip("/") + path, method="POST")
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Content-Type", "application/json")
    payload = {"model": model, "messages": PROMPT, "stream": False,
               "max_tokens": 1}
    status, got, excerpt = None, None, ""
    try:
        resp = urllib.request.urlopen(
            req, data=json.dumps(payload).encode(), timeout=120,
            context=ctx)
        status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except (urllib.error.URLError, OSError,
            http.client.HTTPException) as e:
        msg = f"cannot reach the gateway at {base}: {e}".replace(
            token, "<dummy>")
        print(f"✗ {msg}", file=sys.stderr)
        if json_path:
            with open(json_path, "w") as f:
                json.dump({"mode": "live", "live_provider": False,
                           "provider_reached": "not_reached",
                           "error_code": None, "model": model,
                           "upstream": upstream,
                           "beats": [{"beat": f"expect_denied_{code}",
                                      "ok": False, "detail": msg}],
                           "measurements": {"estimated_cost_usd": None},
                           "error_status": None,
                           "error_excerpt": msg}, f, indent=2)
        return 1
    try:
        body = json.loads(raw or b"{}")
        got = body.get("code") if isinstance(body, dict) else None
    except ValueError:
        body = {}
    excerpt = raw.decode("utf-8", "replace")[:300].replace(
        token, "<dummy>")
    ok = status == 403 and got == code
    if ok:
        detail = (f"gateway denied before upstream: 403 {code}; "
                  f"zero provider spend on this beat")
        reached = "not_reached"
    elif status == 200:
        detail = (f"GUARD FAILED: call allowed (200) where 403 {code} "
                  f"was required; a real provider call was spent")
        reached = "answered"
    else:
        detail = (f"expected 403 {code}, got {status} "
                  f"{got or excerpt[:120]}")
        reached = "unknown"
    beat = {"beat": f"expect_denied_{code}", "ok": ok,
            "detail": detail, "status": status, "code": got}
    print(f"{'✓' if ok else '✗'} {beat['beat']}: {detail}")
    if json_path:
        with open(json_path, "w") as f:
            json.dump({"mode": "live",
                       "live_provider": reached == "answered",
                       "provider_reached": reached,
                       "error_code": got, "model": model,
                       "upstream": upstream, "beats": [beat],
                       "measurements": {"estimated_cost_usd": None},
                       "error_status": None if ok else status,
                       "error_excerpt": None if ok else excerpt},
                      f, indent=2)
    return 0 if ok else 1


def live(model, json_path, base, token_env, upstream=None,
         price_in=None, price_out=None, cap_probe=0):
    token = os.environ.get(token_env, "")
    if not token:
        # Same one-wake evidence rule as every other failure: a
        # forgotten wrapper still leaves JSON, never claims live.
        return refusal(json_path, model, upstream, price_in, price_out,
                       "dummy_present",
                       f"no dummy in ${token_env}: run inside the "
                       f"machine via keygate run --as {token_env} -- "
                       f"keygate-provider-proof --live "
                       f"--model {model}")
    beats = []
    state = {"retried": False}
    ca = gateway_ca()
    if base is None:
        base = os.environ.get("KEYGATE_URL") or (
            "https://169.254.169.254" if ca else "http://169.254.169.254")
    if not base.startswith(("http://", "https://")):
        # A scheme-less KEYGATE_URL/--base used to traceback inside
        # urllib (unknown url type) with no JSON at all.
        return refusal(json_path, model, upstream, price_in, price_out,
                       "gateway_base",
                       f"gateway base {base!r} has no http:// or "
                       f"https:// scheme: set KEYGATE_URL or --base "
                       f"to the full gateway URL")
    ctx = ssl.create_default_context(cafile=ca) if ca and \
        base.startswith("https://") else None

    def transport_fail(msg):
        # One wake must leave evidence even when nothing answered:
        # a transport failure used to exit with no JSON at all, and
        # must never claim a live provider was reached.
        msg = msg.replace(token, "<dummy>")
        beats.append({"beat": "transport", "ok": False, "detail": msg})
        print(f"\u2717 {msg}", file=sys.stderr)
        if json_path:
            with open(json_path, "w") as f:
                json.dump({"mode": "live",
                           "live_provider": any(b["ok"] for b in beats),
                           "provider_reached": "answered" if any(
                               b["ok"] for b in beats) else "not_reached",
                           "error_code": None,
                           "model": model, "upstream": upstream,
                           "beats": beats,
                           "measurements": {
                               "ttft_ms": None, "total_ms": None,
                               "usage": None,
                               "stream_options_retry": state["retried"],
                               "estimated_cost_usd": None,
                               "price_input_per_mtok_usd": price_in,
                               "price_output_per_mtok_usd": price_out},
                           "error_status": None,
                           "error_excerpt": msg}, f, indent=2)
        raise SystemExit(1)

    def post(path, payload):
        req = urllib.request.Request(base.rstrip("/") + path, method="POST")
        req.add_header("Authorization", "Bearer " + token)
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "text/event-stream")
        try:
            return urllib.request.urlopen(
                req, data=json.dumps(payload).encode(), timeout=120,
                context=ctx)
        except urllib.error.HTTPError as e:
            return e
        except urllib.error.URLError as e:
            hint = ("check KEYGATE_CA points at the gateway CA"
                    if isinstance(e.reason, ssl.SSLError) else
                    "is the gateway up and this machine enrolled? "
                    "keygate doctor says which")
            transport_fail(f"cannot reach the gateway at {base}: "
                           f"{e.reason}; {hint}")
        except (OSError, http.client.HTTPException) as e:
            # A gateway that accepts then hangs times out waiting
            # for headers as TimeoutError, not URLError: that used
            # to traceback and leave the one wake with no JSON.
            transport_fail(f"gateway at {base} did not answer: {e}; "
                           f"gateway audit shows whether the provider "
                           f"was reached")

    def read_body(resp):
        try:
            return resp.read()
        except (OSError, http.client.HTTPException) as e:
            transport_fail(f"connection dropped reading the gateway "
                           f"reply: {e}; gateway audit shows whether "
                           f"the provider was reached")

    # Cap-probe preflight, before any real provider call: whoami
    # already exposes cost/budget/spent, so a cap that can never
    # trip (unbounded), cannot trip within --cap-probe, or is
    # already spent must refuse here -- not after the stream plus
    # N probes have spent real calls on the one wake. An older
    # gateway without these fields proceeds, labelled unavailable.
    cap_preflight = None
    if cap_probe:
        cap_preflight = {"checked": False}
        try:
            req = urllib.request.Request(
                base.rstrip("/") + "/keygate/whoami", method="GET")
            req.add_header("Authorization", "Bearer " + token)
            with urllib.request.urlopen(req, timeout=30,
                                        context=ctx) as r:
                who = json.loads(r.read() or b"{}")
        except Exception:
            who = {}
        keys = ("cost_per_call_usd", "budget_usd_per_machine",
                "budget_usd_total", "spent_usd_this_machine",
                "spent_usd_total")
        if all(isinstance(who.get(k), (int, float)) for k in keys):
            cost = who["cost_per_call_usd"]
            bounds = []
            for budget, spent in (
                    (who["budget_usd_per_machine"],
                     who["spent_usd_this_machine"]),
                    (who["budget_usd_total"], who["spent_usd_total"])):
                if budget > 0 and cost > 0:
                    bounds.append(int((budget - spent) / cost + 1e-9))
            allowed = min(bounds) if bounds else None
            cap_preflight = {"checked": True,
                             "cost_per_call_usd": cost,
                             "allowed_calls_before_cap": allowed,
                             "cap_probe": cap_probe}
            fix = ("set KEYGATE_COST_PER_CALL_USD and "
                   "KEYGATE_BUDGET_USD_PER_MACHINE (and/or "
                   "KEYGATE_BUDGET_USD_TOTAL) in the gateway "
                   "variables so the cap trips within "
                   f"--cap-probe {cap_probe}, then redeploy")
            if allowed is None:
                return refusal(
                    json_path, model, upstream, price_in, price_out,
                    "cap_preflight",
                    "dollar cap is unbounded (cost_per_call_usd="
                    f"{cost:g}, budget_usd_per_machine="
                    f"{who['budget_usd_per_machine']:g}, "
                    f"budget_usd_total={who['budget_usd_total']:g}): "
                    "--cap-probe could never trip, so no provider "
                    f"call was spent; {fix}")
            if allowed < 1:
                return refusal(
                    json_path, model, upstream, price_in, price_out,
                    "cap_preflight",
                    "dollar budget already spent for this machine: "
                    "the proof stream itself would 429 before "
                    f"reaching the provider; {fix} or reset spend")
            if allowed > cap_probe:
                return refusal(
                    json_path, model, upstream, price_in, price_out,
                    "cap_preflight",
                    f"dollar cap allows {allowed} more call(s) but "
                    f"--cap-probe is {cap_probe}: the cap could not "
                    "trip within the probe bound, so no provider "
                    f"call was spent; {fix}, or raise --cap-probe")
    prefix = f"/{upstream}" if upstream else ""
    payload = {"model": model, "messages": PROMPT, "max_tokens": 16,
               "stream": True, "stream_options": {"include_usage": True}}
    t0 = time.perf_counter()
    resp = post(prefix + CHAT, payload)
    retried = False
    if getattr(resp, "code", 200) in (400, 422):
        # Retry only when the rejection names stream_options
        # (OpenAI-style 400, Mistral-native validation 422): any
        # other 400/422 (wrong model, bad key shape) would fail
        # identically, and a duplicate call wastes the one wake.
        err = read_body(resp)
        if b"stream_options" in err or b"extra fields" in err:
            payload.pop("stream_options")
            retried = state["retried"] = True
            # Clock restarts: latency measures the accepted call only.
            t0 = time.perf_counter()
            resp = post(prefix + CHAT, payload)
        else:
            resp = _Rejected(resp.code, err)
    status = getattr(resp, "status", getattr(resp, "code", None))
    raw, ttft = b"", None
    if status == 200:
        # Line by line, never read(4096): buffered reads return at
        # stream end, which reported ttft == total; and the empty
        # role chunk providers send first is not a token.
        try:
            while True:
                line = resp.readline()
                if not line:
                    break
                raw += line
                if ttft is None and parse_sse(line)[0]:
                    ttft = (time.perf_counter() - t0) * 1000
        except (OSError, http.client.HTTPException) as e:
            transport_fail(f"stream dropped mid-call after "
                           f"{len(raw)} bytes: {e}; gateway audit "
                           f"shows whether the provider was reached")
    else:
        raw = read_body(resp)
    total = (time.perf_counter() - t0) * 1000
    content, usage = parse_sse(raw) if status == 200 else ("", None)
    # Provider cost from reported usage x operator-supplied prices:
    # tokens alone force hand arithmetic on the one wake, and a
    # missing usage must read as unknown cost, never $0.
    est_cost = None
    if usage and price_in is not None and \
            usage.get("prompt_tokens") is not None and \
            usage.get("completion_tokens") is not None:
        est_cost = round((usage["prompt_tokens"] * price_in +
                          usage["completion_tokens"] * price_out) / 1e6, 8)
    ok = status == 200 and bool(content) and token.encode() not in raw
    beats.append({"beat": "live_stream", "ok": ok, "status": status,
                  "detail": f"streamed {len(content)} chars, first token "
                            f"{ttft and round(ttft)} ms, total {round(total)} ms"})
    print(f"{'✓' if ok else '✗'} live_stream: {beats[-1]['detail']}")
    if est_cost is not None:
        print(f"  estimated provider cost ${est_cost:.8f} "
              f"(usage x supplied per-Mtok prices)")
    if not ok:
        excerpt = raw[:300].decode("utf-8", "replace").replace(token, "<dummy>")
        # A gateway denial (not enrolled, budget spent, off-list)
        # happens before the provider: claiming live_provider there
        # overstates the one wake's evidence. Gateway errors carry
        # code+hint+request_id; provider errors do not. An
        # upstream_* failure is honestly unknown (may have acted).
        error_code, reached = None, "answered"
        try:
            obj = json.loads(raw)
        except ValueError:
            obj = None
        if isinstance(obj, dict) and isinstance(obj.get("code"), str) \
                and "hint" in obj and "request_id" in obj:
            error_code = obj["code"]
            reached = "unknown" if error_code.startswith("upstream_") \
                else "gateway_denied"
        print(f"provider/gateway said {status}: {excerpt}", file=sys.stderr)
        if json_path:  # one wake must leave evidence even on rejection
            with open(json_path, "w") as f:
                json.dump({"mode": "live",
                           "live_provider": reached == "answered",
                           "provider_reached": reached,
                           "error_code": error_code,
                           "model": model, "upstream": upstream,
                           "beats": beats,
                           "measurements": {
                               "ttft_ms": ttft and round(ttft, 1),
                               "total_ms": round(total, 1), "usage": usage,
                               "stream_options_retry": retried,
                               "estimated_cost_usd": est_cost,
                               "price_input_per_mtok_usd": price_in,
                               "price_output_per_mtok_usd": price_out},
                           "error_status": status,
                           "error_excerpt": excerpt}, f, indent=2)
        return 1
    resp = post(prefix + "/v1/embeddings", {"model": model, "input": "probe"})
    status = getattr(resp, "status", getattr(resp, "code", None))
    body = read_body(resp)
    ok = status == 403 and b"route_not_allowlisted" in body
    beats.append({"beat": "off_list_route_403", "ok": ok, "status": status,
                  "detail": "off-list route denied 403 route_not_allowlisted"})
    print(f"{'✓' if ok else '✗'} off_list_route_403: {status}")
    # Dollar-cap beat, opt-in and bounded (--cap-probe N): tiny
    # non-stream calls until the gateway's own 429 budget_exceeded,
    # so "cap stopping use" is JSON evidence from the same run
    # instead of manual host repeats. Each probe is a real provider
    # call, so N is explicit and capped; a cap that never trips
    # within N fails honestly and stays an owed host step.
    cap_info = None
    if cap_probe:
        probes, code = 0, None
        while probes < cap_probe:
            probes += 1
            resp = post(prefix + CHAT,
                        {"model": model, "messages": PROMPT,
                         "max_tokens": 1, "stream": False})
            status = getattr(resp, "status",
                             getattr(resp, "code", None))
            body = read_body(resp)
            if status == 429:
                try:
                    code = json.loads(body).get("code")
                except ValueError:
                    code = None
                break
            if status != 200:
                code = f"unexpected_status_{status}"
                break
        tripped = code in ("budget_exceeded", "budget_exceeded_total")
        cap_info = {"probes": probes, "tripped": tripped,
                    "code": code if tripped else None}
        beats.append({"beat": "dollar_cap_429", "ok": tripped,
                      "status": 429 if tripped else status,
                      "detail": (f"dollar cap stopped use after "
                                 f"{probes} probe(s): 429 {code}"
                                 if tripped else
                                 f"cap did not trip within "
                                 f"{cap_probe} probe(s) "
                                 f"(last: {code or status}); budget "
                                 f"may be unset or larger than the "
                                 f"probe bound")})
        print(f"{'✓' if tripped else '✗'} dollar_cap_429: "
              f"{beats[-1]['detail']}")
    up = f" --upstream {upstream}" if upstream else ""
    owed = ["fork the machine; inside fork with the parent dummy: "
            f"keygate-provider-proof --live --model {model}{up} "
            "--expect-denied token_bound_to_other_machine "
            "--json fork-denied.json (must pass, zero provider spend)",
            "enroll fork from host; fork own dummy streams 200 "
            "(same --live command inside the fork)",
            "operator revoke fork; inside fork with fork dummy: "
            f"keygate-provider-proof --live --model {model}{up} "
            "--expect-denied identity_revoked "
            "--json revoke-denied.json"]
    if not (cap_info and cap_info["tripped"]):
        owed.append("dollar cap: repeat until 429 budget_exceeded")
    owed.append("delete the disposable provider key; restore demo "
                "preflight GO; hibernate machines; stop box verified")
    report = {"mode": "live", "live_provider": True,
              "provider_reached": "answered", "error_code": None,
              "model": model,
              "upstream": upstream,
              "beats": beats,
              "measurements": {"ttft_ms": ttft and round(ttft, 1),
                               "total_ms": round(total, 1), "usage": usage,
                               "stream_options_retry": retried,
                               "estimated_cost_usd": est_cost,
                               "price_input_per_mtok_usd": price_in,
                               "price_output_per_mtok_usd": price_out,
                               "cap_probe": cap_info,
                               "cap_preflight": cap_preflight},
              "owed_host_steps": owed}
    if json_path:
        with open(json_path, "w") as f:
            json.dump(report, f, indent=2)
    print("Live in-machine beats done. Host-side fork/revoke steps "
          "still owed (listed in the JSON report).")
    return 0 if all(b["ok"] for b in beats) else 1


def plan(model, upstream, price_in, price_out, cap_probe, json_path):
    """Size the one-wake dollar cap before any key exists.

    Gateway accounting is per call in micro-dollars. Worst case for
    the fixed proof prompt is bounded at 128 input tokens (prompt is
    ~15 words; generous) and 16 output tokens (max_tokens), so
    cost_per_call is that ceiling, never an understatement. Allowed
    calls A = min(4, cap_probe): parent stream + A-1 probes succeed,
    probe A trips the 429, inside the bound. Per-machine budget is
    the proof cap; a shared total budget must additionally leave room
    for the fork's own allowed call or it blocks that beat.
    """
    if not model or price_in is None or price_out is None \
            or price_in < 0 or price_out < 0 \
            or not 1 <= cap_probe <= 50:
        print("--plan needs --model, both --price-*-per-mtok >= 0, "
              "and --cap-probe 1..50; nothing was called",
              file=sys.stderr)
        return 2
    worst_micro = 128 * price_in + 16 * price_out
    cost_micro = max(1, math.ceil(worst_micro))
    allowed = min(4, cap_probe)
    budget_micro = cost_micro * allowed
    # Parent A calls + fork 1 allowed call; denied beats never reach
    # the provider. Rejected stream_options retry may or may not
    # bill at the provider, so this is an estimate, not a promise.
    est_max_usd = round(worst_micro * (allowed + 1) / 1e6, 8)
    variables = {
        "KEYGATE_COST_PER_CALL_USD": f"{cost_micro / 1e6:.6f}",
        "KEYGATE_BUDGET_USD_PER_MACHINE": f"{budget_micro / 1e6:.6f}",
    }
    up = f" --upstream {upstream}" if upstream else ""
    beats = [
        "host: add named upstream (scripts/add_upstream.py), set the "
        "two variables below, redeploy gateway; leave "
        "KEYGATE_BUDGET_USD_TOTAL unset, or if already set confirm "
        f"it allows at least {allowed + 1} more calls (parent "
        f"{allowed} + fork 1) plus prior spend, else the shared "
        "total blocks the fork beat; budget window must outlast "
        "the proof (check KEYGATE_BUDGET_WINDOW_SECONDS); confirm "
        "parent spent_usd_this_machine is 0 (whoami) or reset "
        "spend first, prior demo calls shrink the allowance; a "
        "stream_options 422 retry is a second charged call and "
        "only makes the cap trip one probe sooner",
        f"parent machine: keygate-provider-proof --live --model "
        f"{model}{up} --cap-probe {cap_probe} (stream 200, off-list "
        f"403, dollar cap 429 on probe {allowed})",
        "fork with parent dummy: --expect-denied "
        "token_bound_to_other_machine (403, zero provider spend)",
        "enroll fork, own dummy: --live stream 200",
        "operator revoke fork: --expect-denied identity_revoked "
        "(403, zero provider spend)",
        "delete disposable provider key; restore demo preflight GO; "
        "hibernate machines; stop box verified",
    ]
    report = {"mode": "plan", "live_provider": False,
              "provider_reached": "not_attempted", "model": model,
              "upstream": upstream, "cap_probe": cap_probe,
              "allowed_calls_before_cap": allowed,
              "assumed_max_input_tokens": 128,
              "assumed_max_output_tokens": 16,
              "variables": variables,
              "estimated_max_provider_spend_usd": est_max_usd,
              "beats": beats}
    print("PLAN ONLY -- no network, no token, no spend, not a real "
          "provider call.")
    for k, v in variables.items():
        print(f"{k}={v}")
    print(f"cap trips on probe {allowed} of --cap-probe {cap_probe}; "
          f"estimated max provider spend ${est_max_usd:.8f} "
          f"(parent {allowed} + fork 1 calls at worst-case tokens; "
          "denied beats spend zero)")
    for i, b in enumerate(beats, 1):
        print(f"{i}. {b}")
    if json_path:
        with open(json_path, "w") as f:
            json.dump(report, f, indent=2)
    return 0


SECRET_SHAPED = re.compile(
    r"Bearer\s+[A-Za-z0-9._-]{20,}|\bsk-[A-Za-z0-9_-]{16,}"
    r"|\bdmy_[A-Za-z0-9_-]{8,}")


def verify(paths, json_path):
    """Assemble the one-wake JSON pieces into one honest verdict.

    The wake produces four files (parent stream+off-list+cap,
    fork parent-dummy denied, fork own-dummy stream, revoke
    denied); eyeballing them filming-eve is how a missing beat
    becomes a false claim. This checks, with no network/spend:
    every required beat present and ok, denied beats reached no
    provider, all pieces same model+upstream, no local-fake/plan
    piece passed off as live, and no secret-shaped string in any
    file. Anything owed is named exactly."""
    problems, pieces, seen = [], [], {}
    for path in paths:
        try:
            raw = open(path).read()
            rep = json.loads(raw)
        except (OSError, ValueError) as e:
            problems.append(f"{path}: unreadable proof JSON ({e})")
            continue
        # One piece counted twice is not two beats: passing the
        # parent file twice (or a copy named fork.json) must not
        # stand in for the fork stream that never ran. Same JSON
        # content is the same evidence even re-serialized with
        # different indent/key order, counted once.
        canon = json.dumps(rep, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canon.encode()).hexdigest()
        if digest in seen:
            problems.append(f"{path}: duplicate of {seen[digest]} "
                            f"(same proof piece, re-serialized or "
                            f"not); each beat needs its own run, a "
                            f"copy proves nothing new")
            continue
        seen[digest] = path
        if not isinstance(rep.get("model"), str) \
                or not rep["model"].strip():
            problems.append(f"{path}: no model named; a live piece "
                            f"always records which model answered, "
                            f"a model-less piece proves no provider "
                            f"call")
        if SECRET_SHAPED.search(raw):
            problems.append(f"{path}: secret-shaped string in proof "
                            f"file; packet refused, rotate anything "
                            f"that leaked and re-run")
        if rep.get("mode") != "live":
            problems.append(f"{path}: mode {rep.get('mode')!r} is "
                            f"not live proof (local-fake/plan never "
                            f"counts as a real provider call)")
        pieces.append((path, rep))
    models = {r.get("model") for _, r in pieces}
    upstreams = {r.get("upstream") for _, r in pieces}
    if len(models) > 1:
        problems.append(f"pieces disagree on model: "
                        f"{sorted(models, key=str)}")
    if len(upstreams) > 1:
        problems.append(f"pieces disagree on upstream: "
                        f"{sorted(str(u) for u in upstreams)}")

    def ok_beats(rep):
        return {b.get("beat") for b in rep.get("beats") or []
                if isinstance(b, dict) and b.get("ok") is True}

    def measured(rep):
        m = rep.get("measurements")
        return isinstance(m, dict) \
            and isinstance(m.get("ttft_ms"), (int, float)) \
            and isinstance(m.get("total_ms"), (int, float)) \
            and m["total_ms"] > 0 \
            and "estimated_cost_usd" in m

    live_streams = [r for _, r in pieces
                    if r.get("live_provider") is True
                    and r.get("provider_reached") == "answered"
                    and "live_stream" in ok_beats(r)
                    and measured(r)]
    for path, r in pieces:
        if r.get("live_provider") is True \
                and "live_stream" in ok_beats(r) \
                and not measured(r):
            problems.append(f"{path}: live_stream ok but no "
                            f"ttft/total latency or cost field in "
                            f"measurements; the proof must measure "
                            f"latency and cost, not just claim a "
                            f"stream")
    if len(live_streams) < 2:
        problems.append("owed: two live_stream pieces (parent and "
                        "fork own dummy), each live_provider true "
                        "and provider answered")
    if not any("off_list_route_403" in ok_beats(r)
               for r in live_streams):
        problems.append("owed: off_list_route_403 ok in a live piece")
    if not any("dollar_cap_429" in ok_beats(r) for r in live_streams):
        problems.append("owed: dollar_cap_429 ok (cap stopping use) "
                        "in a live piece")
    for code in ("token_bound_to_other_machine", "identity_revoked"):
        beat = f"expect_denied_{code}"
        if not any(beat in ok_beats(r)
                   and r.get("provider_reached") == "not_reached"
                   for _, r in pieces):
            problems.append(f"owed: {beat} ok with provider not "
                            f"reached (zero spend on that beat)")
    verdict = {"mode": "verify",
               "verdict": ("real_provider_proof_complete"
                           if not problems else "incomplete"),
               "model": next(iter(models)) if len(models) == 1 else None,
               "upstream": (next(iter(upstreams))
                            if len(upstreams) == 1 else None),
               "pieces": [path for path, _ in pieces],
               "problems": problems}
    if problems:
        print("INCOMPLETE real-provider proof packet:")
        for prob in problems:
            print(f"  - {prob}")
    else:
        print(f"REAL-PROVIDER PROOF COMPLETE: model "
              f"{verdict['model']}, upstream {verdict['upstream']}, "
              f"{len(pieces)} pieces, all beats ok, denied beats "
              f"spent zero, no secret-shaped strings.")
    if json_path:
        with open(json_path, "w") as f:
            json.dump(verdict, f, indent=2)
    return 0 if not problems else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--local-fake", action="store_true",
                    help="run the full proof sequence vs a fake provider")
    ap.add_argument("--plan", action="store_true",
                    help="no network/spend: size dollar-cap variables "
                         "and print the one-wake beat order")
    ap.add_argument("--live", action="store_true",
                    help="inside an enrolled machine: one real streaming call")
    ap.add_argument("--model", help="provider model id (required for --live)")
    ap.add_argument("--base", default=None,
        help="gateway base URL (default $KEYGATE_URL, else https "
             "link-local gateway when a CA is pinned via $KEYGATE_CA "
             "or embedded ca.pem, else http)")
    ap.add_argument("--upstream", default=None,
        help="named second upstream (e.g. mistral): proof calls go to "
             "/<name>/v1/... so the demo upstream stays untouched")
    ap.add_argument("--token-env", default="KEYGATE_TOKEN",
                    help="env var holding the dummy (never argv)")
    ap.add_argument("--price-input-per-mtok", type=float, default=None,
        help="provider input price USD per million tokens; with "
             "--price-output-per-mtok, proof JSON records estimated "
             "cost from reported usage")
    ap.add_argument("--price-output-per-mtok", type=float, default=None,
        help="provider output price USD per million tokens")
    ap.add_argument("--cap-probe", type=int, default=0,
        help="also prove the dollar cap in-machine: up to N tiny "
             "calls until the gateway 429 budget_exceeded (0=off, "
             "max 50; each probe is a real provider call)")
    ap.add_argument("--expect-denied", default=None, metavar="CODE",
        help="with --live: one tiny call must be denied 403 with "
             "exactly this gateway code (fork parent-dummy / revoke "
             "beats); a pass spends zero provider money")
    ap.add_argument("--verify", nargs="+", metavar="PROOF_JSON",
                    help="no network/spend: assemble the one-wake "
                         "proof JSON pieces (parent, fork-denied, "
                         "fork, revoke-denied) into one verdict; "
                         "fails naming every owed beat")
    ap.add_argument("--json", help="write the proof report JSON here")
    a = ap.parse_args(argv)
    if a.verify:
        return verify(a.verify, a.json)
    if a.plan:
        return plan(a.model, a.upstream, a.price_input_per_mtok,
                    a.price_output_per_mtok, a.cap_probe, a.json)
    if a.live:
        if not a.model:
            return refusal(a.json, a.model, a.upstream,
                           a.price_input_per_mtok,
                           a.price_output_per_mtok, "arguments",
                           "--live needs --model <provider-model-id> "
                           "(the model your capped key may call)")
        if a.upstream is not None and not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_-]*", a.upstream):
            return refusal(a.json, a.model, a.upstream,
                           a.price_input_per_mtok,
                           a.price_output_per_mtok, "arguments",
                           f"--upstream {a.upstream!r} is not a plain "
                           f"upstream name (letters, digits, - and _ "
                           f"only, no path)")
        if (a.price_input_per_mtok is None) != \
                (a.price_output_per_mtok is None) or \
                (a.price_input_per_mtok is not None and
                 (a.price_input_per_mtok < 0 or
                  a.price_output_per_mtok < 0)):
            return refusal(a.json, a.model, a.upstream,
                           a.price_input_per_mtok,
                           a.price_output_per_mtok, "arguments",
                           "--price-input-per-mtok and "
                           "--price-output-per-mtok go together, both "
                           ">= 0 (one price alone would understate "
                           "the proof cost)")
        if a.expect_denied is not None and (
                not re.fullmatch(r"[a-z][a-z0-9_]*", a.expect_denied)
                or a.cap_probe):
            return refusal(a.json, a.model, a.upstream,
                           a.price_input_per_mtok,
                           a.price_output_per_mtok, "arguments",
                           "--expect-denied takes one plain gateway "
                           "code (e.g. token_bound_to_other_machine, "
                           "identity_revoked) and cannot combine "
                           "with --cap-probe")
        if a.expect_denied:
            return expect_denied(a.model, a.json, a.base,
                                 a.token_env, a.upstream,
                                 a.expect_denied)
        if not 0 <= a.cap_probe <= 50:
            return refusal(a.json, a.model, a.upstream,
                           a.price_input_per_mtok,
                           a.price_output_per_mtok, "arguments",
                           f"--cap-probe {a.cap_probe} is out of "
                           f"bounds: 0 (off) to 50 tiny calls; each "
                           f"probe is a real provider call, so the "
                           f"bound is explicit, never unbounded")
        return live(a.model, a.json, a.base, a.token_env, a.upstream,
                    a.price_input_per_mtok, a.price_output_per_mtok,
                    a.cap_probe)
    if a.local_fake:
        return local_fake(a.json)
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
