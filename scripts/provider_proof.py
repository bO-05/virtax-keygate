#!/usr/bin/env python3
"""Real-provider proof: one streaming chat call through Keygate, fork-safe.

Vault/Infisical/Doppler hand the real key to the machine; copy the
machine, copy the key. Keygate keeps the real key on the host: the
machine holds a dummy, the gateway checks who asks and injects the
real key only into allowlisted calls, and a fork gets a new dummy.

Two modes:

  python3 scripts/provider_proof.py --local-fake [--json proof.json]
      The whole proof sequence against a fake OpenAI-style provider
      through the real gateway code: deny-all before enroll, parent
      streams a chat answer (time to first token + usage measured),
      fork presenting the parent dummy denied, fork enrolled with its
      own dummy allowed, operator revoke stops the fork, dollar cap
      stops the parent, off-list route 403. LOCAL FAKE only -- this
      proves the harness, not a real provider.

  keygate run --as KEYGATE_TOKEN -- python3 provider_proof.py \
      --live --model <provider-model> [--json proof.json]
      Inside an enrolled machine, with the real provider key only in
      the host secret store: streams one small real chat completion
      with the dummy, measures first-token/total time, reads usage
      when the provider sends it, probes an off-list route, and
      prints the exact host-side fork/revoke/cap steps still owed.
      The dummy comes from the environment, never argv, and neither
      dummy nor real key is ever printed.
"""
import argparse, contextlib, io, json, os, ssl, sys, tempfile, threading, time
import urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

FAKE_SECRET = "fake-provider-secret-for-local-proof"
FAKE_OPERATOR = "fake-operator-token-for-local-proof"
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


def local_fake(json_path):
    from keygate import Keygate
    provider = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    os.environ["KEYGATE_OPERATOR_TOKEN"] = FAKE_OPERATOR
    tmp = tempfile.mkdtemp(prefix="keygate-provider-proof-")
    cfg = {"upstream": f"http://127.0.0.1:{provider.server_port}",
           "allowed_identities": [],  # deny-all until operator enrolls
           "allow": [{"method": "POST", "prefix": CHAT}],
           "cost_per_call_usd": 0.01, "budget_usd_per_machine": 0.03,
           "budget_usd_total": 1.00,
           "state_path": os.path.join(tmp, "state.json")}
    with contextlib.redirect_stdout(io.StringIO()):
        kg = Keygate(cfg, FAKE_SECRET, worker_sock=None,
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
        st, out = call("POST", CHAT,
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

    # Enroll the fork first: deny-all checks enrollment before token
    # binding, so an unenrolled fork hears identity_not_allowed; the
    # copied-dummy denial is what an enrolled fork must get.
    st, who_f = call("GET", "/keygate/whoami", {}, b"", FORK)
    enroll(who_f["identity"])
    st, out = call("POST", CHAT,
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

    st, out = call("POST", "/v1/embeddings",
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

    for _ in range(2):  # parent calls 2 and 3 reach its $0.03 cap exactly
        st, content, *_ = stream(parent_dummy, PARENT)
        assert st == 200, (st, content)
    st, out, *_ = stream(parent_dummy, PARENT)
    meas["provider_calls"] = FakeProvider.calls
    beat("dollar_cap_stops_parent",
         st == 429 and out.get("code") == "budget_exceeded"
         and FakeProvider.calls == 4,
         "parent spent its $0.03 cap ($0.01/call); next call 429 "
         "budget_exceeded before the provider (4 provider calls total)",
         status=st, code=out.get("code") if isinstance(out, dict) else None)
    provider.shutdown()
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


def live(model, json_path, base, token_env):
    token = os.environ.get(token_env, "")
    if not token:
        print(f"✗ no dummy in ${token_env}: run inside the machine via "
              f"keygate run --as {token_env} -- python3 provider_proof.py "
              f"--live --model {model}", file=sys.stderr)
        return 2
    beats = []
    ca = gateway_ca()
    if base is None:
        base = os.environ.get("KEYGATE_URL") or (
            "https://169.254.169.254" if ca else "http://169.254.169.254")
    ctx = ssl.create_default_context(cafile=ca) if ca and \
        base.startswith("https://") else None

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
            print(f"\u2717 cannot reach the gateway at {base}: {e.reason}; "
                  f"{hint}", file=sys.stderr)
            raise SystemExit(1)

    payload = {"model": model, "messages": PROMPT, "max_tokens": 16,
               "stream": True, "stream_options": {"include_usage": True}}
    t0 = time.perf_counter()
    resp = post(CHAT, payload)
    if getattr(resp, "code", 200) in (400, 422):
        # Provider rejects the usage option (OpenAI-style 400,
        # Mistral-native validation 422); usage may still arrive.
        payload.pop("stream_options")
        resp = post(CHAT, payload)
    status = getattr(resp, "status", getattr(resp, "code", None))
    raw, ttft = b"", None
    if status == 200:
        while True:
            chunk = resp.read(4096)
            if not chunk:
                break
            raw += chunk
            if ttft is None and b'"content"' in raw:
                ttft = (time.perf_counter() - t0) * 1000
    else:
        raw = resp.read()
    total = (time.perf_counter() - t0) * 1000
    content, usage = parse_sse(raw) if status == 200 else ("", None)
    ok = status == 200 and bool(content) and token.encode() not in raw
    beats.append({"beat": "live_stream", "ok": ok, "status": status,
                  "detail": f"streamed {len(content)} chars, first token "
                            f"{ttft and round(ttft)} ms, total {round(total)} ms"})
    print(f"{'✓' if ok else '✗'} live_stream: {beats[-1]['detail']}")
    if not ok:
        print(f"provider/gateway said {status}: "
              f"{raw[:300].decode('utf-8', 'replace')}", file=sys.stderr)
        return 1
    resp = post("/v1/embeddings", {"model": model, "input": "probe"})
    status = getattr(resp, "status", getattr(resp, "code", None))
    body = resp.read()
    ok = status == 403 and b"route_not_allowlisted" in body
    beats.append({"beat": "off_list_route_403", "ok": ok, "status": status,
                  "detail": "off-list route denied 403 route_not_allowlisted"})
    print(f"{'✓' if ok else '✗'} off_list_route_403: {status}")
    report = {"mode": "live", "live_provider": True, "model": model,
              "beats": beats,
              "measurements": {"ttft_ms": ttft and round(ttft, 1),
                               "total_ms": round(total, 1), "usage": usage},
              "owed_host_steps": [
                  "fork the machine; fork presenting this dummy must get "
                  "403 token_bound_to_other_machine",
                  "enroll fork from host; fork own dummy streams 200",
                  "operator revoke fork; fork call denied",
                  "dollar cap: repeat until 429 budget_exceeded",
                  "delete the disposable provider key; restore demo "
                  "preflight GO; hibernate machines; stop box verified"]}
    if json_path:
        with open(json_path, "w") as f:
            json.dump(report, f, indent=2)
    print("Live in-machine beats done. Host-side fork/revoke/cap steps "
          "still owed (listed in the JSON report).")
    return 0 if all(b["ok"] for b in beats) else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--local-fake", action="store_true",
                    help="run the full proof sequence vs a fake provider")
    ap.add_argument("--live", action="store_true",
                    help="inside an enrolled machine: one real streaming call")
    ap.add_argument("--model", help="provider model id (required for --live)")
    ap.add_argument("--base", default=None,
        help="gateway base URL (default $KEYGATE_URL, else https "
             "link-local gateway when a CA is pinned via $KEYGATE_CA "
             "or embedded ca.pem, else http)")
    ap.add_argument("--token-env", default="KEYGATE_TOKEN",
                    help="env var holding the dummy (never argv)")
    ap.add_argument("--json", help="write the proof report JSON here")
    a = ap.parse_args(argv)
    if a.live:
        if not a.model:
            print("✗ --live needs --model <provider-model-id> "
                  "(the model your capped key may call)", file=sys.stderr)
            return 2
        return live(a.model, a.json, a.base, a.token_env)
    if a.local_fake:
        return local_fake(a.json)
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
