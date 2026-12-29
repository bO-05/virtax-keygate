"""Real-provider proof harness (queue 1): one command, provider-shaped.

The first real-provider call is owner-gated (capped disposable key into
the secret store). This suite proves the harness that will run it, so
the owner step shrinks to key + one command: --local-fake runs the
exact proof sequence (deny-all enroll, streaming chat, fork parent
dummy denied, fork own dummy allowed, operator revoke, dollar cap)
against a fake OpenAI-style provider through the real gateway code,
with TTFT/usage measured and no secret or dummy in any output.
--live is the in-machine half (dummy from env, never argv) and must
refuse plainly without a model/token instead of guessing.
"""
import json, os, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "provider_proof.py")


def run(*args, env=None):
    e = dict(os.environ)
    e.pop("KEYGATE_TOKEN", None)
    if env:
        e.update(env)
    return subprocess.run([sys.executable, SCRIPT, *args], cwd=ROOT,
                          env=e, capture_output=True, text=True, timeout=60)


with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "proof.json")
    p = run("--local-fake", "--json", out)
    assert p.returncode == 0, p.stdout + p.stderr
    rep = json.load(open(out))
    assert rep["mode"] == "local-fake" and rep["live_provider"] is False
    beats = {b["beat"]: b for b in rep["beats"]}
    for name in ("deny_all_before_enroll", "parent_stream_200",
                 "fork_parent_dummy_denied", "fork_own_dummy_200",
                 "operator_revoke_stops_fork", "dollar_cap_stops_parent",
                 "off_list_route_403", "bare_demo_default_200"):
        assert beats[name]["ok"] is True, beats.get(name)
    assert beats["fork_parent_dummy_denied"]["code"] == \
        "token_bound_to_other_machine"
    assert beats["dollar_cap_stops_parent"]["status"] == 429
    m = rep["measurements"]
    assert m["parent_ttft_ms"] >= 0 and m["parent_total_ms"] >= m["parent_ttft_ms"]
    assert m["usage"] == {"prompt_tokens": 11, "completion_tokens": 4,
                          "total_tokens": 15}, m
    assert m["provider_calls"] == 4, m  # parent x3 + fork x1; capped call never reaches provider
    blob = p.stdout + p.stderr + open(out).read()
    assert "dmy_" not in blob, "dummy leaked into proof output"
    assert "fake-provider-secret" not in blob, "secret leaked into output"
    assert "LOCAL FAKE" in p.stdout and "not a real provider" in p.stdout
print("local-fake proof sequence OK")

# Live mode refuses to guess: no model, then no token env.
p = run("--live")
assert p.returncode == 2 and "--model" in (p.stdout + p.stderr), p.stdout + p.stderr
p = run("--live", "--model", "some-model")
assert p.returncode == 2 and "KEYGATE_TOKEN" in (p.stdout + p.stderr), \
    p.stdout + p.stderr
# Missing dummy must still leave JSON evidence (same one-wake rule as
# transport/rejection failures), never claim a live provider.
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "proof.json")
    p = run("--live", "--model", "some-model", "--upstream", "mistral",
            "--price-input-per-mtok", "0.15",
            "--price-output-per-mtok", "0.60", "--json", out)
    assert p.returncode == 2, p.stdout + p.stderr
    rep = json.load(open(out))
    assert rep["mode"] == "live" and rep["live_provider"] is False, rep
    assert rep["upstream"] == "mistral", rep
    assert rep["measurements"]["estimated_cost_usd"] is None, rep
    assert "KEYGATE_TOKEN" in rep["error_excerpt"], rep
print("live mode plain refusals OK")


# Live mode vs Mistral-native shape: validation error is 422 (not 400)
# when stream_options is unsupported, delta.content can be a list of
# text parts, usage arrives in the final chunk without stream_options.
# A local stand-in gateway proves --live survives that shape; it is
# still not a real provider call.
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class MistralShape(BaseHTTPRequestHandler):
    seen = []
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        MistralShape.seen.append((self.path, body))
        if self.path == "/v1/embeddings":
            payload = b'{"code":"route_not_allowlisted"}'
            self.send_response(403); self.send_header("Content-Length", str(len(payload)))
            self.end_headers(); self.wfile.write(payload); return
        if "stream_options" in body:
            payload = b'{"detail":[{"msg":"extra fields not permitted"}]}'
            self.send_response(422); self.send_header("Content-Length", str(len(payload)))
            self.end_headers(); self.wfile.write(payload); return
        chunks = [
            {"choices": [{"delta": {"role": "assistant", "content": ""}}]},
            {"choices": [{"delta": {"content": [{"type": "text", "text": "keygate proof ok"}]}}]},
            {"choices": [{"delta": {"content": ""}, "finish_reason": "stop"}],
             "usage": {"prompt_tokens": 9, "completion_tokens": 4, "total_tokens": 13}},
        ]
        raw = b"".join(b"data: " + json.dumps(c).encode() + b"\n\n" for c in chunks) + b"data: [DONE]\n\n"
        self.send_response(200); self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers(); self.wfile.write(raw)

srv = ThreadingHTTPServer(("127.0.0.1", 0), MistralShape)
threading.Thread(target=srv.serve_forever, daemon=True).start()
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "live.json")
    p = run("--live", "--model", "mistral-small-latest",
            "--base", f"http://127.0.0.1:{srv.server_port}", "--json", out,
            env={"KEYGATE_TOKEN": "dmy_test_dummy"})
    assert p.returncode == 0, p.stdout + p.stderr
    rep = json.load(open(out))
    assert rep["measurements"]["usage"] == {"prompt_tokens": 9,
        "completion_tokens": 4, "total_tokens": 13}, rep
    assert all(b["ok"] for b in rep["beats"]), rep
    assert "dmy_test_dummy" not in (p.stdout + p.stderr + open(out).read())
srv.shutdown()
print("live mode Mistral-native shape (422 retry, list content) OK")

# Live mode on a TLS gateway: guest service embeds a CA and the CLI
# defaults to verified https; --live must honour KEYGATE_CA the same
# way, or the one real-provider wake dies on CERTIFICATE_VERIFY_FAILED
# while doctor is green. Stand-in is the Mistral shape over https.
import shutil, ssl
if shutil.which("openssl"):
    MistralShape.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), MistralShape)
    with tempfile.TemporaryDirectory() as td:
        cert, key = os.path.join(td, "cert.pem"), os.path.join(td, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-keyout", key, "-out", cert, "-days", "1", "-nodes",
                        "-subj", "/CN=keygate",
                        "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        p = run("--live", "--model", "mistral-small-latest",
                "--base", f"https://127.0.0.1:{srv.server_port}",
                env={"KEYGATE_TOKEN": "dmy_test_dummy", "KEYGATE_CA": cert})
        assert p.returncode == 0, p.stdout + p.stderr
        assert "Traceback" not in p.stderr, p.stderr
    srv.shutdown()
    print("live mode TLS gateway via KEYGATE_CA OK")
else:
    print("SKIP live TLS: openssl absent")

# Unreachable gateway is a plain sentence, never a traceback: the
# operator reading the proof output may be on a phone at 03:00.
p = run("--live", "--model", "mistral-small-latest",
        "--base", "http://127.0.0.1:9",
        env={"KEYGATE_TOKEN": "dmy_test_dummy"})
assert p.returncode == 1 and "Traceback" not in p.stderr, p.stdout + p.stderr
assert "gateway" in (p.stdout + p.stderr).lower(), p.stdout + p.stderr
print("live mode unreachable gateway plain error OK")

# Transport failure must still leave JSON evidence: the one wake
# cannot be re-run just to learn the gateway was unreachable, and
# the report must not claim a live provider was reached.
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "live.json")
    p = run("--live", "--model", "mistral-small-latest",
            "--base", "http://127.0.0.1:9", "--json", out,
            env={"KEYGATE_TOKEN": "dmy_test_dummy"})
    assert p.returncode == 1 and "Traceback" not in p.stderr, p.stdout + p.stderr
    rep = json.load(open(out))
    assert rep["mode"] == "live" and rep["live_provider"] is False, rep
    assert rep["beats"] and rep["beats"][-1]["ok"] is False, rep
    assert rep["error_status"] is None and rep["error_excerpt"], rep
    assert "dmy_test_dummy" not in (p.stdout + p.stderr + open(out).read())
print("live transport failure leaves honest JSON evidence OK")

# TTFT must measure first real content, not the empty role chunk
# providers send first: a flattering false latency in the proof
# report would be a judge-facing lie. Stand-in sends the role chunk
# at once, waits, then sends content; ttft must include the wait.
import time as _time
class SlowContent(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/v1/embeddings":
            payload = b'{"code":"route_not_allowlisted"}'
            self.send_response(403); self.send_header("Content-Length", str(len(payload)))
            self.end_headers(); self.wfile.write(payload); return
        self.send_response(200); self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        role = {"choices": [{"delta": {"role": "assistant", "content": ""}}]}
        self.wfile.write(b"data: " + json.dumps(role).encode() + b"\n\n"); self.wfile.flush()
        _time.sleep(0.5)
        body = {"choices": [{"delta": {"content": "keygate proof ok"}}],
                "usage": {"prompt_tokens": 9, "completion_tokens": 4, "total_tokens": 13}}
        self.wfile.write(b"data: " + json.dumps(body).encode() + b"\n\n")
        self.wfile.flush()
        _time.sleep(0.5)
        self.wfile.write(b"data: [DONE]\n\n"); self.wfile.flush()
srv = ThreadingHTTPServer(("127.0.0.1", 0), SlowContent)
threading.Thread(target=srv.serve_forever, daemon=True).start()
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "live.json")
    p = run("--live", "--model", "mistral-small-latest",
            "--base", f"http://127.0.0.1:{srv.server_port}", "--json", out,
            env={"KEYGATE_TOKEN": "dmy_test_dummy"})
    assert p.returncode == 0, p.stdout + p.stderr
    rep = json.load(open(out))
    assert 400 <= rep["measurements"]["ttft_ms"] <= \
        rep["measurements"]["total_ms"] - 300, rep["measurements"]
srv.shutdown()
print("live TTFT measures first content, not empty role chunk OK")

# A rejected live call still leaves JSON evidence (one wake, no
# re-run to learn why), an unrelated 422 is not retried into a
# duplicate call, and a dummy echoed in the error body is redacted.
class RejectModel(BaseHTTPRequestHandler):
    calls = 0
    def log_message(self, *a): pass
    def do_POST(self):
        RejectModel.calls += 1
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        payload = b'{"detail":[{"msg":"model not found dmy_test_dummy"}]}'
        self.send_response(422); self.send_header("Content-Length", str(len(payload)))
        self.end_headers(); self.wfile.write(payload)
srv = ThreadingHTTPServer(("127.0.0.1", 0), RejectModel)
threading.Thread(target=srv.serve_forever, daemon=True).start()
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "live.json")
    p = run("--live", "--model", "mistral-small-latest",
            "--base", f"http://127.0.0.1:{srv.server_port}", "--json", out,
            env={"KEYGATE_TOKEN": "dmy_test_dummy"})
    assert p.returncode == 1, p.stdout + p.stderr
    assert RejectModel.calls == 1, RejectModel.calls  # no duplicate retry
    rep = json.load(open(out))
    assert rep["error_status"] == 422 and rep["beats"][0]["ok"] is False, rep
    assert rep["measurements"]["stream_options_retry"] is False, rep
    assert "dmy_test_dummy" not in (p.stdout + p.stderr + open(out).read())
srv.shutdown()
print("live rejection leaves redacted JSON, no duplicate retry OK")

# Owner step adds Mistral as a SECOND named upstream so the demo
# cluster stays untouched: gateway then only answers /mistral/v1/...
# and a bare /v1/... proof call dies unknown_upstream on the one
# wake. --upstream NAME must prefix chat + off-list probe alike,
# and a path-shaped name must refuse plainly, never guess.
class NamedUpstream(BaseHTTPRequestHandler):
    seen = []
    def log_message(self, *a): pass
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        NamedUpstream.seen.append(self.path)
        if self.path == "/mistral/v1/embeddings":
            payload = b'{"code":"route_not_allowlisted"}'
            self.send_response(403); self.send_header("Content-Length", str(len(payload)))
            self.end_headers(); self.wfile.write(payload); return
        if self.path != "/mistral/v1/chat/completions":
            payload = b'{"code":"unknown_upstream"}'
            self.send_response(403); self.send_header("Content-Length", str(len(payload)))
            self.end_headers(); self.wfile.write(payload); return
        chunk = {"choices": [{"delta": {"content": "keygate proof ok"}}],
                 "usage": {"prompt_tokens": 9, "completion_tokens": 4,
                           "total_tokens": 13}}
        raw = b"data: " + json.dumps(chunk).encode() + b"\n\ndata: [DONE]\n\n"
        self.send_response(200); self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers(); self.wfile.write(raw)
srv = ThreadingHTTPServer(("127.0.0.1", 0), NamedUpstream)
threading.Thread(target=srv.serve_forever, daemon=True).start()
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "live.json")
    p = run("--live", "--model", "mistral-small-latest",
            "--upstream", "mistral",
            "--price-input-per-mtok", "0.15",
            "--price-output-per-mtok", "0.60",
            "--base", f"http://127.0.0.1:{srv.server_port}", "--json", out,
            env={"KEYGATE_TOKEN": "dmy_test_dummy"})
    assert p.returncode == 0, p.stdout + p.stderr
    rep = json.load(open(out))
    assert rep["upstream"] == "mistral", rep
    # Queue 1 must record provider cost, not just tokens: 9 prompt
    # tokens at $0.15/M + 4 completion at $0.60/M = $0.00000375.
    assert rep["measurements"]["estimated_cost_usd"] == 0.00000375, rep
    assert rep["measurements"]["price_input_per_mtok_usd"] == 0.15, rep
    assert rep["measurements"]["price_output_per_mtok_usd"] == 0.60, rep
    assert NamedUpstream.seen == ["/mistral/v1/chat/completions",
                                  "/mistral/v1/embeddings"], NamedUpstream.seen
srv.shutdown()
p = run("--live", "--model", "mistral-small-latest",
        "--upstream", "../mistral",
        env={"KEYGATE_TOKEN": "dmy_test_dummy"})
assert p.returncode == 2 and "upstream" in (p.stdout + p.stderr), \
    p.stdout + p.stderr
print("live --upstream prefixes named second upstream OK")

# One price without the other would silently understate cost: refuse.
p = run("--live", "--model", "mistral-small-latest",
        "--price-input-per-mtok", "0.15",
        env={"KEYGATE_TOKEN": "dmy_test_dummy"})
assert p.returncode == 2 and "price" in (p.stdout + p.stderr), \
    p.stdout + p.stderr
print("live unpaired price flag refuses plainly OK")

# Argument refusals and a scheme-less gateway base are the last
# exits that leave NO JSON (and the base one tracebacks): the one
# wake must leave evidence for every failure, never claim a live
# provider, and say plainly what to fix.
for args, needle in (
        (["--live"], "--model"),
        (["--live", "--model", "m", "--upstream", "../mistral"],
         "upstream"),
        (["--live", "--model", "m", "--price-input-per-mtok", "0.15"],
         "price")):
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "proof.json")
        p = run(*args, "--json", out,
                env={"KEYGATE_TOKEN": "dmy_test_dummy"})
        assert p.returncode == 2, p.stdout + p.stderr
        assert "Traceback" not in p.stderr, p.stderr
        rep = json.load(open(out))
        assert rep["mode"] == "live" and rep["live_provider"] is False, rep
        assert rep["beats"] and rep["beats"][-1]["ok"] is False, rep
        assert needle in rep["error_excerpt"], rep
        assert "dmy_test_dummy" not in \
            (p.stdout + p.stderr + open(out).read())
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "proof.json")
    p = run("--live", "--model", "mistral-small-latest",
            "--base", "169.254.169.254", "--json", out,
            env={"KEYGATE_TOKEN": "dmy_test_dummy"})
    assert p.returncode == 2, p.stdout + p.stderr
    assert "Traceback" not in p.stderr, p.stderr
    rep = json.load(open(out))
    assert rep["live_provider"] is False, rep
    assert "http" in rep["error_excerpt"], rep
print("live argument/base refusals leave honest JSON, no traceback OK")

# A gateway denial (machine not enrolled, budget spent, route
# off-list) happens BEFORE the provider: the JSON must not claim a
# live provider was reached, or the one wake's evidence overstates
# itself exactly where honesty matters. Gateway errors carry
# code+hint+request_id; provider errors do not. An upstream_*
# gateway failure is honestly "unknown" (the call may have acted).
class GatewayDenial(BaseHTTPRequestHandler):
    reply = (403, {"error": "machine not enrolled",
                   "code": "identity_not_allowed",
                   "hint": "ask the operator to enroll this machine",
                   "request_id": "req_test"})
    def log_message(self, *a): pass
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        status, obj = GatewayDenial.reply
        payload = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers(); self.wfile.write(payload)
srv = ThreadingHTTPServer(("127.0.0.1", 0), GatewayDenial)
threading.Thread(target=srv.serve_forever, daemon=True).start()
for reply, reached, code in (
        ((403, {"error": "machine not enrolled",
                "code": "identity_not_allowed",
                "hint": "ask the operator to enroll this machine",
                "request_id": "req_test"}),
         "gateway_denied", "identity_not_allowed"),
        ((502, {"error": "upstream did not answer",
                "code": "upstream_unreachable",
                "hint": "check the upstream",
                "request_id": "req_test"}),
         "unknown", "upstream_unreachable")):
    GatewayDenial.reply = reply
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "live.json")
        p = run("--live", "--model", "mistral-small-latest",
                "--base", f"http://127.0.0.1:{srv.server_port}",
                "--json", out, env={"KEYGATE_TOKEN": "dmy_test_dummy"})
        assert p.returncode == 1, p.stdout + p.stderr
        rep = json.load(open(out))
        assert rep["live_provider"] is False, rep
        assert rep["provider_reached"] == reached, rep
        assert rep["error_code"] == code, rep
        assert "dmy_test_dummy" not in \
            (p.stdout + p.stderr + open(out).read())
srv.shutdown()
print("live gateway denial never claims provider reached OK")

# A gateway that accepts then hangs (provider slow to first byte,
# gateway wedged) times out waiting for headers: urllib raises
# TimeoutError there, NOT URLError, so post() used to traceback and
# the one wake left no JSON at all. Same for a connection dropped
# while reading an error body. Both must leave honest JSON.
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import provider_proof as pp
_real_urlopen = pp.urllib.request.urlopen
os.environ["KEYGATE_TOKEN"] = "dmy_test_dummy"
try:
    for fake in (lambda *a, **k: (_ for _ in ()).throw(
                     TimeoutError("timed out")),
                 lambda *a, **k: type("R", (), {
                     "code": 422, "status": 422,
                     "read": lambda self: (_ for _ in ()).throw(
                         ConnectionResetError("reset by peer"))})()):
        pp.urllib.request.urlopen = fake
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "live.json")
            try:
                pp.live("mistral-small-latest", out,
                        "http://127.0.0.1:9", "KEYGATE_TOKEN")
                raise AssertionError("live() should have exited")
            except SystemExit as e:
                assert e.code == 1, e.code
            rep = json.load(open(out))
            assert rep["live_provider"] is False, rep
            assert rep["provider_reached"] == "not_reached", rep
            assert "dmy_test_dummy" not in open(out).read()
finally:
    pp.urllib.request.urlopen = _real_urlopen
    del os.environ["KEYGATE_TOKEN"]
print("live header timeout / dropped error body leave honest JSON OK")

# Dollar-cap beat inside the machine (--cap-probe N): queue 1 needs
# "dollar cap stopping use" as evidence, but --live left it as a
# manual host step (repeat by hand, no JSON beat). Bounded opt-in
# probes (tiny non-stream calls) until the gateway's own 429
# budget_exceeded; never unbounded spend, and a cap that does not
# trip within N fails honestly and stays an owed host step.
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class CapGateway(BaseHTTPRequestHandler):
    probes = 0
    trip_after = 2
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(
            int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path.endswith("/v1/embeddings"):
            payload = json.dumps({"error": "off list",
                "code": "route_not_allowlisted", "hint": "h",
                "request_id": "req_t"}).encode()
            self.send_response(403)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers(); self.wfile.write(payload); return
        if body.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b'data: {"choices":[{"delta":'
                             b'{"content":"ok"}}]}\n\ndata: [DONE]\n\n')
            return
        CapGateway.probes += 1
        if CapGateway.probes > CapGateway.trip_after:
            payload = json.dumps({"error": "budget spent",
                "code": "budget_exceeded", "hint": "h",
                "request_id": "req_t", "spent_usd": 0.30,
                "budget_usd": 0.30}).encode()
            self.send_response(429)
        else:
            payload = b'{"choices":[{"message":{"content":"ok"}}]}'
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers(); self.wfile.write(payload)
srv = ThreadingHTTPServer(("127.0.0.1", 0), CapGateway)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_port}"
CapGateway.probes, CapGateway.trip_after = 0, 2
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "live.json")
    p = run("--live", "--model", "mistral-small-latest", "--base", base,
            "--cap-probe", "5", "--json", out,
            env={"KEYGATE_TOKEN": "dmy_test_dummy"})
    assert p.returncode == 0, p.stdout + p.stderr
    rep = json.load(open(out))
    beats = {b["beat"]: b for b in rep["beats"]}
    assert beats["dollar_cap_429"]["ok"] is True, beats
    assert rep["measurements"]["cap_probe"] == {
        "probes": 3, "tripped": True, "code": "budget_exceeded"}, rep
    assert not any("dollar cap" in s for s in rep["owed_host_steps"]), rep
    assert "dmy_test_dummy" not in (p.stdout + p.stderr + open(out).read())
CapGateway.probes, CapGateway.trip_after = 0, 99
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "live.json")
    p = run("--live", "--model", "mistral-small-latest", "--base", base,
            "--cap-probe", "2", "--json", out,
            env={"KEYGATE_TOKEN": "dmy_test_dummy"})
    assert p.returncode == 1, p.stdout + p.stderr
    rep = json.load(open(out))
    beats = {b["beat"]: b for b in rep["beats"]}
    assert beats["dollar_cap_429"]["ok"] is False, beats
    assert rep["measurements"]["cap_probe"]["tripped"] is False, rep
    assert any("dollar cap" in s for s in rep["owed_host_steps"]), rep
srv.shutdown()
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "live.json")
    p = run("--live", "--model", "m", "--cap-probe", "500",
            "--json", out, env={"KEYGATE_TOKEN": "dmy_test_dummy"})
    assert p.returncode == 2, p.stdout + p.stderr
    rep = json.load(open(out))
    assert rep["live_provider"] is False, rep
print("live dollar-cap probe beat OK")


# Cap-probe preflight: whoami already exposes cost/budget/spent, so a
# cap that can never trip (unbounded) or cannot trip within N must
# refuse BEFORE the first real provider call, not after stream+probes.
class PreflightGateway(CapGateway):
    posts = 0
    who = {}
    def do_GET(self):
        payload = json.dumps(PreflightGateway.who).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers(); self.wfile.write(payload)
    def do_POST(self):
        PreflightGateway.posts += 1
        CapGateway.do_POST(self)
srv = ThreadingHTTPServer(("127.0.0.1", 0), PreflightGateway)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_port}"
for who, why in (
    ({"cost_per_call_usd": 0, "budget_usd_per_machine": 0,
      "budget_usd_total": 0, "spent_usd_this_machine": 0,
      "spent_usd_total": 0}, "unbounded"),
    ({"cost_per_call_usd": 0.01, "budget_usd_per_machine": 1.00,
      "budget_usd_total": 0, "spent_usd_this_machine": 0,
      "spent_usd_total": 0}, "100 allowed calls > cap-probe 8"),
    ({"cost_per_call_usd": 0.10, "budget_usd_per_machine": 0.10,
      "budget_usd_total": 0, "spent_usd_this_machine": 0.10,
      "spent_usd_total": 0.10}, "already spent, stream would 429"),
):
    PreflightGateway.who, PreflightGateway.posts = who, 0
    CapGateway.probes, CapGateway.trip_after = 0, 99
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "live.json")
        p = run("--live", "--model", "mistral-small-latest",
                "--base", base, "--cap-probe", "8", "--json", out,
                env={"KEYGATE_TOKEN": "dmy_test_dummy"})
        assert p.returncode == 2, (why, p.stdout + p.stderr)
        rep = json.load(open(out))
        assert rep["live_provider"] is False, (why, rep)
        assert rep["provider_reached"] == "not_attempted", (why, rep)
        assert any(b["beat"] == "cap_preflight" and not b["ok"]
                   for b in rep["beats"]), (why, rep)
        assert PreflightGateway.posts == 0, (why, "provider call spent")
        assert "KEYGATE_BUDGET" in rep["error_excerpt"], (why, rep)
srv.shutdown()
print("live cap-probe preflight refuses before spending OK")

# Fork/revoke beats machine-checked (--expect-denied CODE): exact 403
# code passes with zero provider claim; wrong code and unexpected 200
# fail, and the 200 case honestly records a spent real call.
class DenyGateway(BaseHTTPRequestHandler):
    mode = "deny"
    def log_message(self, *a): pass
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if DenyGateway.mode == "deny":
            payload, status = b'{"code":"token_bound_to_other_machine"}', 403
        elif DenyGateway.mode == "wrong":
            payload, status = b'{"code":"identity_not_allowed"}', 403
        else:
            payload, status = b'{"choices":[]}', 200
        self.send_response(status)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers(); self.wfile.write(payload)

srv = ThreadingHTTPServer(("127.0.0.1", 0), DenyGateway)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_port}"
for mode, rc, live_flag in (("deny", 0, False), ("wrong", 1, False),
                            ("allow", 1, True)):
    DenyGateway.mode = mode
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "fork-denied.json")
        p = run("--live", "--model", "mistral-small-latest",
                "--upstream", "mistral", "--base", base,
                "--expect-denied", "token_bound_to_other_machine",
                "--json", out, env={"KEYGATE_TOKEN": "dmy_test_dummy"})
        assert p.returncode == rc, (mode, p.stdout + p.stderr)
        rep = json.load(open(out))
        assert rep["live_provider"] is live_flag, (mode, rep)
        assert rep["beats"][0]["ok"] is (rc == 0), (mode, rep)
        assert "dmy_test_dummy" not in open(out).read(), mode
srv.shutdown()
print("live expect-denied fork/revoke beats OK")

# --plan sizes the one-wake cap with no network/token/spend: exact
# variables, cap trips inside --cap-probe, shared-total fork warning,
# honest not-a-real-call label; refuses missing prices.
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "plan.json")
    p = run("--plan", "--model", "mistral-small-latest",
            "--upstream", "mistral",
            "--price-input-per-mtok", "0.15",
            "--price-output-per-mtok", "0.60",
            "--cap-probe", "8", "--json", out)
    assert p.returncode == 0, p.stdout + p.stderr
    rep = json.load(open(out))
    assert rep["mode"] == "plan" and rep["live_provider"] is False
    assert rep["provider_reached"] == "not_attempted"
    assert rep["variables"] == {
        "KEYGATE_COST_PER_CALL_USD": "0.000029",
        "KEYGATE_BUDGET_USD_PER_MACHINE": "0.000116"}, rep
    assert rep["allowed_calls_before_cap"] == 4
    assert rep["estimated_max_provider_spend_usd"] == 0.000144
    assert "KEYGATE_BUDGET_USD_TOTAL" in p.stdout
    assert "not a real" in p.stdout and "dmy_" not in p.stdout
p = run("--plan", "--model", "m", "--cap-probe", "8")
assert p.returncode == 2 and "nothing was called" in p.stderr, p.stdout + p.stderr
print("plan sizes one-wake cap, no spend OK")


# --verify assembles the four one-wake JSONs into one verdict: all
# beats present+ok, same model/upstream, denied beats spent zero,
# no secret-shaped string in any file; a missing/failed/local-fake
# piece fails naming exactly what is owed. No network/spend.
def _rep(beats, live=True, reached="answered"):
    return {"mode": "live", "live_provider": live,
            "provider_reached": reached,
            "model": "mistral-small-latest", "upstream": "mistral",
            "beats": [{"beat": b, "ok": True, "detail": "ok"}
                      for b in beats],
            "measurements": {"ttft_ms": 120.0, "total_ms": 640.0,
                             "estimated_cost_usd": 0.00002}}
_pieces = {
    "parent.json": _rep(["live_stream", "off_list_route_403",
                         "dollar_cap_429"]),
    "fork-denied.json": _rep(
        ["expect_denied_token_bound_to_other_machine"],
        live=False, reached="not_reached"),
    "fork.json": _rep(["live_stream", "off_list_route_403"]),
    "revoke-denied.json": _rep(
        ["expect_denied_identity_revoked"],
        live=False, reached="not_reached"),
}
with tempfile.TemporaryDirectory() as td:
    paths = []
    for name, rep in _pieces.items():
        fp = os.path.join(td, name)
        json.dump(rep, open(fp, "w")); paths.append(fp)
    out = os.path.join(td, "verdict.json")
    p = run("--verify", *paths, "--json", out)
    assert p.returncode == 0, p.stdout + p.stderr
    v = json.load(open(out))
    assert v["verdict"] == "real_provider_proof_complete", v
    assert v["model"] == "mistral-small-latest", v
    # Missing revoke piece: fails, names the owed beat.
    p = run("--verify", *paths[:3])
    assert p.returncode == 1 and "identity_revoked" in p.stdout, p.stdout
    # Fork stream never ran, parent piece passed twice: one piece
    # counted twice is not two beats, must not verdict complete.
    p = run("--verify", paths[0], paths[0], paths[1], paths[3])
    assert p.returncode == 1 and "duplicate" in p.stdout, p.stdout
    assert "two live_stream" in p.stdout, p.stdout
    # A byte-identical copy renamed fork.json is the same evidence.
    json.dump(_pieces["parent.json"], open(paths[2], "w"))
    p = run("--verify", *paths)
    assert p.returncode == 1 and "duplicate" in p.stdout, p.stdout
    json.dump(_pieces["fork.json"], open(paths[2], "w"))
    # Re-serialized copy (indent + key order changed) is still the
    # same evidence, not the fork run.
    json.dump(_pieces["parent.json"], open(paths[2], "w"),
              indent=4, sort_keys=True)
    p = run("--verify", *paths)
    assert p.returncode == 1 and "duplicate" in p.stdout, p.stdout
    # Model-less pieces prove no provider call.
    json.dump(dict(_pieces["fork.json"], model=None),
              open(paths[2], "w"))
    p = run("--verify", *paths)
    assert p.returncode == 1 and "no model" in p.stdout, p.stdout
    # Live stream claimed with no latency/cost measurements: owed.
    bare = dict(_pieces["fork.json"])
    bare.pop("measurements")
    json.dump(bare, open(paths[2], "w"))
    p = run("--verify", *paths)
    assert p.returncode == 1 and "measurements" in p.stdout, p.stdout
    json.dump(_pieces["fork.json"], open(paths[2], "w"))
    # Local-fake/plan piece can never pass as live proof.
    fake = dict(_pieces["parent.json"], mode="local-fake",
                live_provider=False)
    json.dump(fake, open(paths[0], "w"))
    p = run("--verify", *paths)
    assert p.returncode == 1 and "not live" in p.stdout, p.stdout
    # Secret-shaped string in a piece: refuse the packet.
    json.dump(_pieces["parent.json"], open(paths[0], "w"))
    leak = dict(_pieces["fork.json"])
    leak["error_excerpt"] = "Bearer abcdefghijklmnopqrstuvwxyz012345"
    json.dump(leak, open(paths[2], "w"))
    p = run("--verify", *paths)
    assert p.returncode == 1 and "secret-shaped" in p.stdout, p.stdout
print("verify assembles one-wake proof packet OK")

print("ALL PROVIDER PROOF TESTS PASS")
