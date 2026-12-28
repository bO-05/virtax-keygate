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
                 "off_list_route_403"):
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

print("ALL PROVIDER PROOF TESTS PASS")
