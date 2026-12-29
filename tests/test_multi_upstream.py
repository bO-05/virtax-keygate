"""Multi-secret / multi-upstream (incumbent parity, metric 16).

Incumbents (Vault/Doppler/Infisical) hold many secrets; an agent machine
typically needs several APIs at once. Before this unit Keygate held ONE
secret for ONE upstream, so a second API meant a second gateway and a
second dummy. Now: one dummy per machine, operator names upstreams in
config, machine picks by base-URL path (/openai/v1/..., /anthropic/v1/...),
gateway strips the name, judges that upstream's own allowlist, injects
only that upstream's secret. Secrets come from env vars named in config
(secret_env), never from the config file itself.
"""
import json, os, sys, threading, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from keygate import Keygate, make_server
import urllib.request, urllib.error

SEEN = {}
def make_upstream(tag):
    class Upstream(BaseHTTPRequestHandler):
        def _go(self):
            SEEN[tag] = {"path": self.path,
                         **{k.lower(): v for k, v in self.headers.items()}}
            if self.path == "/v1/leaky-other":
                # Upstream A echoing upstream B's secret must still block.
                body = b'{"echo":"anthropic-secret-bbb"}'
            else:
                body = json.dumps({"ok": True, "upstream": tag}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)
        do_GET = _go; do_POST = _go
        def log_message(self, *a): pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

up_a, up_b = make_upstream("openai"), make_upstream("anthropic")
os.environ["KG_TEST_OPENAI_SECRET"] = "openai-secret-aaa"
os.environ["KG_TEST_ANTHROPIC_SECRET"] = "anthropic-secret-bbb"
tmp = tempfile.mkdtemp(prefix="kg-multi-")
config = {"upstreams": [
    {"name": "openai", "upstream": f"http://127.0.0.1:{up_a.server_address[1]}",
     "secret_env": "KG_TEST_OPENAI_SECRET",
     "allow": [{"method": "GET", "prefix": "/v1/"},
               {"method": "POST", "prefix": "/v1/"}]},
    {"name": "anthropic", "upstream": f"http://127.0.0.1:{up_b.server_address[1]}",
     "secret_env": "KG_TEST_ANTHROPIC_SECRET",
     "allow": [{"method": "POST", "prefix": "/v1/messages"}]},
]}
kg = Keygate(config, "", worker_sock=None,
             audit_path=os.path.join(tmp, "audit.jsonl"))
gw = make_server(kg, "127.0.0.1", 0)
threading.Thread(target=gw.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{gw.server_address[1]}"

def call(method, path, headers=None, data=None):
    req = urllib.request.Request(BASE + path, method=method, data=data,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

st, out = call("POST", "/keygate/register")
assert st == 200, out
tok = json.loads(out)["dummy_token"]

# whoami names the upstreams (names + routes only, never URLs or secrets).
st, out = call("GET", "/keygate/whoami")
who = json.loads(out)
assert [u["name"] for u in who["upstreams"]] == ["openai", "anthropic"], who
assert b"secret-aaa" not in out and b"secret-bbb" not in out, out
assert f":{up_a.server_address[1]}".encode() not in out, out
assert f":{up_b.server_address[1]}".encode() not in out, out

# One dummy, two APIs: each upstream gets ONLY its own secret, path stripped.
st, out = call("GET", "/openai/v1/charges", {"Authorization": "Bearer " + tok})
assert st == 200, (st, out)
assert SEEN["openai"]["path"] == "/v1/charges", SEEN
assert SEEN["openai"]["authorization"] == "Bearer openai-secret-aaa", SEEN
assert tok not in json.dumps(SEEN), SEEN

st, out = call("POST", "/anthropic/v1/messages",
               {"x-api-key": tok, "Content-Type": "application/json"}, b"{}")
assert st == 200, (st, out)
assert SEEN["anthropic"]["path"] == "/v1/messages", SEEN
assert SEEN["anthropic"]["x-api-key"] == "anthropic-secret-bbb", SEEN
assert "openai-secret-aaa" not in json.dumps(SEEN["anthropic"]), SEEN

# Per-upstream allowlist: anthropic allows only POST /v1/messages.
st, out = call("GET", "/anthropic/v1/charges", {"Authorization": "Bearer " + tok})
assert st == 403 and json.loads(out)["code"] == "route_not_allowlisted", (st, out)
st, out = call("GET", "/openai/admin/keys", {"Authorization": "Bearer " + tok})
assert st == 403 and json.loads(out)["code"] == "route_not_allowlisted", (st, out)

# Unknown / missing upstream name: plain structured error naming choices.
st, out = call("GET", "/stripe/v1/charges", {"Authorization": "Bearer " + tok})
assert st == 403 and json.loads(out)["code"] == "unknown_upstream", (st, out)
assert "openai" in json.loads(out)["hint"], out
st, out = call("GET", "/v1/charges", {"Authorization": "Bearer " + tok})
assert st == 403 and json.loads(out)["code"] == "unknown_upstream", (st, out)

# Cross-secret leak: openai upstream echoing anthropic's secret blocks.
st, out = call("GET", "/openai/v1/leaky-other", {"Authorization": "Bearer " + tok})
assert st == 502 and json.loads(out)["code"] == "secret_in_response", (st, out)
assert b"anthropic-secret-bbb" not in out, out

# Audit records which upstream, never any secret value.
audit = open(os.path.join(tmp, "audit.jsonl")).read()
assert '"upstream": "openai"' in audit and '"upstream": "anthropic"' in audit
assert "secret-aaa" not in audit and "secret-bbb" not in audit

# Fail-closed config: duplicate names, empty secret_env, bad name, empty list.
for bad, why in [
    ({"upstreams": []}, "empty"),
    ({"upstreams": [dict(config["upstreams"][0]), dict(config["upstreams"][0])]}, "dup"),
    ({"upstreams": [{"name": "x", "upstream": "http://127.0.0.1:9",
                     "secret_env": "KG_TEST_MISSING_SECRET"}]}, "missing secret"),
    ({"upstreams": [{"name": "Bad Name", "upstream": "http://127.0.0.1:9",
                     "secret_env": "KG_TEST_OPENAI_SECRET"}]}, "bad name"),
    ({"upstreams": [{"name": "keygate", "upstream": "http://127.0.0.1:9",
                     "secret_env": "KG_TEST_OPENAI_SECRET"}]}, "reserved"),
    ({"upstreams": [{"name": "x", "upstream": "ftp://127.0.0.1",
                     "secret_env": "KG_TEST_OPENAI_SECRET"}]}, "bad scheme"),
]:
    try:
        Keygate(bad, "", worker_sock=None,
                audit_path=os.path.join(tmp, f"audit-{why}.jsonl"))
        raise AssertionError(f"config accepted but must refuse: {why}")
    except ValueError:
        pass

# Legacy single-secret config still behaves exactly as before.
kg1 = Keygate({"upstream": f"http://127.0.0.1:{up_a.server_address[1]}",
               "allow": [{"method": "GET", "prefix": "/v1/"}]},
              "openai-secret-aaa", worker_sock=None,
              audit_path=os.path.join(tmp, "audit-legacy.jsonl"))
gw1 = make_server(kg1, "127.0.0.1", 0)
threading.Thread(target=gw1.serve_forever, daemon=True).start()
BASE1 = f"http://127.0.0.1:{gw1.server_address[1]}"
req = urllib.request.Request(BASE1 + "/keygate/register", method="POST")
tok1 = json.loads(urllib.request.urlopen(req, timeout=5).read())["dummy_token"]
req = urllib.request.Request(BASE1 + "/v1/charges",
                             headers={"Authorization": "Bearer " + tok1})
assert urllib.request.urlopen(req, timeout=5).status == 200
assert SEEN["openai"]["authorization"] == "Bearer openai-secret-aaa", SEEN


# Default upstream: adding a named second upstream must not break the
# existing bare-path machines (queue-1/filming friction 2026-12-29:
# converting single->multi made /v1/... unknown_upstream, so the demo
# path died until restore). Mark the existing upstream "default": true
# and bare paths route to it; named paths still win.
cfg_def = {"upstreams": [dict(config["upstreams"][0], default=True),
                         dict(config["upstreams"][1])]}
kgd = Keygate(cfg_def, "", worker_sock=None,
              audit_path=os.path.join(tmp, "audit-default.jsonl"))
gwd = make_server(kgd, "127.0.0.1", 0)
threading.Thread(target=gwd.serve_forever, daemon=True).start()
BASED = f"http://127.0.0.1:{gwd.server_address[1]}"
def calld(method, path, headers=None, data=None):
    req = urllib.request.Request(BASED + path, method=method, data=data,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
st, out = calld("POST", "/keygate/register"); assert st == 200, out
tokd = json.loads(out)["dummy_token"]
st, out = calld("GET", "/keygate/whoami")
who = json.loads(out)
assert [u.get("default") for u in who["upstreams"]] == [True, False], who
st, out = calld("GET", "/v1/charges", {"Authorization": "Bearer " + tokd})
assert st == 200, (st, out)  # bare path = default upstream, unchanged
assert SEEN["openai"]["path"] == "/v1/charges", SEEN
assert SEEN["openai"]["authorization"] == "Bearer " + os.environ["KG_TEST_OPENAI_SECRET"], SEEN
st, out = calld("POST", "/anthropic/v1/messages",
                {"x-api-key": tokd, "Content-Type": "application/json"}, b"{}")
assert st == 200, (st, out)  # named still wins over default
assert SEEN["anthropic"]["x-api-key"] == "anthropic-secret-bbb", SEEN
# Bare path is judged by the DEFAULT upstream allowlist, not blessed wide.
st, out = calld("GET", "/admin/keys", {"Authorization": "Bearer " + tokd})
assert st == 403 and json.loads(out)["code"] == "route_not_allowlisted", (st, out)
for bad, why in [
    ({"upstreams": [dict(config["upstreams"][0], default=True),
                    dict(config["upstreams"][1], default=True)]}, "two defaults"),
    ({"upstreams": [dict(config["upstreams"][0], default="yes")]}, "non-bool default"),
]:
    try:
        Keygate(bad, "", worker_sock=None,
                audit_path=os.path.join(tmp, f"audit-{why}.jsonl"))
        raise AssertionError(f"config accepted but must refuse: {why}")
    except ValueError:
        pass
print("default upstream bare-path OK")

# Unknown config keys refuse to start (queue-1/filming friction
# 2026-12-29): a typo'd "defualt": true was silently ignored (bare demo
# path then dies unknown_upstream) and a typo'd budget key silently
# left spend unbounded. Refuse, naming the typo and the likely key.
for bad, typo, likely in [
    ({"upstreams": [dict(config["upstreams"][0], defualt=True)]},
     "defualt", "default"),
    ({"upstreams": [dict(config["upstreams"][0])],
      "budget_usd_per_machin": 1.0, "cost_per_call_usd": 0.01},
     "budget_usd_per_machin", "budget_usd_per_machine"),
    ({"allowed_identites": ["m1"]}, "allowed_identites",
     "allowed_identities"),
]:
    try:
        Keygate(bad, "", worker_sock=None,
                audit_path=os.path.join(tmp, f"audit-typo-{typo}.jsonl"))
        raise AssertionError(f"typo config accepted: {typo}")
    except ValueError as e:
        assert typo in str(e) and likely in str(e), (typo, e)
print("unknown config key refusal OK")

print("test_multi_upstream OK")

# Adding a second upstream to an EXISTING cluster (queue-1 one-wake,
# 2026-12-29): until now the operator hand-wrote KEYGATE_UPSTREAMS JSON
# inside cluster.toml variables on filming eve -- one typo and the
# gateway refuses to start or bare demo paths die. scripts/add_upstream.py
# renders the exact variables additions (existing upstream marked
# default, new secret only as a store reference) and validates them by
# constructing the real gateway config with fake secrets in a scrubbed
# subprocess, so no real secret is read or printed.
import subprocess
ROOT = os.path.join(os.path.dirname(__file__), "..")
def add_up(*extra):
    return subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "add_upstream.py"),
         "--existing-upstream", "http://127.0.0.1:18080",
         "--existing-allow", "GET:/v1/charges",
         "--existing-allow", "POST:/v1/charges",
         "--name", "mistral", "--upstream", "https://api.mistral.ai",
         "--secret-env", "PROVIDER_SECRET",
         "--allow", "POST:/v1/chat/completions", *extra],
        capture_output=True, text=True)
p = add_up("--secret-store", "sto_test123")
assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
line = next(l for l in p.stdout.splitlines()
            if l.startswith("KEYGATE_UPSTREAMS = "))
entries = json.loads(json.loads(line.split(" = ", 1)[1]))
assert [e["name"] for e in entries] == ["demo", "mistral"], entries
assert entries[0]["default"] is True
assert entries[0]["secret_env"] == "REAL_SECRET"
assert entries[0]["allow"] == [{"method": "GET", "prefix": "/v1/charges"},
                               {"method": "POST", "prefix": "/v1/charges"}]
assert entries[1] == {"name": "mistral",
                      "upstream": "https://api.mistral.ai",
                      "secret_env": "PROVIDER_SECRET",
                      "allow": [{"method": "POST",
                                 "prefix": "/v1/chat/completions"}]}, entries
assert 'PROVIDER_SECRET = { store = "sto_test123", ' \
       'name = "PROVIDER_SECRET" }' in p.stdout, p.stdout
assert "validated" in p.stdout and "rollback" in p.stdout.lower()
assert "fake" not in p.stdout.lower().split("validated")[0], p.stdout
p = add_up()
assert p.returncode == 0 and "sto_" in p.stdout, (p.stdout, p.stderr)
for extra, why in [
        (["--secret-env", "REAL_SECRET"], "same secret env both upstreams"),
        (["--secret-env", "KEYGATE_OPERATOR_TOKEN"], "operator token secret"),
        (["--name", "keygate"], "reserved name"),
        (["--name", "demo"], "duplicate name"),
        (["--upstream", "http://api.mistral.ai"], "plain http public"),
        (["--allow", "chat"], "malformed allow"),
        (["--secret-store", "not-a-store"], "bad store id"),
        (["--upstream", "https://user:pass@api.mistral.ai"], "userinfo")]:
    # later flags win in argparse, so these override the good defaults
    p = add_up(*extra)
    assert p.returncode != 0, (why, p.stdout, p.stderr)
print("add_upstream renderer OK")
