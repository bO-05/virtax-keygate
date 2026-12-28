#!/usr/bin/env python3
"""Guest agent: a call whose :path is not plain bytes (HPACK Huffman, as
tonic sends) must still rotate the token. Regression for live finding
2026-12-26: hooks answered, token never rotated."""
import os, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import guest_agent

# Ease of access: agent puts `keygate` on PATH with its own Python, so a
# machine image without python3 still gets a working CLI, no hand-placement.
guest_agent.log = lambda msg: None
tmp = tempfile.mkdtemp()
os.environ["KEYGATE_CLI_INSTALL_DIR"] = os.path.join(tmp, "bin")
os.environ["KEYGATE_CLI_SOURCE"] = os.path.join(
    os.path.dirname(__file__), "..", "src", "keygate_cli.py")
dst = guest_agent.install_cli()
assert dst and os.access(dst, os.X_OK), dst
out = subprocess.run([dst, "--version"], capture_output=True, text=True)
assert out.returncode == 0 and "keygate" in out.stdout, out
mtime = os.stat(dst).st_mtime_ns
assert guest_agent.install_cli() == dst  # idempotent: no rewrite
assert os.stat(dst).st_mtime_ns == mtime
os.environ["KEYGATE_CLI_SOURCE"] = os.path.join(tmp, "missing.py")
# beside-__file__ fallback still finds the real CLI in a checkout; a truly
# missing source must log-and-continue, never break rotation.
guest_agent.cli_source = lambda: None
assert guest_agent.install_cli() is None

calls = []
guest_agent.register = lambda reason: calls.append(("register", reason))
guest_agent.regen_machine_id = lambda: calls.append(("regen",))
guest_agent.log = lambda msg: None

class FakeConn:
    def __init__(self): self.sent = b""
    def sendall(self, data): self.sent += data

# Unknown path (Huffman-encoded :path never matched the byte scan)
conn = FakeConn()
guest_agent.respond(conn, 1, "", b"\x00\x00\x00\x00\x02\x08\x03")
assert ("register", "call") in calls, calls
assert ("regen",) in calls, calls
assert b"grpc-status" in conn.sent

# Configure rotates but does not regen machine-id
calls.clear()
guest_agent.respond(FakeConn(), 3, "Configure", b"")
assert calls == [("register", "configure")], calls

# Deploy snippet embeds agent+CLI byte-exact, versioned name + all hooks
import base64, gzip, json, re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import make_guest_service
snip = make_guest_service.snippet("keygate-agent9")
assert 'name = "keygate-agent9"' in snip and "after-wake" in snip
cmd = json.loads(re.search(r"^command = (\[.*\])$", snip, re.M).group(1))
assert cmd[:2] == ["/usr/local/bin/python3", "-c"]
for fn in ("guest_agent.py", "keygate_cli.py"):
    m = re.search(r"'" + fn + r"':'([A-Za-z0-9+/=]+)'", cmd[2])
    assert m, fn
    want = open(os.path.join(os.path.dirname(__file__), "..", "src", fn), "rb").read()
    assert gzip.decompress(base64.b64decode(m.group(1))) == want, fn

# --ca snippet embeds CA byte-exact; without --ca payload empty (skipped)
import tempfile
with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as f:
    f.write(b"-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n")
    ca = f.name
snip = make_guest_service.snippet("keygate-agent10", ca)
cmd = json.loads(re.search(r"^command = (\[.*\])$", snip, re.M).group(1))
m = re.search(r"'ca\.pem':'([A-Za-z0-9+/=]+)'", cmd[2])
assert m and gzip.decompress(base64.b64decode(m.group(1))) == open(ca, "rb").read()
snip = make_guest_service.snippet("keygate-agent11")
cmd = json.loads(re.search(r"^command = (\[.*\])$", snip, re.M).group(1))
assert "'ca.pem':''" in cmd[2] and "if b]" in cmd[2]
print("ALL GUEST AGENT TESTS PASS")
