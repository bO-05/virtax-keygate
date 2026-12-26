#!/usr/bin/env python3
"""Guest agent: a call whose :path is not plain bytes (HPACK Huffman, as
tonic sends) must still rotate the token. Regression for live finding
2026-12-26: hooks answered, token never rotated."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import guest_agent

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

print("ALL GUEST AGENT TESTS PASS")
