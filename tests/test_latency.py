#!/usr/bin/env python3
"""Latency: WhoIs must not wait out a trailers grace period, and the
gateway must keep client connections alive.

Before fix: whois() set a 0.3s timeout after seeing the machine id and
kept receiving on a connection the gRPC server keeps open, so EVERY
request (register/check/forward/whoami) paid ~301ms of pure waiting
(measured against a keep-open fake). Identity is on the hot path of
every call; that one wait dwarfed everything else the gateway does.
"""
import http.client, json, os, socket, sys, tempfile, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import keygate as kg

def frame(ftype, flags, sid, payload):
    return len(payload).to_bytes(3, "big") + bytes([ftype, flags]) \
        + sid.to_bytes(4, "big") + payload

def fake_worker(reply, fragment=False):
    """Unix-socket fake of the worker WhoIs endpoint. Keeps the
    connection OPEN after replying, like a real gRPC server."""
    path = os.path.join(tempfile.mkdtemp(), "worker.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path); srv.listen(50)
    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            def handle(c=c):
                c.settimeout(2)
                try:
                    data = b""
                    while len(data) <= 60:
                        chunk = c.recv(4096)
                        if not chunk:
                            return
                        data += chunk
                except Exception:
                    pass
                try:
                    if fragment:
                        for i in range(len(reply)):
                            c.sendall(reply[i:i+1]); time.sleep(0.001)
                    else:
                        c.sendall(reply)
                except OSError:
                    return  # client already has its answer and hung up
                time.sleep(1.5)  # keep open: client must not wait for close
                c.close()
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return path

msg = kg._proto_str(1, "mch_latencytest123")
grpc = b"\x00" + len(msg).to_bytes(4, "big") + msg
ok_reply = (frame(4, 0, 0, b"")
            + frame(1, 0x4, 1, kg._hpack_literal(":status", "200"))
            + frame(0, 0, 1, grpc)
            + frame(1, 0x5, 1, kg._hpack_literal("grpc-status", "0")))

sock = fake_worker(ok_reply)
t0 = time.time(); mid = kg.whois(sock, "10.64.0.3"); dt = time.time() - t0
assert mid == "mch_latencytest123", mid
assert dt < 0.15, f"whois waited {dt*1000:.0f}ms on a keep-open server (was 301ms)"

# Fragmented frames: completion judged on complete frames only.
sock = fake_worker(ok_reply, fragment=True)
t0 = time.time(); mid = kg.whois(sock, "10.64.0.3"); dt = time.time() - t0
assert mid == "mch_latencytest123", mid
assert dt < 0.5, f"fragmented whois took {dt*1000:.0f}ms"

# Error trailers (END_STREAM, no DATA): fail fast, do not hang.
err_reply = (frame(4, 0, 0, b"")
             + frame(1, 0x5, 1, kg._hpack_literal("grpc-status", "5")))
sock = fake_worker(err_reply)
t0 = time.time()
try:
    kg.whois(sock, "10.64.0.3")
    raise AssertionError("grpc error reply must raise")
except RuntimeError:
    pass
assert time.time() - t0 < 0.15, "grpc error path waited"

# Keep-alive + elapsed header: two requests, one connection.
tmp = tempfile.mkdtemp()
gate = kg.Keygate({"upstream": "http://127.0.0.1:9",
                   "allow": [{"method": "GET", "prefix": "/v1/"}],
                   "state_path": os.path.join(tmp, "state.json")},
                  "test-secret", worker_sock=None,
                  audit_path=os.path.join(tmp, "audit.jsonl"))
srv = kg.make_server(gate, "127.0.0.1", 0)
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]
conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
for i in range(2):
    conn.request("GET", "/keygate/whoami")
    r = conn.getresponse(); body = json.loads(r.read())
    assert r.status == 200 and body["identity_source"] == "source-address", body
    assert r.version == 11, f"expected HTTP/1.1, got {r.version}"
    assert r.getheader("X-Keygate-Elapsed-Ms") is not None
    assert not r.will_close, "connection must stay alive for reuse"
conn.close(); srv.shutdown()

print("test_latency OK")
