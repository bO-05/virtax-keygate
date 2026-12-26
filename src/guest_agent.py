#!/usr/bin/env python3
"""Keygate guest service: minimal gRPC (HTTP/2) server on init's unix socket.
Configure -> register dummy token with gateway, write /tmp/keygate-token.
Hook after-start-from-point / after-wake -> rotate: register fresh token
(host-side binding already rejects the inherited parent token), rewrite file,
regenerate /etc/machine-id if writable. before-capture -> no-op ack.
Pure stdlib; runs from stock python image via command override."""
import json, os, socket, ssl, sys, threading, urllib.request, uuid

GATEWAY = os.environ.get("KEYGATE_URL", "http://169.254.169.254").rstrip("/")
TOKEN_FILE = "/tmp/keygate-token"

def log(msg):
    print("keygate-agent " + msg, flush=True)
    for p in ("/tmp/keygate-agent.log", "keygate-agent.log"):
        try:
            with open(p, "a") as f:
                f.write(msg + "\n")
            break
        except Exception:
            pass

def register(reason):
    # Retry: on wake/fork the gateway route may lag the hook by a moment.
    # Init waits 5s for a hook answer, so keep total well under that.
    import time
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(GATEWAY + "/keygate/register", data=b"{}", method="POST",
                                         headers={"Content-Type": "application/json"})
            ctx = ssl.create_default_context(cafile=os.environ["KEYGATE_CA"]) if os.environ.get("KEYGATE_CA") else None
            with urllib.request.urlopen(req, timeout=1.2, context=ctx) as r:
                out = json.load(r)
            with open(TOKEN_FILE, "w") as f:
                f.write(out["dummy_token"])
            os.chmod(TOKEN_FILE, 0o600)  # dummy is still a bearer credential
            log(f"{reason}: identity={out.get('identity')} token rotated attempt={attempt}")
            return out
        except Exception as e:
            last = e
            time.sleep(0.4)
    log(f"{reason}: register failed after retries: {last}")
    return None

def regen_machine_id():
    try:
        with open("/etc/machine-id", "w") as f:
            f.write(uuid.uuid4().hex + "\n")
    except Exception as e:
        print(f"keygate-agent machine-id regen skipped: {e}", flush=True)

def hpack_literal(name, value):
    def enc(s):
        b = s.encode(); return bytes([len(b)]) + b
    return b"\x00" + enc(name) + enc(value)

def frame(ftype, flags, sid, payload):
    return len(payload).to_bytes(3, "big") + bytes([ftype, flags]) + sid.to_bytes(4, "big") + payload

def handle_conn(conn):
    buf = b""
    try:
        conn.settimeout(30)
        preface = conn.recv(24)
        if not preface.startswith(b"PRI * HTTP/2.0"):
            return
        conn.sendall(frame(4, 0, 0, b""))  # SETTINGS
        path = ""
        while True:
            while len(buf) < 9:
                chunk = conn.recv(4096)
                if not chunk: return
                buf += chunk
            ln = int.from_bytes(buf[:3], "big"); ftype, flags = buf[3], buf[4]
            sid = int.from_bytes(buf[5:9], "big")
            while len(buf) < 9 + ln:
                chunk = conn.recv(4096)
                if not chunk: return
                buf += chunk
            payload, buf = buf[9:9+ln], buf[9+ln:]
            if ftype == 4 and not flags & 1:  # SETTINGS -> ACK
                conn.sendall(frame(4, 1, 0, b""))
            elif ftype == 6:  # PING -> ACK
                conn.sendall(frame(6, 1, 0, payload))
            elif ftype == 1:  # HEADERS: scan for :path value bytes
                for p in (b"Configure", b"Hook"):
                    if p in payload: path = p.decode()
                if flags & 1:  # END_STREAM, no data
                    respond(conn, sid, path, b"")
            elif ftype == 0:  # DATA
                if flags & 1:
                    respond(conn, sid, path, payload)
    except Exception as e:
        print(f"keygate-agent conn error: {e}", flush=True)
    finally:
        conn.close()

def respond(conn, sid, path, payload):
    # Live finding 2026-12-26: hooks ARE delivered and answered
    # (worker journal HOOK_AFTER_WAKE answered=["keygate-agent"]) but the
    # token never rotated and no register reached the gateway. The :path
    # scan above only matches uncompressed HPACK literals; tonic Huffman-
    # encodes header values, so "Hook"/"Configure" bytes never appear and
    # path stays "". Fix: rotate on ANY Guest call. before-capture also
    # rotates, which is safe: the parent file gets the fresh token, a fork
    # inheriting it is still bound to the parent id and rejected host-side.
    # A manual `vx machine call` therefore doubles as a rotate operation.
    log(f"call path={path!r} payload_len={len(payload)}")
    register(path.lower() if path else "call")
    if path != "Configure":
        regen_machine_id()
    headers = hpack_literal(":status", "200") + hpack_literal("content-type", "application/grpc")
    conn.sendall(frame(1, 0x4, sid, headers))
    conn.sendall(frame(0, 0, sid, b"\x00\x00\x00\x00\x00"))  # empty message
    trailers = hpack_literal("grpc-status", "0")
    conn.sendall(frame(1, 0x5, sid, trailers))  # END_HEADERS|END_STREAM

def main():
    sock_path = sys.argv[-1]
    print(f"keygate-agent serving {sock_path}", flush=True)
    register("startup")
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path); srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()

if __name__ == "__main__":
    main()
