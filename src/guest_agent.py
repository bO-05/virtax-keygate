#!/usr/bin/env python3
"""Keygate guest service: minimal gRPC (HTTP/2) server on init's unix socket.
Configure -> register dummy token with gateway, write /tmp/keygate-token.
Hook after-start-from-point / after-wake -> rotate: register fresh token
(host-side binding already rejects the inherited parent token), rewrite file,
regenerate /etc/machine-id if writable. before-capture -> no-op ack.
Pure stdlib; runs from stock python image via command override."""
import glob, json, os, shlex, socket, ssl, sys, threading, urllib.request, uuid

def _default_gateway():
    if os.environ.get("KEYGATE_URL"):
        return os.environ["KEYGATE_URL"]
    # embedded CA present => gateway is TLS; plain default would fail
    # every wake rotation silently (live finding 2026-12-26)
    for cand in ("/usr/local/lib/keygate/ca.pem",
                 os.path.expanduser("~/.local/lib/keygate/ca.pem"),
                 "/tmp/keygate-lib/ca.pem"):
        if os.path.isfile(cand) and os.path.getsize(cand):
            return "https://169.254.169.254"
    return "http://169.254.169.254"

GATEWAY = _default_gateway().rstrip("/")
TOKEN_FILE = "/tmp/keygate-token"

def cli_source():
    """Where keygate_cli.py sits beside this agent in the guest service
    files. Env override first (tests, odd layouts), then beside __file__,
    then any keygate guest service dir (versioned names included)."""
    env = os.environ.get("KEYGATE_CLI_SOURCE")
    if env and os.path.isfile(env):
        return env
    beside = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keygate_cli.py")
    if os.path.isfile(beside):
        return beside
    # scripts/make_guest_service.py writes agent+CLI to the first writable
    # of these inside the machine (the agent itself runs from embedded code)
    for cand in ("/usr/local/lib/keygate/keygate_cli.py",
                 os.path.expanduser("~/.local/lib/keygate/keygate_cli.py"),
                 "/tmp/keygate-lib/keygate_cli.py"):
        if os.path.isfile(cand):
            return cand
    for hit in sorted(glob.glob("/virtax/services/keygate-agent*/keygate_cli.py")):
        return hit
    return None

def install_cli():
    """Put `keygate` on PATH inside the machine, using this service's own
    Python, so a fresh machine needs no python3 in its image and nobody
    hand-places files: `keygate doctor` just works. Idempotent, and a
    failure here must never break token rotation, so it only logs."""
    try:
        src = cli_source()
        if not src:
            log("cli install skipped: keygate_cli.py not beside guest agent")
            return None
        install_dir = os.environ.get("KEYGATE_CLI_INSTALL_DIR", "/usr/local/bin")
        if not os.environ.get("KEYGATE_CLI_INSTALL_DIR") and not os.access(
                os.path.dirname(install_dir) or "/", os.W_OK):
            install_dir = os.path.expanduser("~/.local/bin")
        wrapper = ("#!/bin/sh\n# installed by keygate guest agent; "
                   "real secret never enters this machine\n"
                   f"exec {shlex.quote(sys.executable)} {shlex.quote(src)} \"$@\"\n")
        dst = os.path.join(install_dir, "keygate")
        try:
            if open(dst).read() == wrapper:
                return dst
        except Exception:
            pass
        os.makedirs(install_dir, exist_ok=True)
        tmp = dst + ".tmp"
        with open(tmp, "w") as f:
            f.write(wrapper)
        os.chmod(tmp, 0o755)
        os.replace(tmp, dst)
        log(f"cli installed: {dst} -> {src}")
        return dst
    except Exception as e:
        log(f"cli install failed (rotation unaffected): {e}")
        return None

def log(msg):
    print("keygate-agent " + msg, flush=True)
    for p in ("/tmp/keygate-agent.log", "keygate-agent.log"):
        try:
            with open(p, "a") as f:
                f.write(msg + "\n")
            break
        except Exception:
            pass

_register_lock = threading.Lock()

def write_token(tok):
    """Atomic 0600 token write: tmp in same dir created 0600 (fchmod in
    case it pre-existed wider), fsync, os.replace. A concurrent reader
    sees the old token or the new one, never empty/partial, and the
    bearer dummy is never world-readable during a chmod window."""
    tmp = f"{TOKEN_FILE}.{os.getpid()}.{threading.get_ident()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, tok.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, TOKEN_FILE)

def register(reason):
    # Serialize rotations: two hook calls in parallel (wake + manual
    # `vx machine call`) each register; gateway rotation revokes the
    # earlier token, so if the earlier thread wrote its file last the
    # machine would hold a revoked dummy. One at a time, file always
    # ends with the last issued token.
    with _register_lock:
        return _register(reason)

def _register(reason):
    # Retry: on wake/fork the gateway route may lag the hook by a moment.
    # Init waits 5s for a hook answer, so keep total well under that.
    import time
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(GATEWAY + "/keygate/register", data=b"{}", method="POST",
                                         headers={"Content-Type": "application/json"})
            ca = os.environ.get("KEYGATE_CA")
            if not ca:  # CA embedded beside agent/CLI by make_guest_service --ca
                for cand in (os.path.join(os.path.dirname(os.path.abspath(__file__)), "ca.pem"),
                             "/usr/local/lib/keygate/ca.pem",
                             os.path.expanduser("~/.local/lib/keygate/ca.pem"),
                             "/tmp/keygate-lib/ca.pem"):
                    if os.path.isfile(cand) and os.path.getsize(cand):
                        ca = cand; break
            ctx = ssl.create_default_context(cafile=ca) if ca else None
            with urllib.request.urlopen(req, timeout=1.2, context=ctx) as r:
                out = json.load(r)
            write_token(out["dummy_token"])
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
    install_cli()  # fork/wake: make sure `keygate` is on PATH here too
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
    install_cli()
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
