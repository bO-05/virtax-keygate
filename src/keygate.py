#!/usr/bin/env python3
"""Keygate host-service gateway. Pure stdlib so it runs from a stock python image
via command override (no custom OCI image / registry needed for MVP).

Identity: WhoIs gRPC call to worker socket (minimal HTTP/2 client below);
fallback to source IP binding if WhoIs fails, logged in audit as identity_source.
Dummy tokens bind host-side to caller identity on first register/use; a fork
(new machine id / new address) presenting the parent token is rejected even
before its guest hook rotates credentials.
Real secret arrives via env var injected from virtax secret store; never logged,
never returned. Upstream allowlist from config JSON.
"""
import json, os, socket, ssl, sys, time, secrets, hashlib, threading, urllib.request, urllib.error, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------- minimal gRPC WhoIs over unix socket (HTTP/2 prior knowledge) ----------
def _hpack_literal(name, value):
    def enc_str(s):
        b = s.encode()
        assert len(b) < 127
        return bytes([len(b)]) + b
    return b"\x00" + enc_str(name) + enc_str(value)

def _frame(ftype, flags, sid, payload):
    return len(payload).to_bytes(3, "big") + bytes([ftype, flags]) + sid.to_bytes(4, "big") + payload

def _proto_str(field, s):
    b = s.encode()
    return bytes([(field << 3) | 2, len(b)]) + b

def _parse_proto_strings(buf):
    out, i = [], 0
    while i < len(buf):
        tag = buf[i]; i += 1
        field, wire = tag >> 3, tag & 7
        if wire == 2:
            if i >= len(buf): break
            ln = buf[i]; i += 1
            if ln & 0x80:
                if i >= len(buf): break
                ln = (ln & 0x7f) | (buf[i] << 7); i += 1
            chunk = buf[i:i+ln]; i += ln
            try:
                txt = chunk.decode()
                if txt.isprintable():
                    out.append((field, txt))
                else:
                    out += [(field, t) for _, t in _parse_proto_strings(chunk)]
            except Exception:
                out += [(field, t) for _, t in _parse_proto_strings(chunk)]
        elif wire == 0:
            while i < len(buf) and buf[i] & 0x80: i += 1
            i += 1
        else:
            break
    return out

def whois(worker_sock, address, timeout=3.0):
    """Return machine id string or None. Raises on transport error."""
    msg = _proto_str(1, address)
    grpc_msg = b"\x00" + len(msg).to_bytes(4, "big") + msg
    headers = b"".join([
        _hpack_literal(":method", "POST"),
        _hpack_literal(":scheme", "http"),
        _hpack_literal(":path", "/virtax.cluster.Hosted/WhoIs"),
        _hpack_literal(":authority", "localhost"),
        _hpack_literal("content-type", "application/grpc"),
        _hpack_literal("te", "trailers"),
    ])
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(worker_sock)
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    s.sendall(_frame(4, 0, 0, b""))                       # SETTINGS
    s.sendall(_frame(1, 0x4, 1, headers))                 # HEADERS END_HEADERS
    s.sendall(_frame(0, 0x1, 1, grpc_msg))                # DATA END_STREAM
    data = b""
    try:
        while len(data) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            if b"grpc-status" in data or b"mch_" in data:
                # give trailers a brief chance, then stop
                s.settimeout(0.3)
    except socket.timeout:
        pass
    finally:
        s.close()
    # find DATA frames payload
    i = 0
    payloads = b""
    while i + 9 <= len(data):
        ln = int.from_bytes(data[i:i+3], "big"); ftype = data[i+3]
        payload = data[i+9:i+9+ln]
        if ftype == 0:
            payloads += payload
        i += 9 + ln
    if len(payloads) >= 5:
        body = payloads[5:]
        for field, txt in _parse_proto_strings(body):
            if txt.startswith("mch_"):
                return txt
    if b"grpc-status" in data:
        raise RuntimeError("whois grpc error: " + data[-200:].decode(errors="replace"))
    return None

# ---------- gateway ----------
def _chain_hash(prev, record):
    body = json.dumps({k: v for k, v in record.items() if k != "hash"},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + body).encode()).hexdigest()

def verify_audit(path):
    """Return (ok, count, error). Recomputes the hash chain; any edited,
    deleted, or reordered line breaks it."""
    prev, n = "genesis", 0
    try:
        lines = open(path).read().splitlines()
    except FileNotFoundError:
        return True, 0, None
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except Exception:
            return False, n, f"line {i+1}: not json"
        if rec.get("prev") != prev:
            return False, n, f"line {i+1}: prev mismatch (deleted/reordered?)"
        if rec.get("hash") != _chain_hash(prev, rec):
            return False, n, f"line {i+1}: hash mismatch (edited?)"
        prev, n = rec["hash"], n + 1
    return True, n, None

def normalize_path(raw):
    """First principles: the allowlist must judge the ROUTE the upstream
    will see, not the raw string. /v1/../admin/keys and /v1/%2e%2e/admin
    both start with /v1/ as strings and both escape it as routes on any
    upstream that normalizes dot-segments. Returns (path, query) with the
    path percent-decoded for judging, or None for anything unsafe:
    absolute-form URLs, backslashes, control chars, dot segments, or
    empty segments (//). Query is split off so it never reaches the audit
    log (callers put secrets in query strings)."""
    try:
        parts = urllib.parse.urlsplit(raw)
    except Exception:
        return None
    if parts.scheme or parts.netloc or "\\" in raw:
        return None
    path = urllib.parse.unquote(parts.path)
    if not path.startswith("/") or any(ord(c) < 32 for c in path):
        return None
    segments = path.split("/")[1:]
    if any(seg in (".", "..") for seg in segments):
        return None
    if any(seg == "" for seg in segments[:-1]):  # // inside; trailing / ok
        return None
    return path, parts.query

def route_allowed(allow, method, path):
    """Prefix match on segment boundaries: an allow prefix of /v1 must
    not bless /v1evil. Prefix /v1/ blesses /v1/<anything> only."""
    for a in allow:
        if a["method"] != method:
            continue
        prefix = a["prefix"]
        if prefix.endswith("/"):
            if path.startswith(prefix):
                return True
        elif path == prefix or path.startswith(prefix + "/"):
            return True
    return False

def err(code, message, hint):
    """Structured error: stable code for programs, plain message + next step
    for humans (incumbent bar: Doppler/Infisical errors say what to do)."""
    return {"error": message, "code": code, "hint": hint}

class Keygate:
    def __init__(self, config, real_secret, worker_sock=None, audit_path="audit.jsonl"):
        self.upstream = config.get("upstream", "http://127.0.0.1:18080").rstrip("/")
        self.allow = config.get("allow", [{"method": "GET", "prefix": "/v1/"}])
        self.real_secret = real_secret
        self.worker_sock = worker_sock
        self.audit_path = audit_path
        # Durable bindings: token_hash -> {identity, created, revoked}.
        # Point state_path at persistent storage; default sits next to audit.
        self.state_path = config.get("state_path") or os.path.join(
            os.path.dirname(os.path.abspath(audit_path)), "keygate-state.json")
        self.bindings = self._load_state()
        # Who may USE the proxy, not just hold a dummy: None = any machine
        # that can reach the gateway may register (demo default, stated in
        # README threat model); a list = only those identities, ever.
        allowed = config.get("allowed_identities")
        self.allowed_identities = set(allowed) if allowed else None
        # Identity strength: with a worker socket configured, a WhoIs
        # failure must not silently downgrade fork binding to source
        # address. Fallback is opt-in; without a worker (local dev) the
        # address identity is explicit and doctor flags it.
        self.allow_address_fallback = bool(config.get("allow_address_fallback"))
        self.rate = {}       # identity -> [timestamps]
        self.rate_limit = config.get("rate_limit_per_min", 60)
        self.lock = threading.Lock()          # audit chain
        self.state_lock = threading.Lock()    # bindings
        self._audit_prev = self._last_audit_hash()

    def _load_state(self):
        try:
            data = json.load(open(self.state_path))
            return data.get("bindings", {}) if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_state(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.state_path)), exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"bindings": self.bindings}, f)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.state_path)

    def _last_audit_hash(self):
        try:
            lines = [l for l in open(self.audit_path).read().splitlines() if l.strip()]
            return json.loads(lines[-1])["hash"] if lines else "genesis"
        except Exception:
            return "genesis"

    def audit(self, **kw):
        with self.lock:
            kw["ts"] = round(time.time(), 3)
            kw["prev"] = self._audit_prev
            kw["hash"] = _chain_hash(self._audit_prev, kw)
            self._audit_prev = kw["hash"]
            line = json.dumps(kw, sort_keys=True)
            print("AUDIT " + line, flush=True)
            try:
                with open(self.audit_path, "a") as f:
                    f.write(line + "\n"); f.flush(); os.fsync(f.fileno())
            except Exception:
                pass

    def identity(self, src_ip):
        if self.worker_sock:
            try:
                mid = whois(self.worker_sock, src_ip)
                if mid:
                    return mid, "whois"
            except Exception as e:
                self.audit(event="whois_error", src=src_ip, error=str(e)[:200])
        return "addr:" + src_ip, "source-address"

    def identity_trusted(self, src):
        return src == "whois" or not self.worker_sock or self.allow_address_fallback

    def register(self, src_ip, ident=None, src=None):
        if ident is None:  # direct callers; handle() passes its one lookup
            ident, src = self.identity(src_ip)
        token = "dmy_" + secrets.token_hex(16)
        th = hashlib.sha256(token.encode()).hexdigest()
        rotated = 0
        with self.state_lock:
            # Rotation semantics: a fresh register (wake/fork hook) revokes
            # every earlier token for this identity, so a captured or
            # inherited copy of the old token dies at rotation time.
            for old, rec in self.bindings.items():
                if rec["identity"] == ident and not rec.get("revoked"):
                    rec["revoked"] = True; rotated += 1
            # Prune long-revoked bindings so register spam cannot grow the
            # state file without bound; recent revocations stay so check
            # can still say "revoked" instead of "unknown".
            cutoff = time.time() - 7 * 86400
            for old in [h for h, r in self.bindings.items()
                        if r.get("revoked") and r.get("created", 0) < cutoff]:
                del self.bindings[old]
            self.bindings[th] = {"identity": ident, "created": round(time.time(), 3),
                                 "revoked": False}
            self._save_state()
        self.audit(event="register", identity=ident, identity_source=src,
                   rotated_revoked=rotated)
        return token, ident

    def revoke(self, token, ident):
        th = hashlib.sha256(token.encode()).hexdigest() if token else ""
        with self.state_lock:
            rec = self.bindings.get(th)
            if not rec or rec["identity"] != ident or rec.get("revoked"):
                return False
            rec["revoked"] = True
            self._save_state()
        self.audit(event="revoke", identity=ident)
        return True

    def handle(self, method, raw_path, headers, body, src_ip):
        ident, src = self.identity(src_ip)
        token = headers.get("authorization", "").removeprefix("Bearer ").strip()
        norm = normalize_path(raw_path)
        path, query = norm if norm else (raw_path.split("?")[0], "")
        if path == "/keygate/register" and method == "POST":
            if not self.identity_trusted(src):
                self.audit(event="deny", reason="identity_unverified", identity=ident, path=path)
                return 503, err("identity_unverified", "worker WhoIs unavailable; refusing to bind a token to a source address", "operator: check the worker socket, or explicitly set allow_address_fallback if address binding is acceptable")
            if self.allowed_identities is not None and ident not in self.allowed_identities:
                self.audit(event="deny", reason="identity_not_allowed", identity=ident, path=path)
                return 403, err("identity_not_allowed", "this machine is not on the operator allowlist for secret use", "ask the operator to add this machine identity to allowed_identities")
            token, _ = self.register(src_ip, ident, src)
            return 200, {"dummy_token": token, "identity": ident}
        if path == "/keygate/whoami" and method == "GET":
            return 200, {"identity": ident, "identity_source": src, "src": src_ip,
                         "identity_trusted": self.identity_trusted(src),
                         "registration": "allowlist" if self.allowed_identities else "open",
                         "allowed": self.allowed_identities is None or ident in self.allowed_identities}
        if path == "/keygate/check" and method == "GET":
            # Token validity without touching upstream or the rate limit, so
            # CLIs/doctors can probe before launching the real app.
            th = hashlib.sha256(token.encode()).hexdigest() if token else ""
            with self.state_lock:
                rec = dict(self.bindings[th]) if th in self.bindings else None
            if not self.identity_trusted(src):
                return 200, {"valid": False, "identity": ident, **err("identity_unverified", "worker WhoIs unavailable; token binding cannot be verified", "operator: check the worker socket")}
            if self.allowed_identities is not None and ident not in self.allowed_identities:
                return 200, {"valid": False, "identity": ident, **err("identity_not_allowed", "this machine is not on the operator allowlist for secret use", "ask the operator to add this machine identity to allowed_identities")}
            if not token or rec is None:
                return 200, {"valid": False, "identity": ident, **err("unknown_token", "unknown dummy token", "register first: keygate register")}
            if rec.get("revoked"):
                return 200, {"valid": False, "identity": ident, **err("token_revoked", "dummy token revoked or rotated", "register for a fresh one: keygate register")}
            if rec["identity"] != ident:
                return 200, {"valid": False, "identity": ident, **err("token_bound_to_other_machine", "dummy token is bound to a different machine", "fork guard: register this machine's own token: keygate register")}
            return 200, {"valid": True, "identity": ident, "identity_source": src}
        if path == "/keygate/revoke" and method == "POST":
            if self.revoke(token, ident):
                return 200, {"revoked": True, "identity": ident}
            self.audit(event="deny", reason="revoke_not_owner", identity=ident, path=path)
            return 403, err("revoke_not_owner", "token not owned by this machine or already revoked", "only the machine a token is bound to can revoke it; check with: keygate check")
        if norm is None:
            self.audit(event="deny", reason="invalid_path", identity=ident, method=method, path=path)
            return 403, err("invalid_path", f"path not accepted: {method} {path}", "use a plain absolute path without dot segments, //, or backslashes")
        if not self.identity_trusted(src):
            self.audit(event="deny", reason="identity_unverified", identity=ident, path=path)
            return 503, err("identity_unverified", "worker WhoIs unavailable; refusing to forward on a source-address identity", "operator: check the worker socket, or explicitly set allow_address_fallback")
        if self.allowed_identities is not None and ident not in self.allowed_identities:
            self.audit(event="deny", reason="identity_not_allowed", identity=ident, path=path)
            return 403, err("identity_not_allowed", "this machine is not on the operator allowlist for secret use", "ask the operator to add this machine identity to allowed_identities")
        th = hashlib.sha256(token.encode()).hexdigest() if token else ""
        with self.state_lock:
            rec = dict(self.bindings[th]) if th in self.bindings else None
        bound = rec["identity"] if rec else None
        if not token or bound is None:
            self.audit(event="deny", reason="unknown_token", identity=ident, path=path)
            return 403, err("unknown_token", "unknown dummy token", "register first: keygate register (or keygate run -- <cmd> auto-registers)")
        if rec.get("revoked"):
            self.audit(event="deny", reason="token_revoked", identity=ident, path=path)
            return 403, err("token_revoked", "dummy token revoked or rotated", "register for a fresh one: keygate register")
        if bound != ident:
            self.audit(event="deny", reason="token_bound_to_other_machine",
                       identity=ident, bound_to=bound, path=path)
            return 403, err("token_bound_to_other_machine", "dummy token is bound to a different machine", "this is the fork guard working: register this machine's own token: keygate register")
        if not route_allowed(self.allow, method, path):
            self.audit(event="deny", reason="route_not_allowlisted", identity=ident, method=method, path=path)
            return 403, err("route_not_allowlisted", f"route not allowlisted: {method} {path}", "ask the operator to add it to the gateway allowlist, or use an allowlisted route")
        now = time.time()
        hits = [t for t in self.rate.get(ident, []) if now - t < 60]
        if len(hits) >= self.rate_limit:
            self.audit(event="deny", reason="rate_limit", identity=ident, path=path)
            return 429, err("rate_limit", "rate limit for this machine", "slow down and retry; the limit is per machine per minute")
        hits.append(now); self.rate[ident] = hits
        target = self.upstream + urllib.parse.quote(path, safe="/-._~!$&'()*+,;=:@") + (("?" + query) if query else "")
        req = urllib.request.Request(target, data=body or None, method=method,
            headers={"Authorization": "Bearer " + self.real_secret,
                     "Content-Type": headers.get("content-type", "application/json"),
                     "X-Keygate-Machine": ident})
        # Intent before forward: a crash mid-forward leaves an intent with
        # no outcome under the same req id, so "was it sent?" is answerable
        # (maybe) instead of invisible.
        req_id = secrets.token_hex(6)
        self.audit(event="forward_intent", req=req_id, identity=ident,
                   method=method, path=path)
        t0 = time.time()
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                payload, status = r.read(), r.status
        except urllib.error.HTTPError as e:
            payload, status = e.read(), e.code
        except Exception as e:
            self.audit(event="upstream_error", req=req_id, identity=ident, path=path, error=str(e)[:200])
            return 502, err("upstream_unreachable", "upstream unreachable from the gateway", "your token and route were fine; the operator should check the upstream service")
        self.audit(event="allow", req=req_id, identity=ident, identity_source=src, method=method,
                   path=path, status=status, bytes=len(payload),
                   latency_ms=round((time.time()-t0)*1000, 1))
        return status, payload


def make_tls_context(cert, key):
    """HTTPS termination, fail-closed: both cert+key or neither. A half
    config must never silently fall back to plain HTTP inside the fabric,
    where any machine could sniff dummy tokens in flight."""
    if not cert and not key:
        return None
    if not cert or not key:
        raise ValueError("TLS needs both cert and key (KEYGATE_TLS_CERT + KEYGATE_TLS_KEY); refusing plain-HTTP fallback")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)  # raises on missing/mismatched files
    return ctx

def make_server(kg, listen, port, tls_context=None):
    class H(BaseHTTPRequestHandler):
        def _go(self, method):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            status, out = kg.handle(method, self.path,
                {k.lower(): v for k, v in self.headers.items()}, body, self.client_address[0])
            data = out if isinstance(out, bytes) else json.dumps(out).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers(); self.wfile.write(data)
        def do_GET(self): self._go("GET")
        def do_POST(self): self._go("POST")
        def log_message(self, *a): pass
    srv = ThreadingHTTPServer((listen, port), H)
    if tls_context is not None:
        srv.socket = tls_context.wrap_socket(srv.socket, server_side=True)
    return srv

def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--verify-audit":
        ok, n, err = verify_audit(sys.argv[2])
        print(f"audit chain {'OK' if ok else 'BROKEN'}: {n} records" + (f", {err}" if err else ""))
        sys.exit(0 if ok else 1)
    listen, config_path, worker = "169.254.169.254", None, None
    port = int(os.environ["KEYGATE_PORT"]) if os.environ.get("KEYGATE_PORT") else None
    tls_cert = os.environ.get("KEYGATE_TLS_CERT") or None
    tls_key = os.environ.get("KEYGATE_TLS_KEY") or None
    for a in sys.argv[1:]:
        if a.startswith("--listen="): listen = a.split("=", 1)[1]
        elif a.startswith("--config="): config_path = a.split("=", 1)[1]
        elif a.startswith("--worker="): worker = a.split("=", 1)[1]
        elif a.startswith("--port="): port = int(a.split("=", 1)[1])
        elif a.startswith("--tls-cert="): tls_cert = a.split("=", 1)[1]
        elif a.startswith("--tls-key="): tls_key = a.split("=", 1)[1]
    config = {}
    if config_path and os.path.exists(config_path):
        config = json.load(open(config_path)) or {}
    config.setdefault("state_path", os.environ.get("KEYGATE_STATE") or None)
    if not config["state_path"]:
        del config["state_path"]
    if os.environ.get("KEYGATE_ALLOWED_IDENTITIES"):
        config["allowed_identities"] = [x.strip() for x in
            os.environ["KEYGATE_ALLOWED_IDENTITIES"].split(",") if x.strip()]
    if os.environ.get("KEYGATE_ALLOW_ADDRESS_FALLBACK") == "1":
        config["allow_address_fallback"] = True
    real_secret = os.environ.get("REAL_SECRET", "").strip()
    if not real_secret and os.environ.get("KEYGATE_ALLOW_EMPTY_SECRET") != "1":
        # Fail closed like half-configured TLS: a gateway with no secret
        # forwarding empty Bearer tokens looks alive and protects nothing.
        print("keygate refusing to start: REAL_SECRET is empty "
              "(set KEYGATE_ALLOW_EMPTY_SECRET=1 only for a local echo demo)",
              file=sys.stderr, flush=True)
        sys.exit(2)
    kg = Keygate(config, real_secret, worker,
                 audit_path=os.environ.get("KEYGATE_AUDIT", "audit.jsonl"))
    try:
        tls_context = make_tls_context(tls_cert, tls_key)
    except Exception as e:
        print(f"keygate refusing to start: {e}", file=sys.stderr, flush=True)
        sys.exit(2)
    if port is None:
        port = 443 if tls_context else 80
    if worker and not os.path.exists(worker):
        print(f"keygate WARNING: worker socket {worker} does not exist; "
              "WhoIs will fail and register/forward will refuse (503) "
              "unless allow_address_fallback is set", file=sys.stderr, flush=True)
    print(f"keygate listening {listen}:{port} tls={'on' if tls_context else 'off'} upstream={kg.upstream} "
          f"secret_present={bool(kg.real_secret)} bindings_loaded={len(kg.bindings)} state={kg.state_path} "
          f"registration={'allowlist(%d)' % len(kg.allowed_identities) if kg.allowed_identities else 'open-any-machine'} "
          f"identity={'whois-required' if worker and not kg.allow_address_fallback else 'address-allowed'}", flush=True)
    make_server(kg, listen, port, tls_context).serve_forever()

if __name__ == "__main__":
    main()
