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
import base64, difflib, glob, hmac, ipaddress, json, os, re, socket, ssl, sys, time, secrets, hashlib, threading, urllib.request, urllib.error, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def secret_forms(secret):
    """Every plain-text shape the secret could leak back in: exact,
    base64 (standard/urlsafe, padded or not), hex (both cases), and
    URL-quoted. The promise is the real key never enters the machine;
    an upstream echoing it encoded is still delivering the key, so the
    response block and header stripping match all of these, not just
    the exact bytes. Encoded forms only for secrets >= 8 chars: shorter
    secrets encode to strings common enough to false-positive."""
    forms = {secret}
    if len(secret) >= 8:
        raw = secret.encode()
        for enc in (base64.b64encode(raw), base64.urlsafe_b64encode(raw)):
            forms.add(enc.decode())
            forms.add(enc.decode().rstrip("="))
        forms.add(raw.hex())
        forms.add(raw.hex().upper())
        forms.add(urllib.parse.quote(secret, safe=""))
    return forms

class _Stream:
    """A streamed upstream body (SSE): iterable of byte chunks, close()
    aborts. Distinct type so the HTTP layer chunk-encodes it instead of
    Content-Length framing it."""
    def __init__(self, gen): self._gen = gen
    def __iter__(self): return self._gen
    def close(self): self._gen.close()

def _secret_holdback(buf, forms_bytes):
    """Longest suffix of buf that is a proper prefix of a secret form.
    Streaming releases everything before it: a secret split across
    chunks is completed inside the held tail and caught by the scan
    before any of its bytes are delivered, while ordinary tokens are
    not delayed by a worst-case fixed window."""
    hold = 0
    for f in forms_bytes:
        for k in range(min(len(f) - 1, len(buf)), hold, -1):
            if buf.endswith(f[:k]):
                hold = k
                break
    return hold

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
            # Stop as soon as the answer is complete. The old code set a
            # 0.3s "trailers grace" timeout and kept receiving, so EVERY
            # request paid ~300ms waiting on a connection the gRPC server
            # rightly keeps open (measured 301ms/call against a keep-open
            # server). A complete DATA frame carrying the machine id IS
            # the answer; trailers only repeat the status. END_STREAM on
            # stream 1 (trailers, possibly HPACK-encoded) ends an error
            # reply just as definitively. Only complete frames are judged,
            # so fragmentation cannot fake either signal.
            i = 0
            done = False
            while i + 9 <= len(data):
                ln = int.from_bytes(data[i:i+3], "big")
                if i + 9 + ln > len(data):
                    break  # incomplete frame; wait for the rest
                ftype, flags = data[i+3], data[i+4]
                sid = int.from_bytes(data[i+5:i+9], "big") & 0x7fffffff
                if sid == 1 and ftype == 0 and b"mch_" in data[i+9:i+9+ln]:
                    done = True
                if sid == 1 and flags & 0x1:  # END_STREAM
                    done = True
                i += 9 + ln
            if done:
                break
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
        if n == 0 and rec.get("event") == "audit_rotated" \
                and isinstance(rec.get("prev"), str) and rec["prev"]:
            # Rotated file: chain continues from the archived file's tail.
            # The marker names that archive; its tail hash must equal prev.
            prev = rec["prev"]
        if rec.get("prev") != prev:
            return False, n, f"line {i+1}: prev mismatch (deleted/reordered?)"
        if rec.get("hash") != _chain_hash(prev, rec):
            return False, n, f"line {i+1}: hash mismatch (edited?)"
        prev, n = rec["hash"], n + 1
    return True, n, None

def unresolved_intents(path):
    """forward_intent req ids with no outcome record (allow /
    upstream_error / deny) under the same req id: a gateway that died
    mid-forward. The upstream call may or may not have happened; these
    are exactly the requests an operator must reconcile, by req id."""
    intents, resolved = [], set()
    try:
        lines = open(path).read().splitlines()
    except FileNotFoundError:
        return []
    for line in lines:
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if rec.get("event") == "forward_intent" and rec.get("req"):
            intents.append(rec["req"])
        elif rec.get("event") in ("allow", "upstream_error", "deny") and rec.get("req"):
            resolved.add(rec["req"])
    return [r for r in intents if r not in resolved]

def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if ts else None

def _pct(sorted_vals, q):
    if not sorted_vals:
        return None
    return sorted_vals[min(len(sorted_vals) - 1,
                           int(round(q * (len(sorted_vals) - 1))))]

def audit_report(path, req=None, identity=None, since_minutes=None, now=None):
    """Operator summary of the audit chain: who/what/when/denied-why in
    one screen, instead of grep over raw JSONL. Read-only; verifies the
    chain first and says so plainly if it is broken (counts from a broken
    chain are still shown, labelled untrusted by chain_ok=False).
    A missing file raises FileNotFoundError: a typo'd path must not look
    like an empty, healthy log. Matching records are summarised without
    hash/prev fields; audit records never contain secret values."""
    with open(path) as f:
        lines = f.read().splitlines()
    ok, n_chain, chain_err = verify_audit(path)
    records, malformed = [], 0
    for line in lines:
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except Exception:
            malformed += 1
    now = now if now is not None else time.time()
    since = now - since_minutes * 60 if since_minutes else None
    sel = [r for r in records
           if (req is None or r.get("req") == req)
           and (identity is None or r.get("identity") == identity)
           and (since is None or (r.get("ts") or 0) >= since)]
    def counts(key, rows):
        c = {}
        for r in rows:
            v = r.get(key)
            if v:
                c[v] = c.get(v, 0) + 1
        return dict(sorted(c.items(), key=lambda kv: (-kv[1], kv[0])))
    lat = sorted(r["latency_ms"] for r in sel
                 if r.get("event") == "allow" and r.get("latency_ms") is not None)
    unresolved = unresolved_intents(path)
    if req is not None:
        unresolved = [r for r in unresolved if r == req]
    starts = [r for r in records if r.get("event") == "gateway_start"]
    rep = {
        "path": path, "chain_ok": ok, "chain_records": n_chain,
        "chain_error": chain_err, "malformed_lines": malformed,
        "records_total": len(records), "records_selected": len(sel),
        "filter": {"req": req, "identity": identity,
                   "since_minutes": since_minutes},
        "first": _iso(sel[0].get("ts")) if sel else None,
        "last": _iso(sel[-1].get("ts")) if sel else None,
        "events": counts("event", sel),
        "deny_reasons": counts("reason",
                               [r for r in sel if r.get("event") == "deny"]),
        "identities": counts("identity", sel),
        "allow_upstreams": counts("upstream",
                               [r for r in sel if r.get("event") == "allow"]),
        "allow_routes": counts("route", [dict(r, route=f"{r.get('method')} {r.get('path')}")
                                         for r in sel if r.get("event") == "allow"]),
        "allow_latency_ms": {"n": len(lat), "p50": _pct(lat, 0.50),
                             "p95": _pct(lat, 0.95),
                             "max": lat[-1] if lat else None},
        "unresolved_intents": unresolved,
        "last_gateway_start": (
            {"at": _iso(starts[-1].get("ts")),
             "bindings_loaded": starts[-1].get("bindings_loaded"),
             "state_status": starts[-1].get("state_status")}
            if starts else None),
    }
    if req is not None or identity is not None:
        rep["matching"] = [
            {k: r.get(k) for k in ("event", "reason", "identity", "method",
                                   "path", "status", "latency_ms")
             if r.get(k) is not None} | {"at": _iso(r.get("ts")),
                                         "req": r.get("req")}
            for r in sel]
    return rep

def format_audit_report(rep):
    f = rep["filter"]
    filt = ", ".join(f"{k}={v}" for k, v in f.items() if v is not None)
    lines = [f"audit {rep['path']}: chain "
             f"{'OK' if rep['chain_ok'] else 'BROKEN'} "
             f"({rep['chain_records']} records"
             + (f", {rep['chain_error']}" if rep["chain_error"] else "")
             + (f", {rep['malformed_lines']} malformed lines"
                if rep["malformed_lines"] else "") + ")",
             f"selected {rep['records_selected']}/{rep['records_total']} records"
             + (f" ({filt})" if filt else "")
             + (f", {rep['first']} .. {rep['last']}" if rep["first"] else "")]
    def show(label, d):
        if d:
            lines.append(f"{label}: " + ", ".join(f"{k}={v}" for k, v in d.items()))
    show("events", rep["events"])
    show("denied why", rep["deny_reasons"])
    show("who (identity)", rep["identities"])
    show("allowed upstreams", rep.get("allow_upstreams") or {})
    show("allowed routes", rep["allow_routes"])
    lat = rep["allow_latency_ms"]
    if lat["n"]:
        lines.append(f"allow latency ms: n={lat['n']} p50={lat['p50']} "
                     f"p95={lat['p95']} max={lat['max']}")
    if rep["last_gateway_start"]:
        s = rep["last_gateway_start"]
        lines.append(f"last gateway_start {s['at']}: "
                     f"bindings_loaded={s['bindings_loaded']} "
                     f"state_status={s['state_status']}")
    if rep["unresolved_intents"]:
        lines.append("UNRESOLVED forward_intent (gateway died mid-forward; "
                     "upstream may or may not have acted): "
                     + ", ".join(rep["unresolved_intents"]))
    for m in rep.get("matching", []):
        lines.append("  " + " ".join(f"{k}={v}" for k, v in m.items()
                                      if v is not None))
    if not rep["chain_ok"]:
        lines.append("WARNING: chain broken — counts above are untrusted; "
                     "the log was edited, deleted from, or reordered")
    return "\n".join(lines)

def normalize_path(raw):
    """First principles: the allowlist must judge the ROUTE the upstream
    will see, not the raw string. /v1/../admin/keys and /v1/%2e%2e/admin
    both start with /v1/ as strings and both escape it as routes on any
    upstream that normalizes dot-segments. Returns (path, query) with the
    path percent-decoded for judging, or None for anything unsafe:
    absolute-form URLs, backslashes, control chars, dot segments, or
    empty segments (//). Query is split off so it never reaches the audit
    log (callers put secrets in query strings).

    Encodings other decoders read differently are refused, never
    forwarded mangled: invalid/overlong UTF-8 (%c0%ae is '.' to a lax
    decoder, replacement chars to Python), dot segments hidden under
    extra percent-encoding layers (%252e%252e resolves on an upstream
    that decodes twice), and semicolon dot segments (..; is ../ to
    containers that strip matrix params)."""
    try:
        parts = urllib.parse.urlsplit(raw)
    except Exception:
        return None
    if parts.scheme or parts.netloc or "\\" in raw:
        return None
    try:
        path = urllib.parse.unquote_to_bytes(parts.path).decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        return None
    if not path.startswith("/") or any(ord(c) < 32 for c in path):
        return None
    segments = path.split("/")[1:]
    if any(seg.split(";", 1)[0] in (".", "..") for seg in segments):
        return None
    if any(seg == "" for seg in segments[:-1]):  # // inside; trailing / ok
        return None
    # Peel extra encoding layers: if a further decode would create a dot
    # segment, backslash, or control char, the judged route is not the
    # route a multi-decoding upstream would take. A literal %20 in a
    # name peels to a space and stays allowed.
    layer = path
    for _ in range(3):
        if "%" not in layer:
            break
        try:
            nxt = urllib.parse.unquote_to_bytes(layer).decode("utf-8")
        except (UnicodeDecodeError, ValueError):
            return None
        if nxt == layer:
            break
        if "\\" in nxt or any(ord(c) < 32 for c in nxt):
            return None
        if any(seg.split(";", 1)[0] in (".", "..")
               for seg in nxt.replace("\\", "/").split("/")):
            return None
        layer = nxt
    return path, parts.query

def validate_allow(allow, what="allow"):
    """Allowlist shape checked at startup, not per request: a malformed
    entry (e.g. ["GET", "/v1/"] pairs) used to crash the handler and drop
    the connection with no structured error. Refuse to start instead."""
    if not isinstance(allow, list):
        raise ValueError(f"{what} must be a list of "
                         "{method, prefix} objects")
    for a in allow:
        if not isinstance(a, dict) \
                or not isinstance(a.get("method"), str) or not a["method"] \
                or not isinstance(a.get("prefix"), str) \
                or not a["prefix"].startswith("/"):
            raise ValueError(f"{what} entry {a!r} must be "
                             "{method: 'GET', prefix: '/v1/'}")
    return allow

def validate_upstream_url(url, what="upstream", allow_insecure=False):
    """Secure default: the gateway injects the REAL secret into this
    call, so a plain-http public upstream would put the real key on
    the internet in cleartext -- the leak Keygate exists to prevent,
    one hop later. https anywhere; http only to loopback/private/
    link-local IP literals or localhost (demo echo, LAN box). A public
    hostname cannot be proven private, so it refuses unless the
    operator explicitly opts into a lab setup."""
    parts = urllib.parse.urlsplit(url or "")
    if parts.scheme not in ("http", "https") or not parts.netloc \
            or parts.username or parts.password:
        raise ValueError(f"{what} url must be http(s) without embedded "
                         "credentials (the real secret belongs in the "
                         "secret store, never in the URL)")
    if parts.scheme == "https" or allow_insecure:
        return url
    host = (parts.hostname or "").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return url
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_loopback or ip.is_private
                           or ip.is_link_local):
        return url
    raise ValueError(
        f"{what} {url!r} is plain http to a public host: the gateway "
        "would send the real secret in cleartext. Use https://, or set "
        "allow_insecure_upstream=true only for a lab upstream you "
        "control on a network you trust")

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

def err(code, message, hint, **extra):
    """Structured error: stable code for programs, plain message + next step
    for humans (incumbent bar: Doppler/Infisical errors say what to do).
    Every error also carries request_id (quote it, operator greps the audit
    chain) and 429s carry retry_after_seconds (also the Retry-After header)."""
    return {"error": message, "code": code, "hint": hint, **extra}

# Every config key the gateway reads. An unknown key refuses to start:
# a typo'd "defualt": true was silently ignored (bare paths then die
# unknown_upstream) and a typo'd budget key silently left spend
# unbounded -- the operator believes a guard is on when it is not.
CONFIG_KEYS = frozenset({
    "upstream", "upstreams", "allow", "allow_insecure_upstream",
    "allowed_identities", "allow_address_fallback", "state_path",
    "operator_token_env", "identity_scopes", "rate_limit_per_min",
    "global_rate_limit_per_min", "token_ttl_seconds", "max_identities",
    "cost_per_call_usd", "budget_usd_per_machine", "budget_usd_total",
    "budget_window_seconds", "max_request_bytes", "max_response_bytes",
    "upstream_timeout_seconds", "max_audit_bytes", "max_audit_files",
})
UPSTREAM_KEYS = frozenset(
    {"name", "upstream", "secret_env", "allow", "default"})

def _refuse_unknown_keys(mapping, known, what):
    unknown = sorted(set(mapping) - known)
    if unknown:
        hints = []
        for key in unknown:
            close = difflib.get_close_matches(key, known, n=1)
            hints.append(f"{key!r}" + (f" (did you mean {close[0]!r}?)"
                                       if close else ""))
        raise ValueError(
            f"unknown {what} key(s) {', '.join(hints)} -- refusing to "
            "start rather than silently ignoring a guard you meant "
            "to set")

class Keygate:
    def __init__(self, config, real_secret, worker_sock=None, audit_path="audit.jsonl"):
        _refuse_unknown_keys(config, CONFIG_KEYS, "config")
        self.upstream = config.get("upstream", "http://127.0.0.1:18080").rstrip("/")
        self.allow = validate_allow(
            config.get("allow", [{"method": "GET", "prefix": "/v1/"}]))
        self.real_secret = real_secret
        # Multi-secret / multi-upstream (incumbent parity): incumbents
        # hold many secrets, an agent machine needs several APIs at
        # once, and one gateway + one dummy must cover them all. Config
        # "upstreams": [{name, upstream, secret_env, allow, default?}] — the
        # machine picks by base-URL path (/openai/v1/..., /anthropic/
        # v1/...), the name is stripped, that upstream's own allowlist
        # is judged, only that upstream's secret is injected. Secrets
        # arrive via the env var secret_env names (secret store), never
        # in the config file. Absent = legacy single upstream/secret,
        # unchanged. Bad shape refuses to start (ValueError -> exit 2
        # in main): a silently ignored upstream looks alive and
        # protects nothing.
        self.allow_insecure_upstream = bool(
            config.get("allow_insecure_upstream"))
        self.multi_upstream = config.get("upstreams") is not None
        if self.multi_upstream:
            self.upstreams = self._parse_upstreams(config["upstreams"])
        else:
            validate_upstream_url(self.upstream,
                                  allow_insecure=self.allow_insecure_upstream)
            self.upstreams = [{"name": "default", "upstream": self.upstream,
                               "allow": self.allow, "secret": real_secret,
                               "default": True}]
        self.all_secrets = [u["secret"] for u in self.upstreams if u["secret"]]
        # Retired secrets (operator rotation): never injected again, but
        # their leak shapes stay in the scan forever -- an upstream
        # echoing the OLD key back is still a leak. The form set only
        # ever grows, so a rotation mid-forward can only make the scan
        # stricter, never weaker.
        self.retired_secrets = []
        self._rebuild_secret_forms()

        self.worker_sock = worker_sock
        self.audit_path = audit_path
        # Durable bindings: token_hash -> {identity, created, revoked}.
        # Point state_path at persistent storage; default sits next to audit.
        self.state_path = config.get("state_path") or os.path.join(
            os.path.dirname(os.path.abspath(audit_path)), "keygate-state.json")
        self.bindings = self._load_state()
        # Operator kill switch (revoke one machine): self-revoke is
        # theatre against a runaway machine, whose wake hook / keygate
        # run auto re-registers. The operator, host-side only, holds
        # KEYGATE_OPERATOR_TOKEN (secret store env, never in a machine,
        # never in config); only its hash is kept. Unset = operator
        # routes disabled and stated in whoami/banner, never open.
        # Set-but-short refuses to start, like half-TLS.
        op_env = config.get("operator_token_env", "KEYGATE_OPERATOR_TOKEN")
        op_tok = os.environ.get(op_env, "").strip()
        if op_tok and len(op_tok) < 16:
            raise ValueError(f"{op_env} is set but under 16 chars; "
                             "refusing a guessable operator token")
        self.operator_token_hash = (hashlib.sha256(op_tok.encode()).hexdigest()
                                    if op_tok else None)
        # The operator token is the kill switch, never an upstream
        # secret: env-name confusion when adding a second upstream
        # (secret_env pointing at the operator token) would inject it
        # to the provider on every forwarded call. Refuse to start.
        if op_tok:
            for u in self.upstreams:
                if u["secret"] and hmac.compare_digest(u["secret"], op_tok):
                    raise ValueError(
                        f"upstream {u['name']}: its secret is the operator "
                        "token itself — the kill switch must never be sent "
                        "to a provider; point secret_env at the provider "
                        "key in the secret store instead")
        # Who may USE the proxy, not just hold a dummy: absent (None) = any
        # machine that can reach the gateway may register (demo default,
        # stated in README threat model); a list = only those identities,
        # ever. An EMPTY list is an operator lockdown (deny all), never
        # open: distinguishing absent from empty is the fail-closed point.
        allowed = config.get("allowed_identities")
        self.allowed_identities = set(allowed) if allowed is not None else None
        # Operator enrollment (secure-default registration): a fork's
        # identity does not exist until the fork is created, so a static
        # config allowlist forces an edit+restart per fork -- which is
        # why open-by-default survived. The operator instead enrolls
        # each machine/fork live from the host (operator/allow), stored
        # in state beside revocations. Effective allowlist = config list
        # + enrolled. Open mode (no config list) ignores enrollment and
        # the route says so (409 registration_open) instead of pretending.
        if not hasattr(self, "enrolled_identities"):
            self.enrolled_identities = {}  # identity -> {enrolled_at}
        # Identity strength: with a worker socket configured, a WhoIs
        # failure must not silently downgrade fork binding to source
        # address. Fallback is opt-in; without a worker (local dev) the
        # address identity is explicit and doctor flags it.
        self.allow_address_fallback = bool(config.get("allow_address_fallback"))
        self.rate = {}       # identity -> [timestamps]
        self.rate_limit = config.get("rate_limit_per_min", 60)
        # Bounded open registration (first principles): a dummy is a bearer
        # credential, so even when any machine may register (forks just
        # work) its lifetime, the identity count, and aggregate use are
        # capped. Per-identity rate alone cannot bound spend when forks
        # mint identities for free. Incumbent shape: Vault leases and AWS
        # sessions expire; renewal is re-register, which `keygate run` and
        # the guest wake hook already do. 0 = explicitly unbounded, stated
        # in whoami/startup, never the silent default.
        self.token_ttl_seconds = int(config.get("token_ttl_seconds", 86400))
        self.max_identities = int(config.get("max_identities", 256))
        self.global_rate_limit = int(config.get(
            "global_rate_limit_per_min", max(600, 10 * self.rate_limit)))
        self.global_rate = []  # [timestamps] across all identities
        # Dollar caps: rate caps bound calls/minute, not spend -- a fork
        # minting identities at the per-machine rate still burns the real
        # key's budget all day. The operator sets a flat estimated cost
        # per forwarded call and a per-machine + gateway-wide dollar
        # budget (incumbent shape: LiteLLM/OpenRouter key budgets; Vault
        # and friends hand over the secret and cannot cap its spend at
        # all). Money is integer micro-USD inside, so $0.10 x 3 is
        # exactly $0.30. 0 budget = explicitly unbounded, stated in
        # whoami/banner. A budget with no cost per call would never
        # trip, so it refuses to start instead of lying.
        def _usd(key):
            try:
                v = float(config.get(key, 0) or 0)
            except (TypeError, ValueError):
                raise ValueError(f"{key} must be a dollar amount >= 0")
            if v < 0 or v != v or v in (float("inf"), float("-inf")):
                raise ValueError(f"{key} must be a dollar amount >= 0")
            return int(round(v * 1_000_000))
        self.cost_per_call_micro = _usd("cost_per_call_usd")
        self.budget_per_machine_micro = _usd("budget_usd_per_machine")
        self.budget_total_micro = _usd("budget_usd_total")
        if (self.budget_per_machine_micro or self.budget_total_micro) \
                and not self.cost_per_call_micro:
            raise ValueError("a dollar budget needs cost_per_call_usd > 0 "
                             "(otherwise the budget can never trip)")
        # Budget window: "$1 a day", not "$1 forever" (incumbent shape:
        # LiteLLM/OpenRouter budget_duration). 0 = no auto-reset, spend
        # returns to zero only by operator reset (stated in whoami).
        # A window with no budget bounds nothing, so it refuses start.
        try:
            self.budget_window_seconds = int(
                config.get("budget_window_seconds", 0) or 0)
        except (TypeError, ValueError):
            raise ValueError("budget_window_seconds must be whole "
                             "seconds >= 0")
        if self.budget_window_seconds < 0:
            raise ValueError("budget_window_seconds must be whole "
                             "seconds >= 0")
        if self.budget_window_seconds and not (
                self.budget_per_machine_micro
                or self.budget_total_micro):
            raise ValueError("budget_window_seconds needs a dollar "
                             "budget (otherwise it resets nothing)")
        # Per-identity route scopes (first principles): the global allowlist
        # says what the SECRET may do; a scope says what THIS machine may
        # ask it to do. Intersection, never union: a scoped identity gets
        # only routes passing both, an empty scope gets none, and an
        # identity with no scope entry keeps the global allowlist (demo
        # default, stated in whoami). Incumbent shape: Vault policies /
        # AWS IAM per-principal actions, 1Password service-account vaults.
        scopes = config.get("identity_scopes") or {}
        self.identity_scopes = {
            k: validate_allow(list(v), f"identity_scopes[{k}]")
            for k, v in scopes.items()}
        # Size bounds: rate caps bound request COUNT, not cost or memory
        # per request. One huge body must not reach upstream (spend) or
        # gateway memory (DoS), and one huge response must not either.
        # 0 = explicitly unbounded, stated in whoami/startup.
        self.max_request_bytes = int(config.get("max_request_bytes", 1048576))
        self.max_response_bytes = int(config.get("max_response_bytes", 10485760))
        # Upstream wait bound: a slow-but-valid LLM call must not die at a
        # hardcoded 10s, and a hung upstream must not hold a handler thread
        # forever. Default 60s; timeout is its own error (504
        # upstream_timeout), distinct from down/refused (502
        # upstream_unreachable) so the operator fixes the right thing.
        try:
            self.upstream_timeout_seconds = float(
                config.get("upstream_timeout_seconds", 60))
        except (TypeError, ValueError):
            raise ValueError("upstream_timeout_seconds must be a number "
                             "of seconds > 0")
        if not self.upstream_timeout_seconds > 0:
            raise ValueError("upstream_timeout_seconds must be > 0 "
                             "(a zero/negative wait fails every call)")
        # Audit disk cost is bounded too: ~712 bytes per forwarded call
        # (intent+allow, measured 2026-12-26) is ~7 MB/day at 10k calls,
        # unbounded without rotation. Rotate at max_audit_bytes, keep
        # max_audit_files archives; the new file opens with an
        # audit_rotated marker whose prev is the archive's tail hash, so
        # the chain continues across files. 0 bytes = explicitly
        # unbounded, stated in whoami/startup like every other cap.
        self.max_audit_bytes = int(config.get("max_audit_bytes", 16777216))
        self.max_audit_files = int(config.get("max_audit_files", 4))
        if self.max_audit_files < 1:
            raise ValueError("max_audit_files must be >= 1 "
                             "(archives kept after rotation)")
        self.lock = threading.Lock()          # audit chain
        self.state_lock = threading.Lock()    # bindings
        # Upstream response headers for the HTTP layer, per handler thread:
        # handle() keeps its (status, body) shape for direct callers/tests.
        self._resp = threading.local()
        self.audit_write_failures = 0
        # Metrics export counters (Prometheus convention: since gateway
        # start, a restart resets them). Event/reason labels only --
        # never an identity, dummy, or secret (cardinality + leak guard).
        self._started_at = time.time()
        self._event_counts = {}
        self._deny_counts = {}
        # Request-duration histogram (seconds, Prometheus le buckets,
        # cumulative). kind is only forward|keygate -- never a path,
        # identity, or upstream name (cardinality + leak guard).
        # Streaming counts time until the response is ready to send,
        # not how long the client takes to drain it.
        self._latency_bounds = (0.001, 0.0025, 0.005, 0.01, 0.025,
                                0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
                                10.0)
        self._latency = {k: {"buckets": [0] * len(self._latency_bounds),
                             "count": 0, "sum": 0.0}
                         for k in ("forward", "keygate")}
        self._latency_lock = threading.Lock()
        # Restart honesty: recovery outcomes are state, not silence.
        # state_status: fresh | loaded | quarantined:<file> (+dropped:N)
        # audit_records / audit_tail_recovered_bytes describe the chain
        # this process resumed; main() records all of it in a
        # gateway_start audit event and the startup banner.
        self._audit_prev, self.audit_records, \
            self.audit_tail_recovered_bytes = self._recover_audit()

    def _rebuild_secret_forms(self):
        # Exact + encoded leak shapes of every secret (see secret_forms).
        self.all_secrets = [u["secret"] for u in self.upstreams
                            if u["secret"]]
        forms = set()
        for sec in self.all_secrets + self.retired_secrets:
            forms |= secret_forms(sec)
        self.secret_forms = forms
        self.secret_forms_bytes = [f.encode() for f in forms]

    def _parse_upstreams(self, raw):
        if not isinstance(raw, list) or not raw:
            raise ValueError("upstreams must be a non-empty list "
                             "(omit it entirely for single-secret mode)")
        out, seen = [], set()
        for entry in raw:
            if not isinstance(entry, dict):
                raise ValueError("each upstream must be an object "
                                 "{name, upstream, secret_env, allow}")
            _refuse_unknown_keys(entry, UPSTREAM_KEYS, "upstream")
            name = entry.get("name") or ""
            if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name) or name == "keygate":
                raise ValueError(f"upstream name {name!r} must be lowercase "
                                 "[a-z][a-z0-9_-]* and not 'keygate' "
                                 "(it becomes the first URL path segment)")
            if name in seen:
                raise ValueError(f"duplicate upstream name {name!r}")
            seen.add(name)
            url = (entry.get("upstream") or "").rstrip("/")
            validate_upstream_url(
                url, f"upstream {name}",
                allow_insecure=self.allow_insecure_upstream)
            secret = entry.get("secret") or (
                os.environ.get(entry["secret_env"], "").strip()
                if entry.get("secret_env") else "")
            if not secret:
                raise ValueError(
                    f"upstream {name}: secret is empty — set the env var "
                    f"{entry.get('secret_env') or '(secret_env missing)'} "
                    "from the secret store")
            allow = validate_allow(entry.get("allow", self.allow),
                                   f"upstream {name} allow")
            is_default = entry.get("default", False)
            if not isinstance(is_default, bool):
                raise ValueError(
                    f"upstream {name}: default must be true or false")
            out.append({"name": name, "upstream": url,
                        "allow": allow, "secret": secret,
                        "default": is_default})
        if sum(1 for u in out if u["default"]) > 1:
            raise ValueError(
                "at most one upstream may be marked default "
                "(bare paths route to it; named paths still win)")
        return out

    def _load_state(self):
        """Missing file = fresh start. Corrupt file must NOT silently
        become zero bindings (indistinguishable from fresh, revocations
        and bindings gone with no trace): quarantine it beside the
        original for operator inspection, start empty (every old token
        then fails closed as unknown), and say so in state_status.
        Malformed individual entries are dropped and counted, never
        left to crash register/check later."""
        self.revoked_identities = {}
        self.enrolled_identities = {}
        self.spend_micro = {}  # identity -> micro-USD charged (dollar caps)
        self.spend_window_started_at = None  # budget window anchor
        if not os.path.exists(self.state_path):
            self.state_status = "fresh"
            return {}
        try:
            data = json.load(open(self.state_path))
            if not isinstance(data, dict) or not isinstance(data.get("bindings"), dict):
                raise ValueError("state is not {bindings: {...}}")
        except Exception:
            quarantine = f"{self.state_path}.corrupt-{int(time.time())}"
            os.replace(self.state_path, quarantine)  # raises if impossible
            self.state_status = "quarantined:" + os.path.basename(quarantine)
            return {}
        bindings, dropped = {}, 0
        for th, rec in data["bindings"].items():
            if (isinstance(rec, dict) and isinstance(rec.get("identity"), str)
                    and rec["identity"]
                    and isinstance(rec.get("created", 0), (int, float))
                    and (rec.get("expires") is None
                         or isinstance(rec.get("expires"), (int, float)))):
                bindings[th] = rec
            else:
                dropped += 1
        # Operator-revoked identities persist beside bindings (legacy
        # state files lack the key = none revoked). Malformed entries
        # drop+count like bindings; a dropped revocation is loud in
        # state_status, never silent.
        revoked = data.get("revoked_identities") or {}
        if isinstance(revoked, dict):
            for ident, rec in revoked.items():
                if isinstance(ident, str) and ident and isinstance(rec, dict):
                    self.revoked_identities[ident] = rec
                else:
                    dropped += 1
        elif revoked:
            dropped += 1
        enrolled = data.get("enrolled_identities") or {}
        if isinstance(enrolled, dict):
            for ident, rec in enrolled.items():
                if isinstance(ident, str) and ident and isinstance(rec, dict):
                    self.enrolled_identities[ident] = rec
                else:
                    dropped += 1
        elif enrolled:
            dropped += 1
        # Dollar-cap spend persists beside bindings: a restart/redeploy
        # must not reset the money bound. Malformed entries drop+count.
        spend = data.get("spend_micro_usd") or {}
        if isinstance(spend, dict):
            for ident, micro in spend.items():
                if (isinstance(ident, str) and ident
                        and isinstance(micro, int) and micro >= 0):
                    self.spend_micro[ident] = micro
                else:
                    dropped += 1
        elif spend:
            dropped += 1
        anchor = data.get("spend_window_started_at")
        if isinstance(anchor, (int, float)) and anchor > 0:
            self.spend_window_started_at = float(anchor)
        elif anchor:
            dropped += 1
        self.state_status = "loaded" + (f"+dropped:{dropped}" if dropped else "")
        return bindings

    def _save_state(self):
        d = os.path.dirname(os.path.abspath(self.state_path))
        os.makedirs(d, exist_ok=True)
        tmp = self.state_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"bindings": self.bindings,
                       "revoked_identities": self.revoked_identities,
                       "enrolled_identities": self.enrolled_identities,
                       "spend_micro_usd": self.spend_micro,
                       "spend_window_started_at":
                           self.spend_window_started_at}, f)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.state_path)
        dfd = os.open(d, os.O_RDONLY)  # rename itself must survive a crash
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def _recover_audit(self):
        """Resume the hash chain after a restart. A crash mid-append
        leaves a non-JSON tail: truncate exactly that tail and resume
        from the last complete record (the old code reset prev to
        genesis, permanently breaking the chain on the next append).
        A complete record whose prev/hash does not chain is tampering
        or deletion, not a torn write: refuse to append onto it, so
        the evidence survives for the operator. Returns
        (prev_hash, record_count, tail_bytes_truncated)."""
        try:
            raw = open(self.audit_path, "rb").read()
        except FileNotFoundError:
            return "genesis", 0, 0
        prev, n, offset = "genesis", 0, 0
        lines = raw.split(b"\n")
        for i, rawline in enumerate(lines):
            line = rawline.strip()
            if not line:
                offset += len(rawline) + 1
                continue
            try:
                rec = json.loads(line)
            except Exception:
                if any(l.strip() for l in lines[i+1:]):
                    raise RuntimeError(
                        f"audit chain broken at line {i+1} (not json, not "
                        f"the tail): refusing to append; inspect "
                        f"{self.audit_path} with --verify-audit")
                with open(self.audit_path, "r+b") as f:
                    f.truncate(offset)
                    f.flush(); os.fsync(f.fileno())
                return prev, n, len(raw) - offset
            if n == 0 and rec.get("event") == "audit_rotated" \
                    and isinstance(rec.get("prev"), str) and rec["prev"]:
                prev = rec["prev"]  # chain continues from archived tail
            if rec.get("prev") != prev or rec.get("hash") != _chain_hash(prev, rec):
                raise RuntimeError(
                    f"audit chain broken at line {i+1} (prev/hash mismatch: "
                    f"edited, deleted, or reordered record): refusing to "
                    f"append; inspect {self.audit_path} with --verify-audit")
            prev, n = rec["hash"], n + 1
            offset += len(rawline) + 1
        return prev, n, 0

    def _refresh_audit_prev(self):
        """Adopt the file's current tail hash if another gateway instance
        appended since we last wrote (old+new overlap during a redeploy
        restart): chaining from our stale prev would leave a permanent
        prev gap. Reads only the last chunk; a torn/unparseable tail
        keeps our prev (recovery at startup handles truncation)."""
        try:
            size = os.path.getsize(self.audit_path)
            if not size:
                return
            with open(self.audit_path, "rb") as f:
                f.seek(max(0, size - 65536))
                tail = f.read().strip().split(b"\n")[-1]
            rec = json.loads(tail)
            if rec.get("hash") and rec["hash"] != self._audit_prev:
                self._audit_prev = rec["hash"]
        except Exception:
            pass

    def _rotate_audit_if_needed(self):
        """Caller holds self.lock. Rename a full audit file aside, prune
        old archives to max_audit_files, and open the new file with an
        audit_rotated marker chained from the archive's tail hash."""
        if not self.max_audit_bytes:
            return
        try:
            if os.path.getsize(self.audit_path) < self.max_audit_bytes:
                return
        except OSError:
            return
        archive = f"{self.audit_path}.{int(time.time())}"
        n = 1
        while os.path.exists(archive):
            archive = f"{self.audit_path}.{int(time.time())}-{n}"; n += 1
        os.replace(self.audit_path, archive)
        archives = sorted(glob.glob(self.audit_path + ".*"),
                          key=lambda p: os.path.getmtime(p))
        for old in archives[:-self.max_audit_files]:
            try:
                os.unlink(old)
            except OSError:
                pass
        self.audit_records = 0  # counter tracks current file (doctor)
        self._audit_append(event="audit_rotated",
                           archive=os.path.basename(archive),
                           max_audit_bytes=self.max_audit_bytes)

    def audit(self, **kw):
        with self.lock:
            self._refresh_audit_prev()
            self._rotate_audit_if_needed()
            self._audit_append(**kw)

    def _audit_append(self, **kw):
        kw["ts"] = round(time.time(), 3)
        kw["prev"] = self._audit_prev
        kw["hash"] = _chain_hash(self._audit_prev, kw)
        line = json.dumps(kw, sort_keys=True)
        try:
            with open(self.audit_path, "a") as f:
                f.write(line + "\n"); f.flush(); os.fsync(f.fileno())
        except Exception as e:
            # Do NOT advance prev: a record that never reached the
            # file must not leave a permanent prev gap for the next
            # successful append. The failure is loud, not swallowed.
            self.audit_write_failures += 1
            print(f"AUDIT-WRITE-FAILED {e}: {line}",
                  file=sys.stderr, flush=True)
            return
        self._audit_prev = kw["hash"]
        self.audit_records += 1
        ev = kw.get("event") or "other"
        if not re.fullmatch(r"[a-z0-9_]+", str(ev)):
            ev = "other"
        self._event_counts[ev] = self._event_counts.get(ev, 0) + 1
        if ev == "deny":
            reason = kw.get("reason") or "other"
            if not re.fullmatch(r"[a-z0-9_]+", str(reason)):
                reason = "other"
            self._deny_counts[reason] = \
                self._deny_counts.get(reason, 0) + 1
        print("AUDIT " + line, flush=True)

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

    def binding_expires(self, rec):
        """Expiry epoch or None. Legacy bindings (pre-TTL state files) are
        bounded by created+ttl, not immortal."""
        if rec.get("expires"):
            return rec["expires"]
        if self.token_ttl_seconds and rec.get("created"):
            return rec["created"] + self.token_ttl_seconds
        return None

    def binding_expired(self, rec, now=None):
        exp = self.binding_expires(rec)
        return exp is not None and (now or time.time()) >= exp

    def register(self, src_ip, ident=None, src=None):
        if ident is None:  # direct callers; handle() passes its one lookup
            ident, src = self.identity(src_ip)
        # Identity capacity: a NEW identity beyond the cap is refused;
        # a known identity rotating is never locked out by its own forks.
        if self.max_identities:
            with self.state_lock:
                known = {r["identity"] for r in self.bindings.values()
                         if not r.get("revoked") and not self.binding_expired(r)}
            if ident not in known and len(known) >= self.max_identities:
                self.audit(event="deny", reason="identity_capacity",
                           identity=ident, known_identities=len(known))
                return None, ident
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
                        if (r.get("revoked") or self.binding_expired(r))
                        and r.get("created", 0) < cutoff]:
                del self.bindings[old]
            now = round(time.time(), 3)
            self.bindings[th] = {"identity": ident, "created": now,
                                 "expires": round(now + self.token_ttl_seconds, 3)
                                            if self.token_ttl_seconds else None,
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

    def operator_revoke(self, ident):
        """Kill one machine: every live dummy dies and re-register is
        refused until unrevoke (auto re-register must not undo the
        operator). Idempotent; other identities untouched."""
        with self.state_lock:
            already = ident in self.revoked_identities
            killed = 0
            for rec in self.bindings.values():
                if rec["identity"] == ident and not rec.get("revoked"):
                    rec["revoked"] = True; killed += 1
            if not already:
                self.revoked_identities[ident] = {
                    "revoked_at": round(time.time(), 3)}
            self._save_state()
        self.audit(event="operator_revoke", identity=ident,
                   revoked_tokens=killed, already_revoked=already)
        return killed, already

    def operator_unrevoke(self, ident):
        """Lift the block only: old dummies stay dead, the machine
        registers fresh (rotation semantics unchanged)."""
        with self.state_lock:
            was = self.revoked_identities.pop(ident, None) is not None
            self._save_state()
        self.audit(event="operator_unrevoke", identity=ident, was_revoked=was)
        return was

    def _is_allowed(self, ident):
        return (self.allowed_identities is None
                or ident in self.allowed_identities
                or ident in self.enrolled_identities)

    def operator_allow(self, ident):
        """Enroll one machine/fork live, no restart. Returns
        (already, via_config). Caller refuses open mode first."""
        with self.state_lock:
            via_config = ident in (self.allowed_identities or set())
            already = via_config or ident in self.enrolled_identities
            if not already:
                self.enrolled_identities[ident] = {
                    "enrolled_at": round(time.time(), 3)}
                self._save_state()
        self.audit(event="operator_allow", identity=ident,
                   already_allowed=already, via_config=via_config)
        return already, via_config

    def operator_unallow(self, ident):
        """Remove enrollment. A config-listed identity stays allowed
        (config is the operator's file; say so, never silently lie).
        Live dummies need no killing: register/check/forward all
        re-judge the allowlist on every call."""
        with self.state_lock:
            was = self.enrolled_identities.pop(ident, None) is not None
            if was:
                self._save_state()
            still = ident in (self.allowed_identities or set())
        self.audit(event="operator_unallow", identity=ident,
                   was_enrolled=was, still_allowed_via_config=still)
        return was, still

    def _roll_budget_window_locked(self, now=None):
        """Caller holds state_lock. If the budget window has elapsed,
        clear spend and advance the anchor by whole windows (phase
        preserved, so restarts/downtime cannot shift or multiply the
        reset). Returns cleared micro-USD, or None if no roll. First
        sight anchors at now: pre-existing spend counts against the
        current window, fail-closed."""
        if not self.budget_window_seconds:
            return None
        now = time.time() if now is None else now
        if self.spend_window_started_at is None:
            self.spend_window_started_at = now
            self._save_state()
            return None
        elapsed = now - self.spend_window_started_at
        if elapsed < self.budget_window_seconds:
            return None
        windows = int(elapsed // self.budget_window_seconds)
        cleared = sum(self.spend_micro.values())
        self.spend_micro = {}
        self.spend_window_started_at += windows * self.budget_window_seconds
        self._save_state()
        return cleared

    def _budget_resets_in(self, now=None):
        """Seconds until spend auto-clears, or None (no window)."""
        if not self.budget_window_seconds:
            return None
        if self.spend_window_started_at is None:
            return self.budget_window_seconds
        now = time.time() if now is None else now
        return max(0, int(self.spend_window_started_at
                          + self.budget_window_seconds - now + 0.999))

    def _roll_budget_window(self):
        with self.state_lock:
            cleared = self._roll_budget_window_locked()
        if cleared is not None:
            self.audit(event="budget_window_reset",
                       cleared_usd=cleared / 1e6,
                       budget_window_seconds=self.budget_window_seconds)

    def operator_reset_spend(self, ident=None):
        """Clear dollar-cap spend: one machine, or all (ident None).
        Restart, redeploy and forking cannot do this, and a machine
        dummy cannot operate it; with a budget window set, spend also
        clears itself when the window rolls (audited separately).
        Audited with the cleared amount, persisted before reply."""
        with self.state_lock:
            if ident is None:
                cleared = sum(self.spend_micro.values())
                self.spend_micro = {}
            else:
                cleared = self.spend_micro.pop(ident, 0)
            remaining = sum(self.spend_micro.values())
            self._save_state()
        self.audit(event="operator_reset_spend",
                   identity=ident or "all",
                   cleared_usd=cleared / 1e6,
                   spent_usd_total=remaining / 1e6)
        return cleared, remaining

    def operator_rotate_secret(self, name, new_secret):
        """Swap one upstream's real secret, no restart, no machine
        change: dummies keep working, the next forwarded call carries
        the new key, the old key is never injected again but stays in
        the leak scan (retired). Incumbents rotate centrally and every
        machine re-fetches -- a fork copies the fetched value; here
        nothing was ever fetched. Returns (upstream, old_fp, new_fp),
        fingerprints only. Raises ValueError on a bad request shape.
        Honest limit: the new value lives in gateway memory; a restart
        reverts to the secret-store value, so the operator must update
        the store too (CLI/README say so)."""
        if not isinstance(new_secret, str) \
                or len(new_secret.strip()) < 8:
            raise ValueError('body must be {"secret": "<new real secret, '
                             'at least 8 chars>"} plus "upstream": '
                             '"<name>" in multi-upstream mode')
        new_secret = new_secret.strip()
        if name is None:
            if self.multi_upstream:
                names = ", ".join(u["name"] for u in self.upstreams)
                raise ValueError("multi-upstream gateway: name which "
                                 f"secret to rotate, one of: {names}")
            up = self.upstreams[0]
        else:
            up = next((u for u in self.upstreams
                       if u["name"] == name), None)
            if up is None:
                names = ", ".join(u["name"] for u in self.upstreams)
                raise ValueError(f"no upstream named {name!r}; "
                                 f"upstreams are: {names}")
        if self.operator_token_hash and hmac.compare_digest(
                hashlib.sha256(new_secret.encode()).hexdigest(),
                self.operator_token_hash):
            raise ValueError("that is the operator token itself; the "
                             "kill switch must never become an upstream "
                             "secret sent to a provider")
        with self.state_lock:
            if hmac.compare_digest(new_secret, up["secret"]):
                raise ValueError("that is already the current secret; "
                                 "rotation must change the value")
            old_fp = hashlib.sha256(
                up["secret"].encode()).hexdigest()[:12]
            if up["secret"]:
                self.retired_secrets.append(up["secret"])
            up["secret"] = new_secret
            if up["name"] == "default":
                self.real_secret = new_secret
            self._rebuild_secret_forms()
        new_fp = hashlib.sha256(new_secret.encode()).hexdigest()[:12]
        self.audit(event="operator_rotate_secret", upstream=up["name"],
                   old_fingerprint=old_fp, new_fingerprint=new_fp)
        return up["name"], old_fp, new_fp

    def metrics_text(self):
        """Prometheus text for the operator scraper. Vault/Doppler/
        Infisical expose telemetry to alert on (denials spiking,
        budget burning, audit writes failing); the operator page is
        for eyes, this is for machines. Operator-token only at the
        route: a machine dummy must not learn fleet numbers."""
        def num(v):
            return f"{v:.6f}".rstrip("0").rstrip(".") or "0"
        self._roll_budget_window()
        with self.state_lock:
            identities = len({r.get("identity")
                              for r in self.bindings.values()
                              if isinstance(r, dict) and r.get("identity")})
            revoked = len(self.revoked_identities)
            spend = sum(self.spend_micro.values()) / 1e6
        lines = [
            "# HELP keygate_up Gateway is answering scrapes.",
            "# TYPE keygate_up gauge",
            "keygate_up 1",
            "# HELP keygate_uptime_seconds Seconds since gateway start; counters reset on restart.",
            "# TYPE keygate_uptime_seconds gauge",
            f"keygate_uptime_seconds {num(time.time() - self._started_at)}",
            "# HELP keygate_audit_events_total Audit events since start, by event.",
            "# TYPE keygate_audit_events_total counter",
        ]
        for ev in sorted(self._event_counts):
            lines.append(
                f'keygate_audit_events_total{{event="{ev}"}} '
                f"{self._event_counts[ev]}")
        lines += [
            "# HELP keygate_denials_total Denied requests since start, by reason.",
            "# TYPE keygate_denials_total counter",
        ]
        for reason in sorted(self._deny_counts):
            lines.append(
                f'keygate_denials_total{{reason="{reason}"}} '
                f"{self._deny_counts[reason]}")
        lines += [
            "# HELP keygate_identities_registered Distinct machine identities with a dummy.",
            "# TYPE keygate_identities_registered gauge",
            f"keygate_identities_registered {identities}",
            "# HELP keygate_revoked_identities Identities the operator revoked.",
            "# TYPE keygate_revoked_identities gauge",
            f"keygate_revoked_identities {revoked}",
            "# HELP keygate_spend_usd_total Dollar-cap spend in the current window (flat per-call estimate).",
            "# TYPE keygate_spend_usd_total gauge",
            f"keygate_spend_usd_total {num(spend)}",
            "# HELP keygate_budget_usd_total Gateway-wide dollar budget; 0 means no budget set.",
            "# TYPE keygate_budget_usd_total gauge",
            f"keygate_budget_usd_total {num(self.budget_total_micro / 1e6)}",
            "# HELP keygate_budget_usd_per_machine Per-machine dollar budget; 0 means no budget set.",
            "# TYPE keygate_budget_usd_per_machine gauge",
            "keygate_budget_usd_per_machine "
            f"{num(self.budget_per_machine_micro / 1e6)}",
            "# HELP keygate_audit_records Records in the current audit file.",
            "# TYPE keygate_audit_records gauge",
            f"keygate_audit_records {self.audit_records}",
            "# HELP keygate_audit_write_failures Audit appends that failed since start.",
            "# TYPE keygate_audit_write_failures gauge",
            f"keygate_audit_write_failures {self.audit_write_failures}",
            "# HELP keygate_upstreams Configured upstreams behind this gateway.",
            "# TYPE keygate_upstreams gauge",
            f"keygate_upstreams {len(self.upstreams)}",
            "# HELP keygate_request_duration_seconds Handled-request duration since start (streaming: until response ready); a metrics scrape does not count itself.",
            "# TYPE keygate_request_duration_seconds histogram",
        ]
        with self._latency_lock:
            snap = {k: (list(v["buckets"]), v["count"], v["sum"])
                    for k, v in self._latency.items()}
        for kind in ("forward", "keygate"):
            buckets, count, total = snap[kind]
            for bound, n in zip(self._latency_bounds, buckets):
                lines.append(
                    "keygate_request_duration_seconds_bucket"
                    f'{{kind="{kind}",le="{num(bound)}"}} {n}')
            lines.append(
                "keygate_request_duration_seconds_bucket"
                f'{{kind="{kind}",le="+Inf"}} {count}')
            lines.append(
                f'keygate_request_duration_seconds_sum{{kind="{kind}"}} '
                f"{num(total)}")
            lines.append(
                f'keygate_request_duration_seconds_count{{kind="{kind}"}} '
                f"{count}")
        return "\n".join(lines) + "\n"

    def _record_latency(self, kind, seconds):
        if kind not in self._latency or seconds < 0:
            return
        with self._latency_lock:
            rec = self._latency[kind]
            rec["count"] += 1
            rec["sum"] += seconds
            for i, bound in enumerate(self._latency_bounds):
                if seconds <= bound:
                    rec["buckets"][i] += 1

    def handle(self, method, raw_path, headers, body, src_ip):
        t0 = time.time()
        try:
            return self._handle(method, raw_path, headers, body, src_ip)
        finally:
            # A successful scrape must not inflate its own histogram
            # (same rule as: a scrape is not audited). Denied scrapes
            # still count -- they are operator-surface load/attack.
            norm = normalize_path(raw_path)
            path = norm[0] if norm else raw_path.split("?")[0]
            if not (method == "GET"
                    and path == "/keygate/operator/metrics"
                    and self._scrape_ok(headers)):
                self._record_latency(
                    "keygate" if path.startswith("/keygate/")
                    else "forward", time.time() - t0)

    def _scrape_ok(self, headers):
        if not self.operator_token_hash:
            return False
        auth = headers.get("authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") \
            else (headers.get("x-api-key", "").strip()
                  or headers.get("api-key", "").strip())
        given = hashlib.sha256(token.encode()).hexdigest() if token else ""
        return hmac.compare_digest(given, self.operator_token_hash)

    def _handle(self, method, raw_path, headers, body, src_ip):
        req_id = secrets.token_hex(6)
        def E(code, message, hint, **extra):
            return err(code, message, hint, request_id=req_id, **extra)
        ident, src = self.identity(src_ip)
        # SDK auth styles: OpenAI Bearer, Anthropic x-api-key, Azure
        # api-key, Gemini x-goog-api-key. The dummy may arrive in any
        # of them; the real secret
        # is injected back in the SAME style, so an SDK needs only a
        # base_url swap. Bearer wins if several are present.
        token = headers.get("authorization", "").removeprefix("Bearer ").strip()
        auth_style = "authorization"
        if not token and headers.get("x-api-key", "").strip():
            token, auth_style = headers["x-api-key"].strip(), "x-api-key"
        if not token and headers.get("api-key", "").strip():
            token, auth_style = headers["api-key"].strip(), "api-key"
        if not token and headers.get("x-goog-api-key", "").strip():
            token = headers["x-goog-api-key"].strip()
            auth_style = "x-goog-api-key"
        norm = normalize_path(raw_path)
        path, query = norm if norm else (raw_path.split("?")[0], "")
        KEYGATE_ROUTES = {"/keygate/register": "POST", "/keygate/whoami": "GET",
                          "/keygate/check": "GET", "/keygate/revoke": "POST",
                          "/keygate/operator/revoke": "POST",
                          "/keygate/operator/unrevoke": "POST",
                          "/keygate/operator/allow": "POST",
                          "/keygate/operator/unallow": "POST",
                          "/keygate/operator/reset-spend": "POST",
                          "/keygate/operator/rotate-secret": "POST",
                          "/keygate/operator/metrics": "GET"}
        if path in KEYGATE_ROUTES and method != KEYGATE_ROUTES[path]:
            self.audit(event="deny", req=req_id, reason="method_not_allowed", identity=ident, method=method, path=path)
            return 405, E("method_not_allowed", f"{path} needs {KEYGATE_ROUTES[path]}, not {method}",
                          f"retry with {KEYGATE_ROUTES[path]} (keygate doctor checks the whole setup)")
        if path.startswith("/keygate/") and path not in KEYGATE_ROUTES:
            self.audit(event="deny", req=req_id, reason="unknown_keygate_route", identity=ident, method=method, path=path)
            return 404, E("unknown_keygate_route", f"no such keygate route: {method} {path}",
                          "gateway routes are register/whoami/check/revoke; from inside a machine just run: keygate doctor")
        if path in ("/keygate/operator/revoke",
                    "/keygate/operator/unrevoke",
                    "/keygate/operator/allow",
                    "/keygate/operator/unallow",
                    "/keygate/operator/reset-spend",
                    "/keygate/operator/rotate-secret",
                    "/keygate/operator/metrics"):
            # Host-side operator only. A dummy token is NOT an operator
            # token: a machine must never revoke another machine.
            if not self.operator_token_hash:
                self.audit(event="deny", req=req_id, reason="operator_disabled",
                           identity=ident, path=path)
                return 403, E("operator_disabled", "operator actions are not configured on this gateway", "operator: set KEYGATE_OPERATOR_TOKEN from the secret store (host side only, never inside a machine) and restart the gateway")
            given = hashlib.sha256(token.encode()).hexdigest() if token else ""
            if not hmac.compare_digest(given, self.operator_token_hash):
                self.audit(event="deny", req=req_id, reason="operator_unauthorized",
                           identity=ident, path=path)
                return 403, E("operator_unauthorized", "operator token missing or wrong", "operator: send Authorization: Bearer <KEYGATE_OPERATOR_TOKEN> from the host; a machine dummy does not work here")
            if path.endswith("/metrics"):
                self._resp.headers = {
                    "Content-Type": "text/plain; version=0.0.4"}
                return 200, self.metrics_text().encode()
            try:
                payload = json.loads(body or b"{}")
            except Exception:
                payload = None
            if not isinstance(payload, dict):
                return 400, E("invalid_operator_request", 'body must be a JSON object', "revoke/unrevoke: {\"identity\": \"<machine identity>\"}; reset-spend: {} for all machines or {\"identity\": ...} for one")
            target = payload.get("identity")
            if path.endswith("/rotate-secret"):
                name = payload.get("upstream")
                if name is not None and not isinstance(name, str):
                    return 400, E("invalid_operator_request", 'upstream must be an upstream name string', "omit it in single-secret mode; in multi-upstream mode name one of the upstreams from keygate doctor")
                try:
                    up_name, old_fp, new_fp = \
                        self.operator_rotate_secret(name,
                                                    payload.get("secret"))
                except ValueError as e:
                    return 400, E("invalid_operator_request", str(e), "operator: rotate-secret from the host, new secret via env/stdin never argv; then update the secret store too, a gateway restart reverts to the store value")
                return 200, {"rotated": True, "upstream": up_name,
                             "old_fingerprint": old_fp,
                             "fingerprint": new_fp}
            if path.endswith("/reset-spend"):
                if target is not None and (not isinstance(target, str)
                                           or not target.strip()):
                    return 400, E("invalid_operator_request", 'identity must be a machine identity string, or omit it to reset all spend', "identity is the mch_... id from keygate whoami / the operator page")
                cleared, remaining = self.operator_reset_spend(
                    target.strip() if target else None)
                return 200, {"reset": True,
                             "scope": target.strip() if target else "all",
                             "cleared_usd": cleared / 1e6,
                             "spent_usd_total": remaining / 1e6}
            if not isinstance(target, str) or not target.strip():
                return 400, E("invalid_operator_request", 'body must be {"identity": "<machine identity>"}', "identity is the mch_... id from keygate whoami / the operator page")
            target = target.strip()
            if path.endswith(("/allow", "/unallow")):
                if self.allowed_identities is None:
                    self.audit(event="deny", req=req_id,
                               reason="registration_open",
                               identity=ident, path=path)
                    return 409, E("registration_open", "registration is open on this gateway; enrollment changes nothing", "operator: set allowed_identities in config (an empty list is deny-all until you enroll each machine with KEYGATE_OPERATOR_TOKEN=<operator token> python3 scripts/operator_revoke.py allow <identity>) and restart once; after that enrollment is live, no restart per fork")
                if path.endswith("/allow"):
                    already, via_config = self.operator_allow(target)
                    return 200, {"allowed": True, "identity": target,
                                 "already_allowed": already,
                                 "via_config": via_config}
                was, still = self.operator_unallow(target)
                return 200, {"allowed": still, "identity": target,
                             "was_enrolled": was,
                             "still_allowed_via_config": still}
            if path.endswith("/revoke"):
                killed, already = self.operator_revoke(target)
                return 200, {"revoked": True, "identity": target,
                             "revoked_tokens": killed,
                             "already_revoked": already}
            was = self.operator_unrevoke(target)
            return 200, {"revoked": False, "identity": target,
                         "was_revoked": was}
        if path == "/keygate/register" and method == "POST":
            if not self.identity_trusted(src):
                self.audit(event="deny", req=req_id, reason="identity_unverified", identity=ident, path=path)
                return 503, E("identity_unverified", "worker WhoIs unavailable; refusing to bind a token to a source address", "operator: check the worker socket, or explicitly set allow_address_fallback if address binding is acceptable")
            if ident in self.revoked_identities:
                self.audit(event="deny", req=req_id, reason="identity_revoked", identity=ident, path=path)
                return 403, E("identity_revoked", "the operator revoked this machine; it cannot register or call", "ask the operator to unrevoke this identity (re-registering cannot fix this)")
            if not self._is_allowed(ident):
                self.audit(event="deny", req=req_id, reason="identity_not_allowed", identity=ident, path=path)
                return 403, E("identity_not_allowed", "this machine is not on the operator allowlist for secret use", "ask the operator to enroll this machine from the host: KEYGATE_OPERATOR_TOKEN=<operator token> python3 scripts/operator_revoke.py allow " + ident)
            token, _ = self.register(src_ip, ident, src)
            if token is None:
                return 403, E("identity_capacity", "gateway identity capacity reached; new machines cannot register", "operator: raise max_identities / KEYGATE_MAX_IDENTITIES, or revoke stale machines")
            return 200, {"dummy_token": token, "identity": ident,
                         "expires_at": round(time.time() + self.token_ttl_seconds, 3)
                                       if self.token_ttl_seconds else None,
                         "token_ttl_seconds": self.token_ttl_seconds}
        if path == "/keygate/whoami" and method == "GET":
            self._roll_budget_window()
            return 200, {"identity": ident, "identity_source": src, "src": src_ip,
                         "identity_trusted": self.identity_trusted(src),
                         "registration": "allowlist" if self.allowed_identities is not None else "open",
                         "allowed": self._is_allowed(ident),
                         "allowed_count": (len(self.allowed_identities | set(self.enrolled_identities)) if self.allowed_identities is not None else None),
                         "revoked": ident in self.revoked_identities,
                         "operator_revoke": bool(self.operator_token_hash),
                         "token_ttl_seconds": self.token_ttl_seconds,
                         "max_identities": self.max_identities,
                         "global_rate_limit_per_min": self.global_rate_limit,
                         "route_scope": self.identity_scopes.get(ident),
                         "max_request_bytes": self.max_request_bytes,
                         "max_response_bytes": self.max_response_bytes,
                         "upstream_timeout_seconds": self.upstream_timeout_seconds,
                         "max_audit_bytes": self.max_audit_bytes,
                         "max_audit_files": self.max_audit_files,
                         "cost_per_call_usd": self.cost_per_call_micro / 1e6,
                         "budget_usd_per_machine":
                             self.budget_per_machine_micro / 1e6,
                         "budget_usd_total": self.budget_total_micro / 1e6,
                         "spent_usd_this_machine":
                             self.spend_micro.get(ident, 0) / 1e6,
                         "spent_usd_total":
                             sum(self.spend_micro.values()) / 1e6,
                         "budget_window_seconds":
                             self.budget_window_seconds,
                         "budget_resets_in_seconds":
                             self._budget_resets_in(),
                         "state_status": self.state_status,
                         "audit_records": self.audit_records,
                         "audit_write_failures": self.audit_write_failures,
                         # Names + routes only: upstream URLs and secret
                         # values never enter the machine.
                         "upstreams": [{"name": u["name"], "allow": u["allow"],
                                        "default": bool(u.get("default"))}
                                       for u in self.upstreams]}
        if path == "/keygate/check" and method == "GET":
            # Token validity without touching upstream or the rate limit, so
            # CLIs/doctors can probe before launching the real app.
            th = hashlib.sha256(token.encode()).hexdigest() if token else ""
            with self.state_lock:
                rec = dict(self.bindings[th]) if th in self.bindings else None
            if not self.identity_trusted(src):
                return 200, {"valid": False, "identity": ident, **E("identity_unverified", "worker WhoIs unavailable; token binding cannot be verified", "operator: check the worker socket")}
            if ident in self.revoked_identities:
                return 200, {"valid": False, "identity": ident, **E("identity_revoked", "the operator revoked this machine; it cannot register or call", "ask the operator to unrevoke this identity (re-registering cannot fix this)")}
            if not self._is_allowed(ident):
                return 200, {"valid": False, "identity": ident, **E("identity_not_allowed", "this machine is not on the operator allowlist for secret use", "ask the operator to enroll this machine from the host: KEYGATE_OPERATOR_TOKEN=<operator token> python3 scripts/operator_revoke.py allow " + ident)}
            if not token or rec is None:
                return 200, {"valid": False, "identity": ident, **E("unknown_token", "unknown dummy token", "register first: keygate register")}
            if rec.get("revoked"):
                return 200, {"valid": False, "identity": ident, **E("token_revoked", "dummy token revoked or rotated", "register for a fresh one: keygate register")}
            if rec["identity"] != ident:
                return 200, {"valid": False, "identity": ident, **E("token_bound_to_other_machine", "dummy token is bound to a different machine", "fork guard: register this machine's own token: keygate register")}
            if self.binding_expired(rec):
                return 200, {"valid": False, "identity": ident, **E("token_expired", "dummy token expired (TTL bound on bearer credentials)", "register for a fresh one: keygate register (keygate run does this automatically)")}
            return 200, {"valid": True, "identity": ident, "identity_source": src,
                         "expires_at": self.binding_expires(rec)}
        if path == "/keygate/revoke" and method == "POST":
            if self.revoke(token, ident):
                return 200, {"revoked": True, "identity": ident}
            self.audit(event="deny", req=req_id, reason="revoke_not_owner", identity=ident, path=path)
            return 403, E("revoke_not_owner", "token not owned by this machine or already revoked", "only the machine a token is bound to can revoke it; check with: keygate check")
        if norm is None:
            self.audit(event="deny", req=req_id, reason="invalid_path", identity=ident, method=method, path=path)
            return 403, E("invalid_path", f"path not accepted: {method} {path}", "use a plain absolute path without dot segments, //, or backslashes")
        if not self.identity_trusted(src):
            self.audit(event="deny", req=req_id, reason="identity_unverified", identity=ident, path=path)
            return 503, E("identity_unverified", "worker WhoIs unavailable; refusing to forward on a source-address identity", "operator: check the worker socket, or explicitly set allow_address_fallback")
        if ident in self.revoked_identities:
            self.audit(event="deny", req=req_id, reason="identity_revoked", identity=ident, path=path)
            return 403, E("identity_revoked", "the operator revoked this machine; it cannot register or call", "ask the operator to unrevoke this identity (re-registering cannot fix this)")
        if not self._is_allowed(ident):
            self.audit(event="deny", req=req_id, reason="identity_not_allowed", identity=ident, path=path)
            return 403, E("identity_not_allowed", "this machine is not on the operator allowlist for secret use", "ask the operator to enroll this machine from the host: KEYGATE_OPERATOR_TOKEN=<operator token> python3 scripts/operator_revoke.py allow " + ident)
        th = hashlib.sha256(token.encode()).hexdigest() if token else ""
        with self.state_lock:
            rec = dict(self.bindings[th]) if th in self.bindings else None
        bound = rec["identity"] if rec else None
        if not token or bound is None:
            self.audit(event="deny", req=req_id, reason="unknown_token", identity=ident, path=path)
            return 403, E("unknown_token", "unknown dummy token", "register first: keygate register (or keygate run -- <cmd> auto-registers)")
        if rec.get("revoked"):
            self.audit(event="deny", req=req_id, reason="token_revoked", identity=ident, path=path)
            return 403, E("token_revoked", "dummy token revoked or rotated", "register for a fresh one: keygate register")
        if bound != ident:
            self.audit(event="deny", req=req_id, reason="token_bound_to_other_machine",
                       identity=ident, bound_to=bound, path=path)
            return 403, E("token_bound_to_other_machine", "dummy token is bound to a different machine", "this is the fork guard working: register this machine's own token: keygate register")
        if self.binding_expired(rec):
            self.audit(event="deny", req=req_id, reason="token_expired", identity=ident, path=path)
            return 403, E("token_expired", "dummy token expired (TTL bound on bearer credentials)", "register for a fresh one: keygate register (keygate run does this automatically)")
        # Resolve the upstream. Multi mode: first path segment names it
        # (/openai/v1/charges -> openai + /v1/charges); the allowlist
        # judges the stripped route, so one upstream's routes never
        # bless another's. Legacy mode: the one default upstream.
        if self.multi_upstream:
            name, _, rest = path.lstrip("/").partition("/")
            up = next((u for u in self.upstreams if u["name"] == name), None)
            if up is not None:
                up_path = "/" + rest
            elif any(u.get("default") for u in self.upstreams):
                # Default upstream: adding a named second upstream must
                # not break existing bare-path machines. Named match
                # above still wins; bare path judged by default allow.
                up = next(u for u in self.upstreams if u.get("default"))
                up_path = path
            if up is None:
                names = ", ".join(u["name"] for u in self.upstreams)
                self.audit(event="deny", req=req_id, reason="unknown_upstream", identity=ident, method=method, path=path)
                return 403, E("unknown_upstream", f"no upstream named {name!r} on this gateway",
                              f"put the upstream name first in the base URL: /<name>/... where name is one of: {names} (keygate doctor lists them)")
        else:
            up, up_path = self.upstreams[0], path
        if not route_allowed(up["allow"], method, up_path):
            self.audit(event="deny", req=req_id, reason="route_not_allowlisted", identity=ident, method=method, path=path, upstream=up["name"])
            return 403, E("route_not_allowlisted", f"route not allowlisted: {method} {path}", "ask the operator to add it to the gateway allowlist, or use an allowlisted route")
        scope = self.identity_scopes.get(ident)
        if scope is not None:
            # A scope entry may name an upstream; un-named entries apply
            # to every upstream (pre-multi configs keep their meaning).
            scoped = [s for s in scope
                      if s.get("upstream") in (None, up["name"])]
            scope_ok = route_allowed(scoped, method, up_path)
        else:
            scope_ok = True
        if scope is not None and not scope_ok:
            self.audit(event="deny", req=req_id, reason="route_out_of_scope", identity=ident, method=method, path=path, upstream=up["name"])
            return 403, E("route_out_of_scope", f"route outside this machine's scope: {method} {path}", "this machine's dummy is scoped to fewer routes than the gateway allowlist; ask the operator to widen identity_scopes for " + ident)
        if self.max_request_bytes and len(body or b"") > self.max_request_bytes:
            self.audit(event="deny", req=req_id, reason="request_too_large", identity=ident, method=method, path=path, bytes=len(body or b""))
            return 413, E("request_too_large", f"request body over {self.max_request_bytes} bytes", "shrink the request, or ask the operator to raise max_request_bytes / KEYGATE_MAX_REQUEST_BYTES")
        # Rate limits are judged before any charge: a rate-limited call
        # never forwards, so it must never burn dollar budget (found
        # live 2026-12-27: 90 allowed + 10 rate-limited cleared $1.00).
        # The hit is recorded only after the budget check below passes,
        # so a budget-denied call does not consume rate either.
        now = time.time()
        hits = [t for t in self.rate.get(ident, []) if now - t < 60]
        if len(hits) >= self.rate_limit:
            retry = max(1, int(60 - (now - hits[0])) + 1)
            self.audit(event="deny", req=req_id, reason="rate_limit", identity=ident, path=path, retry_after_seconds=retry)
            return 429, E("rate_limit", "rate limit for this machine",
                          f"retry in {retry}s; the limit is {self.rate_limit} per machine per minute",
                          retry_after_seconds=retry)
        ghits = [t for t in self.global_rate if now - t < 60]
        if self.global_rate_limit and len(ghits) >= self.global_rate_limit:
            self.global_rate = ghits
            retry = max(1, int(60 - (now - ghits[0])) + 1)
            self.audit(event="deny", req=req_id, reason="global_rate_limit", identity=ident, path=path, retry_after_seconds=retry)
            return 429, E("global_rate_limit", "gateway-wide rate limit across all machines",
                          f"aggregate spend bound: forks minting identities cannot multiply total use; retry in {retry}s or ask the operator to raise global_rate_limit_per_min",
                          retry_after_seconds=retry)
        # Dollar caps, charged BEFORE forwarding: the upstream may bill
        # even when its reply is lost, so reserving first is the only
        # bound that holds. Denied routes above never reach here and
        # never charge. Persisted under the state lock, so a restart or
        # a fresh fork identity cannot reset spend; the gateway-wide
        # budget is what forks cannot multiply.
        if self.cost_per_call_micro:
            with self.state_lock:
                rolled = self._roll_budget_window_locked()
                mine = self.spend_micro.get(ident, 0)
                total = sum(self.spend_micro.values())
                over_machine = (self.budget_per_machine_micro
                                and mine + self.cost_per_call_micro
                                > self.budget_per_machine_micro)
                over_total = (self.budget_total_micro
                              and total + self.cost_per_call_micro
                              > self.budget_total_micro)
                if not over_machine and not over_total:
                    self.spend_micro[ident] = mine + self.cost_per_call_micro
                    self._save_state()
            if rolled is not None:
                self.audit(event="budget_window_reset",
                           cleared_usd=rolled / 1e6,
                           budget_window_seconds=self.budget_window_seconds)
            if over_machine or over_total:
                resets_in = self._budget_resets_in()
                spent, budget = ((mine, self.budget_per_machine_micro)
                                 if over_machine else
                                 (total, self.budget_total_micro))
                code = "budget_exceeded" if over_machine \
                    else "budget_exceeded_total"
                self.audit(event="deny", req=req_id, reason=code,
                           identity=ident, path=path, upstream=up["name"],
                           spent_usd=spent / 1e6, budget_usd=budget / 1e6,
                           cost_usd=self.cost_per_call_micro / 1e6)
                return 429, E(code,
                              "this machine spent its dollar budget"
                              if over_machine else
                              "the gateway-wide dollar budget is spent",
                              "ask the operator to raise "
                              + ("budget_usd_per_machine" if over_machine
                                 else "budget_usd_total")
                              + " / KEYGATE_BUDGET_USD_"
                              + ("PER_MACHINE" if over_machine else "TOTAL")
                              + (f", or wait: the budget resets in "
                                 f"{resets_in}s" if resets_in is not None
                                 else ", or wait for the operator to "
                                      "reset spend"),
                              spent_usd=spent / 1e6,
                              budget_usd=budget / 1e6,
                              cost_per_call_usd=self.cost_per_call_micro / 1e6,
                              **({"retry_after_seconds": resets_in}
                                 if resets_in is not None else {}))
        ghits.append(now); self.global_rate = ghits
        hits.append(now); self.rate[ident] = hits
        target = up["upstream"] + urllib.parse.quote(up_path, safe="/-._~!$&'()*+,;=:@") + (("?" + query) if query else "")
        # Forward the SDK's own headers (anthropic-version,
        # Idempotency-Key, OpenAI-Organization, Accept, ...): stripping
        # them breaks real SDKs. Never forward credential or hop-by-hop
        # headers, a spoofed x-keygate-*, or anything carrying the dummy.
        drop_req = {"authorization", "x-api-key", "api-key",
                    "x-goog-api-key", "cookie",
                    "host", "content-length", "connection",
                    "transfer-encoding", "accept-encoding", "expect"}
        fwd = {k: v for k, v in headers.items()
               if k not in drop_req and not k.startswith("x-keygate-")
               and token not in v
               and not any(f in v for f in self.secret_forms)}
        fwd.setdefault("content-type", "application/json")
        if auth_style == "authorization":
            fwd["Authorization"] = "Bearer " + up["secret"]
        else:
            fwd[auth_style] = up["secret"]
        fwd["X-Keygate-Machine"] = ident
        req = urllib.request.Request(target, data=body or None, method=method,
                                     headers=fwd)
        # Intent before forward: a crash mid-forward leaves an intent with
        # no outcome under the same req id, so "was it sent?" is answerable
        # (maybe) instead of invisible.
        self.audit(event="forward_intent", req=req_id, identity=ident,
                   method=method, path=path, upstream=up["name"],
                   cost_usd=self.cost_per_call_micro / 1e6)
        t0 = time.time()
        cap = self.max_response_bytes
        drop_resp = {"content-length", "transfer-encoding", "connection",
                     "keep-alive", "set-cookie"}
        def resp_headers(h):
            # SDKs read content-type / x-request-id / Retry-After off the
            # response for typing and retries; pass them through, minus
            # hop-by-hop, cookies, and anything carrying the real secret.
            return {k: v for k, v in h.items()
                    if k.lower() not in drop_resp
                    and not any(f in v for f in self.secret_forms)}
        def upstream_fail(e):
            # Timeout (connect or mid-body read) is not "unreachable":
            # the service may be up and slow, and the call may still
            # have acted upstream. Name it so nobody retries blindly
            # or debugs a healthy service.
            reason = getattr(e, "reason", e)
            timed_out = isinstance(reason, (TimeoutError, socket.timeout)) \
                or "timed out" in str(e).lower()
            latency = round((time.time() - t0) * 1000, 1)
            if timed_out:
                self.audit(event="upstream_error", req=req_id, identity=ident, path=path, upstream=up["name"], code="upstream_timeout", latency_ms=latency, error=str(e)[:200])
                return 504, E("upstream_timeout", f"upstream did not answer within {self.upstream_timeout_seconds:g}s", "your token and route were fine; the call may still have acted upstream, so check before retrying a charge. Operator: raise upstream_timeout_seconds / KEYGATE_UPSTREAM_TIMEOUT_SECONDS if this upstream is legitimately slow")
            self.audit(event="upstream_error", req=req_id, identity=ident, path=path, upstream=up["name"], code="upstream_unreachable", latency_ms=latency, error=str(e)[:200])
            return 502, E("upstream_unreachable", "upstream unreachable from the gateway", "your token and route were fine; the operator should check the upstream service")
        try:
            r = urllib.request.urlopen(req, timeout=self.upstream_timeout_seconds)
            status = r.status
        except urllib.error.HTTPError as e:
            r, status = e, e.code
        except Exception as e:
            return upstream_fail(e)
        self._resp.headers = resp_headers(r.headers)
        ctype = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "text/event-stream":
            # Streaming pass-through: tokens reach the machine as the
            # upstream makes them, not after the last one. The secret
            # scan runs on the unreleased buffer with a prefix holdback
            # (see _secret_holdback); a secret or cap breach mid-stream
            # aborts the stream — headers are already sent, so no error
            # status is possible — and is audited with the reason.
            def stream_body():
                buf, total, delivered, chunks = b"", 0, 0, 0
                try:
                    while True:
                        try:
                            chunk = r.read1(65536) if hasattr(r, "read1") \
                                else r.read(65536)
                        except Exception as e:
                            reason = getattr(e, "reason", e)
                            code = "upstream_timeout" if isinstance(
                                reason, (TimeoutError, socket.timeout)) \
                                or "timed out" in str(e).lower() \
                                else "upstream_unreachable"
                            self.audit(event="upstream_error", req=req_id,
                                       identity=ident, path=path,
                                       upstream=up["name"], code=code,
                                       streamed=True, bytes=total,
                                       latency_ms=round((time.time()-t0)*1000, 1),
                                       error=str(e)[:200])
                            return
                        if not chunk:
                            break
                        total += len(chunk); chunks += 1
                        buf += chunk
                        if any(f in buf for f in self.secret_forms_bytes):
                            self.audit(event="deny", req=req_id,
                                       reason="secret_in_response",
                                       identity=ident, method=method,
                                       path=path, upstream=up["name"],
                                       streamed=True, bytes=total)
                            return
                        hold = _secret_holdback(buf, self.secret_forms_bytes)
                        release, buf = buf[:len(buf)-hold], buf[len(buf)-hold:]
                        if cap and delivered + len(release) > cap:
                            room = cap - delivered
                            if room > 0:
                                yield release[:room]
                            self.audit(event="deny", req=req_id,
                                       reason="response_too_large",
                                       identity=ident, method=method,
                                       path=path, upstream=up["name"],
                                       streamed=True, bytes=total)
                            return
                        if release:
                            delivered += len(release)
                            yield release
                    if buf:
                        if cap and delivered + len(buf) > cap:
                            room = cap - delivered
                            if room > 0:
                                yield buf[:room]
                            self.audit(event="deny", req=req_id,
                                       reason="response_too_large",
                                       identity=ident, method=method,
                                       path=path, upstream=up["name"],
                                       streamed=True, bytes=total)
                            return
                        yield buf
                    self.audit(event="allow", req=req_id, identity=ident,
                               identity_source=src, method=method, path=path,
                               upstream=up["name"], status=status,
                               bytes=total, streamed=True, chunks=chunks,
                               latency_ms=round((time.time()-t0)*1000, 1))
                except GeneratorExit:
                    self.audit(event="deny", req=req_id,
                               reason="client_disconnected", identity=ident,
                               method=method, path=path, upstream=up["name"],
                               streamed=True, bytes=total)
                    raise
                finally:
                    try: r.close()
                    except Exception: pass
            return status, _Stream(stream_body())
        try:
            with r:
                payload = r.read(cap + 1 if cap else -1)
        except Exception as e2:
            # Body stalled/died after headers: same failure contract,
            # never a crashed handler dropping the conn.
            self._resp.headers = {}
            return upstream_fail(e2)
        if any(f in payload for f in self.secret_forms_bytes):
            # The promise is the real secret never enters the machine.
            # An upstream echoing it back (debug endpoint, error page)
            # gets blocked here, not delivered.
            self._resp.headers = {}
            self.audit(event="deny", req=req_id, reason="secret_in_response",
                       identity=ident, method=method, path=path, upstream=up["name"],
                       bytes=len(payload))
            return 502, E("secret_in_response", "upstream response contained the real secret; blocked before delivery", "operator: the upstream is echoing credentials back; fix or remove that route from the allowlist")
        if cap and len(payload) > cap:
            # Never return a silently truncated upstream body as if whole.
            self.audit(event="deny", req=req_id, reason="response_too_large",
                       identity=ident, path=path, upstream=up["name"], bytes=len(payload))
            return 502, E("response_too_large", f"upstream response over {cap} bytes", "narrow the request, or ask the operator to raise max_response_bytes / KEYGATE_MAX_RESPONSE_BYTES")
        self.audit(event="allow", req=req_id, identity=ident, identity_source=src, method=method,
                   path=path, upstream=up["name"], status=status, bytes=len(payload),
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
        # HTTP/1.1 keep-alive: every response carries Content-Length, so
        # an SDK client reuses one connection instead of paying a fresh
        # TCP (and, with TLS, handshake) per call. Paths that refuse
        # before consuming the body set close_connection explicitly.
        protocol_version = "HTTP/1.1"
        def _send_err(self, status, code, message, hint, body=True):
            # Early refusals (before handle()) carry the same contract:
            # request_id in body AND header. For HEAD the body is
            # suppressed, so the header is the only place the id survives.
            req_id = secrets.token_hex(6)
            data = json.dumps(err(code, message, hint, request_id=req_id)).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Keygate-Request-Id", req_id)
            self.end_headers()
            if body:
                self.wfile.write(data)
        def _go(self, method):
            t_start = time.time()
            # Refuse before reading: Content-Length is attacker-controlled,
            # so an unbounded read is a memory DoS ahead of every check in
            # handle(). Register/revoke bodies are empty; the request cap
            # is the ceiling for everything.
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0:
                self._send_err(400, "invalid_content_length",
                    "Content-Length header is not a number",
                    "send a numeric Content-Length (or none for an empty body); keygate doctor checks the gateway itself")
                self.close_connection = True
                return
            if kg.max_request_bytes and n > kg.max_request_bytes:
                # Drain a bounded amount first: answering while the client
                # is still sending turns a clean 413 into a broken pipe
                # for a well-behaved client slightly over the cap (proven
                # live on the native cluster). The drain ceiling keeps a
                # huge sender from holding the handler.
                if n > 0:
                    left = min(n, (kg.max_request_bytes or 0) + 65536)
                    try:
                        while left > 0:
                            chunk = self.rfile.read(min(left, 65536))
                            if not chunk:
                                break
                            left -= len(chunk)
                    except OSError:
                        pass
                self._send_err(413, "request_too_large",
                    f"request body over {kg.max_request_bytes} bytes",
                    "shrink the request, or ask the operator to raise max_request_bytes / KEYGATE_MAX_REQUEST_BYTES")
                self.close_connection = True
                return
            body = self.rfile.read(n)
            kg._resp.headers = {}
            try:
                status, out = kg.handle(method, self.path,
                    {k.lower(): v for k, v in self.headers.items()}, body, self.client_address[0])
            except Exception as e:
                # Live 2026-12-29: state dir owned by root, gateway
                # user could not create the tmp state file, and every
                # state-saving call (register, charge, revoke,
                # reset-spend) dropped the connection with a handler
                # traceback. A gateway fault must still answer with
                # the structured error contract, audited, naming the
                # likely operator fix. Error type only: exception
                # text can carry paths/values.
                try:
                    kg.audit(event="gateway_error", method=method,
                             path=self.path.split("?")[0],
                             error=type(e).__name__)
                except Exception:
                    pass
                self._send_err(500, "gateway_internal_error",
                    "the gateway hit an internal error handling this call",
                    "operator: check the gateway log and that the state and audit paths are writable by the gateway user (KEYGATE_STATE / KEYGATE_AUDIT); the call did not reach the upstream")
                self.close_connection = True
                return
            streaming = isinstance(out, _Stream)
            data = b"" if streaming else \
                out if isinstance(out, bytes) else json.dumps(out).encode()
            self.send_response(status)
            # Upstream headers (content-type, x-request-id, Retry-After)
            # when this was a forward; gateway JSON otherwise.
            up_headers = getattr(kg._resp, "headers", {}) or {}
            for k, v in up_headers.items():
                self.send_header(k, v)
            if not any(k.lower() == "content-type" for k in up_headers):
                self.send_header("Content-Type", "application/json")
            if streaming:
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("X-Accel-Buffering", "no")
            else:
                self.send_header("Content-Length", str(len(data)))
            # Gateway-side elapsed (identity + checks + audit + upstream),
            # so latency claims are measurable from any client, not just
            # from the audit log's upstream-only latency_ms.
            self.send_header("X-Keygate-Elapsed-Ms",
                             f"{(time.time() - t_start) * 1000:.1f}")
            if isinstance(out, dict):
                if out.get("request_id"):
                    self.send_header("X-Keygate-Request-Id", out["request_id"])
                if out.get("retry_after_seconds"):
                    self.send_header("Retry-After", str(out["retry_after_seconds"]))
            self.end_headers()
            if not streaming:
                self.wfile.write(data)
                return
            try:
                for chunk in out:
                    if chunk:
                        self.wfile.write(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
                        self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n"); self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                out.close()  # audits client_disconnected, stops upstream read
                self.close_connection = True
        def _unsupported(self, method):
            self.close_connection = True  # body, if any, was not consumed
            self._send_err(405, "method_not_supported",
                f"method {method} is not proxied",
                "keygate forwards GET/POST/PUT/PATCH/DELETE on allowlisted routes only; use one of those",
                body=method != "HEAD")
        def do_GET(self): self._go("GET")
        def do_POST(self): self._go("POST")
        def do_PUT(self): self._go("PUT")
        def do_PATCH(self): self._go("PATCH")
        def do_DELETE(self): self._go("DELETE")
        def do_HEAD(self): self._unsupported("HEAD")
        def do_OPTIONS(self): self._unsupported("OPTIONS")
        def log_message(self, *a): pass
    srv = ThreadingHTTPServer((listen, port), H)
    if tls_context is not None:
        srv.socket = tls_context.wrap_socket(srv.socket, server_side=True)
    return srv

def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--audit-report":
        # Operator read-only summary; never starts the gateway.
        #   --audit-report PATH [--req=ID] [--identity=ID]
        #                       [--since-minutes=N] [--json]
        kw, as_json = {}, False
        for a in sys.argv[3:]:
            if a == "--json":
                as_json = True
            elif a.startswith("--req="):
                kw["req"] = a.split("=", 1)[1]
            elif a.startswith("--identity="):
                kw["identity"] = a.split("=", 1)[1]
            elif a.startswith("--since-minutes="):
                try:
                    kw["since_minutes"] = float(a.split("=", 1)[1])
                except ValueError:
                    print(f"keygate: --since-minutes needs a number: {a}",
                          file=sys.stderr); sys.exit(2)
            else:
                print(f"keygate: unknown --audit-report option {a} "
                      "(--req=, --identity=, --since-minutes=, --json)",
                      file=sys.stderr); sys.exit(2)
        try:
            rep = audit_report(sys.argv[2], **kw)
        except FileNotFoundError:
            print(f"keygate: no audit file at {sys.argv[2]} "
                  "(check KEYGATE_AUDIT / the host service files path)",
                  file=sys.stderr); sys.exit(2)
        print(json.dumps(rep, indent=2) if as_json
              else format_audit_report(rep))
        sys.exit(0 if rep["chain_ok"] else 1)
    if len(sys.argv) > 2 and sys.argv[1] == "--verify-audit":
        ok, n, err = verify_audit(sys.argv[2])
        print(f"audit chain {'OK' if ok else 'BROKEN'}: {n} records" + (f", {err}" if err else ""))
        unresolved = unresolved_intents(sys.argv[2])
        if unresolved:
            print(f"unresolved forward_intent (gateway died mid-forward; "
                  f"upstream may or may not have acted): {', '.join(unresolved)}")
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
    if config_path:
        # A named config that is missing or unreadable must not silently
        # become defaults (wrong upstream/allowlist looks alive).
        try:
            config = json.load(open(config_path))
            if not isinstance(config, dict):
                raise ValueError("config is not a JSON object")
        except Exception as e:
            print(f"keygate refusing to start: --config={config_path}: {e}",
                  file=sys.stderr, flush=True)
            sys.exit(2)
    config.setdefault("state_path", os.environ.get("KEYGATE_STATE") or None)
    if not config["state_path"]:
        del config["state_path"]
    if "KEYGATE_ALLOWED_IDENTITIES" in os.environ:
        # Present-but-empty (or only commas) is ambiguous operator intent:
        # refuse to start, fail-closed like half-TLS / empty secret, rather
        # than silently opening registration. Unset = open; a config-file
        # empty list = deliberate deny-all lockdown.
        config["allowed_identities"] = [x.strip() for x in
            os.environ["KEYGATE_ALLOWED_IDENTITIES"].split(",") if x.strip()]
        if not config["allowed_identities"]:
            print("keygate refusing to start: KEYGATE_ALLOWED_IDENTITIES is set "
                  "but names no identity (unset it for open registration, or "
                  "list the machine identities allowed to use the secret)",
                  file=sys.stderr, flush=True)
            sys.exit(2)
    for env, key in (("KEYGATE_TOKEN_TTL_SECONDS", "token_ttl_seconds"),
                     ("KEYGATE_MAX_IDENTITIES", "max_identities"),
                     ("KEYGATE_GLOBAL_RATE_LIMIT_PER_MIN", "global_rate_limit_per_min"),
                     ("KEYGATE_MAX_REQUEST_BYTES", "max_request_bytes"),
                     ("KEYGATE_MAX_RESPONSE_BYTES", "max_response_bytes"),
                     ("KEYGATE_MAX_AUDIT_BYTES", "max_audit_bytes"),
                     ("KEYGATE_MAX_AUDIT_FILES", "max_audit_files"),
                     ("KEYGATE_BUDGET_WINDOW_SECONDS",
                      "budget_window_seconds")):
        if os.environ.get(env):
            config[key] = int(os.environ[env])
    for env, key in (("KEYGATE_COST_PER_CALL_USD", "cost_per_call_usd"),
                     ("KEYGATE_BUDGET_USD_PER_MACHINE",
                      "budget_usd_per_machine"),
                     ("KEYGATE_BUDGET_USD_TOTAL", "budget_usd_total")):
        if os.environ.get(env):
            try:
                config[key] = float(os.environ[env])
            except ValueError:
                print(f"keygate refusing to start: {env} is not a "
                      "dollar amount", file=sys.stderr, flush=True)
                sys.exit(2)
    if os.environ.get("KEYGATE_UPSTREAM_TIMEOUT_SECONDS"):
        try:
            config["upstream_timeout_seconds"] = float(
                os.environ["KEYGATE_UPSTREAM_TIMEOUT_SECONDS"])
        except ValueError:
            print("keygate refusing to start: "
                  "KEYGATE_UPSTREAM_TIMEOUT_SECONDS is not a number",
                  file=sys.stderr, flush=True)
            sys.exit(2)
    if os.environ.get("KEYGATE_IDENTITY_SCOPES"):
        try:
            config["identity_scopes"] = json.loads(os.environ["KEYGATE_IDENTITY_SCOPES"])
        except Exception as e:
            print(f"keygate refusing to start: KEYGATE_IDENTITY_SCOPES is not JSON: {e}",
                  file=sys.stderr, flush=True)
            sys.exit(2)
    if os.environ.get("KEYGATE_UPSTREAMS"):
        # JSON list [{name, upstream, secret_env, allow}]; secret VALUES
        # stay in their own env vars from the secret store, never here.
        try:
            config["upstreams"] = json.loads(os.environ["KEYGATE_UPSTREAMS"])
        except Exception as e:
            print(f"keygate refusing to start: KEYGATE_UPSTREAMS is not JSON: {e}",
                  file=sys.stderr, flush=True)
            sys.exit(2)
    if os.environ.get("KEYGATE_ALLOW_ADDRESS_FALLBACK") == "1":
        config["allow_address_fallback"] = True
    real_secret = os.environ.get("REAL_SECRET", "").strip()
    if not real_secret and not config.get("upstreams") and os.environ.get("KEYGATE_ALLOW_EMPTY_SECRET") != "1":
        # Fail closed like half-configured TLS: a gateway with no secret
        # forwarding empty Bearer tokens looks alive and protects nothing.
        print("keygate refusing to start: REAL_SECRET is empty "
              "(set KEYGATE_ALLOW_EMPTY_SECRET=1 only for a local echo demo)",
              file=sys.stderr, flush=True)
        sys.exit(2)
    try:
        kg = Keygate(config, real_secret, worker,
                     audit_path=os.environ.get("KEYGATE_AUDIT", "audit.jsonl"))
    except Exception as e:
        print(f"keygate refusing to start: {e}", file=sys.stderr, flush=True)
        sys.exit(2)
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
          f"upstreams={','.join(u['name'] for u in kg.upstreams)} "
          f"secret_present={bool(kg.all_secrets)} bindings_loaded={len(kg.bindings)} state={kg.state_path} "
          f"registration={'allowlist(%d)' % len(kg.allowed_identities | set(kg.enrolled_identities)) if kg.allowed_identities is not None else 'open-any-machine'} "
          f"identity={'whois-required' if worker and not kg.allow_address_fallback else 'address-allowed'} "
          f"token_ttl={kg.token_ttl_seconds or 'unbounded'} max_identities={kg.max_identities or 'unbounded'} "
          f"global_rate_per_min={kg.global_rate_limit or 'unbounded'} "
          f"scoped_identities={len(kg.identity_scopes)} "
          f"operator_revoke={'on' if kg.operator_token_hash else 'off'} "
          f"revoked_identities={len(kg.revoked_identities)} "
          f"max_request_bytes={kg.max_request_bytes or 'unbounded'} "
          f"max_response_bytes={kg.max_response_bytes or 'unbounded'} "
          f"max_audit_bytes={kg.max_audit_bytes or 'unbounded'} "
          f"max_audit_files={kg.max_audit_files} "
          f"upstream_timeout={kg.upstream_timeout_seconds:g}s "
          f"cost_per_call_usd={kg.cost_per_call_micro / 1e6:g} "
          f"budget_usd_per_machine={kg.budget_per_machine_micro / 1e6 or 'unbounded'} "
          f"budget_usd_total={kg.budget_total_micro / 1e6 or 'unbounded'} "
          f"budget_window_seconds={kg.budget_window_seconds or 'none'} "
          f"state_status={kg.state_status} audit_records={kg.audit_records} "
          f"audit_tail_recovered_bytes={kg.audit_tail_recovered_bytes}", flush=True)
    # A restart is itself an auditable event: what was resumed, and
    # whether recovery had to quarantine/truncate anything. Rate-limit
    # windows are in-memory and reset here (documented in README).
    kg.audit(event="gateway_start", bindings_loaded=len(kg.bindings),
             upstreams=[u["name"] for u in kg.upstreams],
             state_status=kg.state_status,
             audit_records_before=kg.audit_records,
             audit_tail_recovered_bytes=kg.audit_tail_recovered_bytes)
    make_server(kg, listen, port, tls_context).serve_forever()

if __name__ == "__main__":
    main()
