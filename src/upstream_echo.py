#!/usr/bin/env python3
"""Demo upstream: proves real secret arrived without ever echoing it back."""
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
EXPECTED = os.environ.get("EXPECTED_SECRET", "")
class H(BaseHTTPRequestHandler):
    def _ok(self):
        auth = self.headers.get("Authorization", "")
        style = ("authorization" if auth else
                 "x-api-key" if self.headers.get("x-api-key") else
                 "api-key" if self.headers.get("api-key") else "none")
        ok = bool(EXPECTED) and (
            auth == "Bearer " + EXPECTED
            or self.headers.get("x-api-key") == EXPECTED
            or self.headers.get("api-key") == EXPECTED)
        return ok, style
    def _stream(self):
        # SSE demo beat: two events with a real gap, so a judge can see
        # the first token arrive before the answer finishes. The secret
        # value itself is never in either event.
        ok, _ = self._ok()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        first = json.dumps({"token": "first-token",
                            "real_secret_received": ok,
                            "secret_value_returned": False})
        self.wfile.write(f"data: {first}\n\n".encode()); self.wfile.flush()
        time.sleep(0.6)
        self.wfile.write(b'data: {"token": "second-token"}\n\n')
        self.wfile.flush()
    def _go(self):
        if self.path.split("?")[0] == "/v1/stream":
            return self._stream()
        if self.path.split("?")[0] == "/v1/stall":
            # Stalled error body beat: error headers + partial body,
            # then silence. A short gateway timeout must answer 504
            # upstream_timeout live, not hang or crash the handler.
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "100")
            self.end_headers()
            try:
                self.wfile.write(b'{"error": "partial')
                self.wfile.flush()
                time.sleep(float(os.environ.get("ECHO_STALL_SECONDS", "3")))
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if self.path.split("?")[0] == "/v1/slow":
            # Slow-but-valid upstream beat: lets a short gateway timeout
            # prove 504 upstream_timeout live, distinct from 502 down.
            time.sleep(float(os.environ.get("ECHO_SLOW_SECONDS", "3")))
        ok, style = self._ok()
        body = json.dumps({"upstream": "payments-demo", "path": self.path,
            "real_secret_received": ok, "secret_value_returned": False,
            "auth_style": style,
            "anthropic_version_seen": bool(self.headers.get("anthropic-version")),
            "keygate_machine": self.headers.get("X-Keygate-Machine")}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    do_GET = _go; do_POST = _go; do_PUT = _go; do_PATCH = _go; do_DELETE = _go
    def log_message(self, *a): pass
if __name__ == "__main__":
    port = int(os.environ.get("PORT", "18080"))
    print(f"upstream echo on 127.0.0.1:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
