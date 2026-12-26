#!/usr/bin/env python3
"""Demo upstream: proves real secret arrived without ever echoing it back."""
import json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
EXPECTED = os.environ.get("EXPECTED_SECRET", "")
class H(BaseHTTPRequestHandler):
    def _go(self):
        auth = self.headers.get("Authorization", "")
        ok = bool(EXPECTED) and auth == "Bearer " + EXPECTED
        body = json.dumps({"upstream": "payments-demo", "path": self.path,
            "real_secret_received": ok, "secret_value_returned": False,
            "keygate_machine": self.headers.get("X-Keygate-Machine")}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    do_GET = _go; do_POST = _go
    def log_message(self, *a): pass
if __name__ == "__main__":
    port = int(os.environ.get("PORT", "18080"))
    print(f"upstream echo on 127.0.0.1:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
