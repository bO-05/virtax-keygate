#!/usr/bin/env python3
"""Demo pre-flight: one GO/NO-GO command, secret never printed."""
import json, os, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRET = "sk-demo-preflight-secret-123"
calls = []
mode = {"rotate": 200}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body, ctype="application/json"):
        b = body.encode(); self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        calls.append(("GET", self.path, self.headers.get("Authorization")))
        if self.path == "/keygate/operator/metrics":
            self._send(200, "keygate_up 1\n", "text/plain")
        else: self._send(404, "{}")
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        calls.append(("POST", self.path, json.loads(body)))
        if mode["rotate"] == 200:
            self._send(200, json.dumps({"rotated": True}))
        else:
            self._send(400, json.dumps({"error": {
                "message": "that is already the current secret; "
                           "rotation must change the value"}}))

srv = HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_address[1]}"
fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: fails.append(name)

with tempfile.TemporaryDirectory() as td:
    sf = Path(td) / "demo-secret.txt"; sf.write_text(SECRET + "\n")
    sf.chmod(0o600)
    env = dict(os.environ, KEYGATE_OPERATOR_TOKEN="op-token-xyz",
               KEYGATE_GATEWAY_URL=base)
    def run(*args, e=None):
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts/demo_preflight.py"),
             "--secret-file", str(sf), *args],
            capture_output=True, text=True, env=e or env)

    r = run()
    check("rotate path GO", r.returncode == 0 and "GO" in r.stdout)
    posts = [c for c in calls if c[0] == "POST"]
    check("secret sent to rotate only",
          len(posts) == 1 and posts[0][2].get("secret") == SECRET)
    check("secret/token never printed",
          SECRET not in r.stdout + r.stderr
          and "op-token-xyz" not in r.stdout + r.stderr)

    mode["rotate"] = 400  # already current == in sync, still GO
    r = run()
    check("already-current is GO", r.returncode == 0 and "already" in r.stdout)

    calls.clear()
    r = run("--check-only")
    check("check-only does not rotate",
          r.returncode == 0 and all(c[0] == "GET" for c in calls))

    calls.clear()
    e2 = {k: v for k, v in env.items() if k != "KEYGATE_OPERATOR_TOKEN"}
    r = run(e=e2)
    check("missing operator token NO-GO, no calls",
          r.returncode != 0 and "NO-GO" in r.stdout + r.stderr and not calls)

    r = subprocess.run([sys.executable,
                        str(ROOT / "scripts/demo_preflight.py"),
                        "--secret-file", str(Path(td) / "nope")],
                       capture_output=True, text=True, env=env)
    check("missing secret file NO-GO",
          r.returncode != 0 and "NO-GO" in r.stdout + r.stderr)

    # TLS gateway: https without a CA must refuse plainly (never
    # unverified), --ca with the gateway CA verifies and goes GO.
    import shutil, ssl
    if shutil.which("openssl"):
        ca = Path(td) / "ca.pem"; key = Path(td) / "key.pem"
        cert = Path(td) / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-keyout", str(key), "-out", str(ca),
                        "-days", "1", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1"],
                       capture_output=True, check=True)
        cert.write_bytes(ca.read_bytes())
        tsrv = HTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        tsrv.socket = ctx.wrap_socket(tsrv.socket, server_side=True)
        threading.Thread(target=tsrv.serve_forever, daemon=True).start()
        tbase = f"https://127.0.0.1:{tsrv.server_address[1]}"
        e3 = dict(env, KEYGATE_GATEWAY_URL=tbase)
        mode["rotate"] = 200; calls.clear()
        r = run(e=e3)
        check("https without CA NO-GO naming --ca, no calls",
              r.returncode != 0 and "--ca" in r.stdout + r.stderr
              and not calls)
        r = run("--ca", str(Path(td) / "nope.pem"), e=e3)
        check("missing CA file NO-GO",
              r.returncode != 0 and "NO-GO" in r.stdout + r.stderr)
        calls.clear()
        r = run("--ca", str(ca), e=e3)
        check("https with --ca verified GO",
              r.returncode == 0 and "GO" in r.stdout and calls)
        check("TLS path secret/token never printed",
              SECRET not in r.stdout + r.stderr
              and "op-token-xyz" not in r.stdout + r.stderr)
        tsrv.shutdown()
    else:
        print("SKIP TLS preflight checks (no openssl)")

print("ALL PASS" if not fails else f"{len(fails)} FAIL")
sys.exit(1 if fails else 0)
