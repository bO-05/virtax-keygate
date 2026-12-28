#!/usr/bin/env python3
"""Boot a rendered cluster.toml's embedded gateway locally and prove it
serves, before any host sees the file.

  python3 scripts/fresh_cluster.py ... --out cluster.toml
  python3 scripts/fresh_boot_rehearsal.py --cluster cluster.toml

What runs is the exact command embedded in the file (payload unpacked
by the same python -c line), with the file's own config table and
plain variables. Two substitutions, both stated in the output:
secret-store references get clearly fake local values (the real values
never leave the store), and the upstream is swapped for a local echo
so rehearsal never calls the real API. The virtax runtime appends
--config/--worker when it launches a host service (the live demo
cluster's command carries neither, yet its config allowlist and WhoIs
identity are reflected at startup, proven live 2026-12-26/27); here
--config points at the rendered config and identity is the local
source address, so this proves the file boots and serves -- it is not
a live fresh cluster, and WhoIs/fork behaviour stays live-cluster
proof, not rehearsal proof.
"""
import argparse, json, os, pathlib, socket, subprocess, sys, tempfile
import threading, time, tomllib, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FAKE_SECRET = "rehearsal-real-secret"
FAKE_OPERATOR = "rehearsal-operator-token"


def die(msg):
    print(f"✗ {msg}", file=sys.stderr)
    raise SystemExit(2)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.headers.get("Authorization") == "Bearer " + FAKE_SECRET
        body = json.dumps({"real_secret_received": ok,
                           "secret_value_returned": False}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def call(base, method, path, token=None, payload=None):
    req = urllib.request.Request(base + path, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cluster", required=True, help="rendered cluster.toml")
    a = ap.parse_args()
    path = pathlib.Path(a.cluster)
    if not path.exists():
        die(f"no cluster file at {path}")
    try:
        parsed = tomllib.loads(path.read_text())
    except Exception as e:
        die(f"{path} does not parse as TOML ({e})")
    hosts = [h for h in parsed.get("cluster", {}).get("host_services", [])
             if h.get("name") == "keygate"]
    if not hosts:
        die(f"{path} has no host service named 'keygate'; nothing to boot")
    host = hosts[0]
    command = [str(c) for c in host.get("command", [])]
    if len(command) < 3 or command[1] != "-c":
        die("keygate host service command is not the embedded python -c form")
    config = dict(host.get("config") or {})
    allow = config.get("allow") or [{"method": "GET", "prefix": "/v1/"}]
    get_prefix = next((x["prefix"] for x in allow
                       if x.get("method") == "GET"), None)
    if not get_prefix:
        die("rendered allowlist has no GET route to rehearse")

    echo = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    rendered_upstream = config.get("upstream", "(gateway default)")
    config["upstream"] = f"http://127.0.0.1:{echo.server_address[1]}"

    env = dict(os.environ)
    for key, value in (host.get("variables") or {}).items():
        if isinstance(value, dict):  # {store, name} reference: fake it
            env[key] = (FAKE_SECRET if key == "REAL_SECRET"
                        else FAKE_OPERATOR)
        else:
            env[key] = str(value)
    env.setdefault("REAL_SECRET", FAKE_SECRET)
    env.setdefault("KEYGATE_OPERATOR_TOKEN", FAKE_OPERATOR)

    with tempfile.TemporaryDirectory(prefix="keygate-fresh-boot-") as td:
        cfg = pathlib.Path(td) / "config.json"
        cfg.write_text(json.dumps(config))
        env["KEYGATE_STATE"] = str(pathlib.Path(td) / "state.json")
        env["KEYGATE_AUDIT"] = str(pathlib.Path(td) / "audit.jsonl")
        port = free_port()
        argv = [sys.executable] + command[1:] + [
            "--listen=127.0.0.1", f"--port={port}", f"--config={cfg}"]
        proc = subprocess.Popen(argv, env=env, cwd=td,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        base = f"http://127.0.0.1:{port}"
        try:
            deadline = time.time() + 20
            while True:
                if proc.poll() is not None:
                    die("embedded gateway exited at boot:\n"
                        + (proc.stdout.read() or "")[-2000:])
                try:
                    st, _ = call(base, "GET", "/keygate/whoami")
                    break
                except Exception:
                    if time.time() > deadline:
                        die("embedded gateway did not answer whoami in 20s")
                    time.sleep(0.2)
            print(f"✓ gateway booted from embedded payload "
                  f"(upstream {rendered_upstream} swapped for local echo, "
                  f"store references faked)")
            st, who = call(base, "GET", "/keygate/whoami")
            if who.get("registration") == "allowlist" and not who.get("allowed"):
                # Secure default: deny-all until the operator enrolls
                # this machine from the host, exactly as a stranger's
                # first install now goes. Prove both halves.
                st, out = call(base, "POST", "/keygate/register")
                assert st == 403 and out.get("code") == "identity_not_allowed", (st, out)
                st, out = call(base, "POST", "/keygate/operator/allow",
                               FAKE_OPERATOR, {"identity": who["identity"]})
                assert st == 200 and out.get("allowed") is True, (st, out)
                print("✓ deny-all default held, operator enrollment "
                      "opened this machine (no restart)")
            st, out = call(base, "POST", "/keygate/register")
            assert st == 200 and out.get("dummy_token"), (st, out)
            dummy, ident = out["dummy_token"], out["identity"]
            print("✓ register issued a dummy (value not shown)")
            probe = get_prefix + ("" if get_prefix.endswith("charges")
                                  else "charges")
            st, out = call(base, "GET", probe, dummy)
            assert st == 200 and out.get("real_secret_received") is True \
                and out.get("secret_value_returned") is False, (st, out)
            print(f"✓ allowlisted call 200, upstream saw the real secret "
                  f"({probe})")
            st, out = call(base, "GET", "/admin/keys", dummy)
            assert st == 403, (st, out)
            print("✓ off-list route 403")
            st, out = call(base, "POST", "/keygate/operator/revoke",
                           FAKE_OPERATOR, {"identity": ident})
            assert st == 200, (st, out)
            st, out = call(base, "GET", probe, dummy)
            assert st == 403, (st, out)
            print("✓ operator revoke kills the machine (call now 403)")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            echo.shutdown()
    print("LOCAL REHEARSAL: the rendered file boots and serves. "
          "Not a live fresh cluster; WhoIs/fork proof stays with the "
          "live cluster.")


if __name__ == "__main__":
    main()
