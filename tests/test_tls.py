import json, os, shutil, ssl, subprocess, sys, tempfile, threading, urllib.request, urllib.error
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from keygate import Keygate, make_server, make_tls_context

tmp = tempfile.mkdtemp()
# Fail-closed: half a TLS config must raise, never fall back to plain HTTP.
for cert, key in [("c.pem", None), (None, "k.pem")]:
    try:
        make_tls_context(cert, key); raise AssertionError("half TLS config accepted")
    except ValueError:
        pass
assert make_tls_context(None, None) is None
print("fail-closed half-config OK")

if not shutil.which("openssl"):
    print("SKIP live TLS: openssl absent"); sys.exit(0)
cert, key = os.path.join(tmp, "cert.pem"), os.path.join(tmp, "key.pem")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
                "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1",
                "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
# Mismatched/missing files raise too.
try:
    make_tls_context(cert, os.path.join(tmp, "nope.pem")); raise AssertionError("missing key accepted")
except Exception:
    pass

kg = Keygate({}, "real-secret", None, audit_path=os.path.join(tmp, "audit.jsonl"))
srv = make_server(kg, "127.0.0.1", 0, make_tls_context(cert, key))
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

ctx = ssl.create_default_context(cafile=cert)
with urllib.request.urlopen(f"https://127.0.0.1:{port}/keygate/whoami", context=ctx, timeout=5) as r:
    out = json.load(r); assert r.status == 200 and out["identity"] == "addr:127.0.0.1", out
print("HTTPS whoami with CA verification OK")

# Register over TLS, dummy token never needs plain HTTP.
req = urllib.request.Request(f"https://127.0.0.1:{port}/keygate/register", data=b"{}", method="POST")
with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
    assert json.load(r)["dummy_token"].startswith("dmy_")
print("HTTPS register OK")

# Plain HTTP to the TLS port must not get a usable response.
try:
    urllib.request.urlopen(f"http://127.0.0.1:{port}/keygate/whoami", timeout=5)
    raise AssertionError("plain HTTP answered on TLS port")
except Exception:
    print("plain HTTP rejected on TLS port OK")

# Unverified/self-signed without the CA must fail (no silent trust).
try:
    urllib.request.urlopen(f"https://127.0.0.1:{port}/keygate/whoami", timeout=5)
    raise AssertionError("unverified TLS accepted")
except Exception:
    print("unverified TLS rejected OK")
# CLI hint: https without CA must name KEYGATE_CA (urlopen wraps SSLError
# in URLError; live finding 2026-12-26 doctor said "check egress")
cli = os.path.join(os.path.dirname(__file__), "..", "src", "keygate_cli.py")
env = {**os.environ, "KEYGATE_URL": f"https://127.0.0.1:{port}"}
env.pop("KEYGATE_CA", None)
r = subprocess.run([sys.executable, cli, "doctor"], capture_output=True, text=True, env=env)
assert r.returncode == 1 and "KEYGATE_CA" in r.stderr, (r.stdout, r.stderr)
print("CLI CA hint OK")
# CLI with CA beside it defaults to verified https, no env needed
shutil.copy(cli, os.path.join(tmp, "keygate_cli.py"))
shutil.copy(cert, os.path.join(tmp, "ca.pem"))
env2 = {k: v for k, v in os.environ.items() if not k.startswith("KEYGATE_")}
env2["KEYGATE_URL"] = f"https://127.0.0.1:{port}"
r = subprocess.run([sys.executable, os.path.join(tmp, "keygate_cli.py"), "whoami"],
                   capture_output=True, text=True, env=env2)
assert r.returncode == 0, (r.stdout, r.stderr)
print("CLI beside-CA autodetect OK")

# keygate run under TLS: the app gets an https base URL, so it must also
# get CA trust (SSL_CERT_FILE etc.) or every SDK call dies with
# CERTIFICATE_VERIFY_FAILED (live finding 2026-12-28, fork8 agent15:
# doctor/check/rotation fine, app charges failed verify).
env3 = {k: v for k, v in os.environ.items()
        if not k.startswith("KEYGATE_") and k not in
        ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS")}
env3["KEYGATE_URL"] = f"https://127.0.0.1:{port}"
env3["KEYGATE_TOKEN_FILE"] = os.path.join(tmp, "tok")
app = ("import os,urllib.request;"
       "print(os.environ.get('SSL_CERT_FILE'),os.environ.get('KEYGATE_CA'));"
       "req=urllib.request.Request(os.environ['OPENAI_BASE_URL']+'/keygate/whoami');"
       "print(urllib.request.urlopen(req,timeout=5).status)")
r = subprocess.run([sys.executable, os.path.join(tmp, "keygate_cli.py"), "run",
                    "--as", "OPENAI_API_KEY", "--base-as", "OPENAI_BASE_URL",
                    "--", sys.executable, "-c", app],
                   capture_output=True, text=True, env=env3)
assert r.returncode == 0 and "ca.pem" in r.stdout and "\n200" in r.stdout, (r.stdout, r.stderr)
print("keygate run injects CA trust for the app OK")
srv.shutdown()
print("ALL TLS TESTS PASS")
