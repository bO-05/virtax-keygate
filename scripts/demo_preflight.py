#!/usr/bin/env python3
"""Demo-day pre-flight: one command, plain GO / NO-GO.

Vault/Doppler hand the real secret to the machine; Keygate never does,
so before filming the gateway's in-memory secret must agree with the
host's demo-secret file (measured live 2026-12-27: after a box restart
it can disagree, 401, and editing the secret store plus a variables-
only `virtax-install up` does not reload the running gateway).

This runs the proven host-side sequence: operator token present,
gateway reachable (operator metrics), rotate-secret to the file value
("already the current secret" counts as in sync), gateway still
reachable. The secret and operator token are never printed and never
put in argv. It does NOT restart the echo upstream or make the
in-machine /v1/charges call -- those stay the operator's next steps,
printed on GO.

  KEYGATE_OPERATOR_TOKEN=... python3 scripts/demo_preflight.py \
      --secret-file ~/native/demo-secret.txt [--check-only]

Gateway URL: KEYGATE_GATEWAY_URL (default http://169.254.169.254).
TLS gateway: pass --ca <ca.pem> (or KEYGATE_CA) so the gateway is
verified; an https URL without a CA is a plain NO-GO, never unverified.
Exit 0 = GO, 1 = NO-GO naming the failed step.
"""
import argparse, json, os, ssl, stat, urllib.error, urllib.request


def call(base, token, method, path, payload=None, ctx=None):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Authorization": "Bearer " + token,
                 "Content-Type": "application/json"},
        method=method)
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--secret-file", required=True,
                    help="host file holding the demo secret")
    ap.add_argument("--check-only", action="store_true",
                    help="reachability only, do not rotate")
    ap.add_argument("--upstream", help="upstream name (multi-upstream)")
    ap.add_argument("--ca", default=os.environ.get("KEYGATE_CA"),
                    help="gateway CA PEM for an https gateway URL "
                         "(verified only; default $KEYGATE_CA)")
    a = ap.parse_args(argv)

    def nogo(step, why):
        print(f"NO-GO: {step} -- {why}")
        return 1

    try:
        secret = open(a.secret_file).read().strip()
        mode = stat.S_IMODE(os.stat(a.secret_file).st_mode)
    except OSError as e:
        return nogo("secret file", f"cannot read {a.secret_file}: {e}")
    if len(secret) < 8:
        return nogo("secret file", "value too short to be the demo secret")
    if mode & 0o077:
        print(f"warning: {a.secret_file} is group/world-readable "
              f"({oct(mode)}); chmod 600 it")
    print("ok: secret file read (value not shown)")

    token = os.environ.get("KEYGATE_OPERATOR_TOKEN", "")
    if not token:
        return nogo("operator token",
                    "KEYGATE_OPERATOR_TOKEN is not set; get it from the "
                    "secret store on the host, never inside a machine")
    base = os.environ.get("KEYGATE_GATEWAY_URL",
                          "http://169.254.169.254").rstrip("/")
    ctx = None
    if base.startswith("https://"):
        if not a.ca:
            return nogo("gateway CA",
                        "https gateway URL needs --ca <ca.pem> so the "
                        "gateway is verified; refusing unverified TLS")
        try:
            ctx = ssl.create_default_context(cafile=a.ca)
        except (OSError, ssl.SSLError) as e:
            return nogo("gateway CA", f"cannot load CA {a.ca}: {e}")
    try:
        code, _ = call(base, token, "GET", "/keygate/operator/metrics",
                       ctx=ctx)
    except OSError as e:
        return nogo("gateway reachable", f"{base}: {e}")
    if code != 200:
        return nogo("gateway reachable",
                    f"operator metrics answered {code} (wrong operator "
                    "token, or gateway down)")
    print("ok: gateway reachable, operator token accepted")

    if a.check_only:
        print("GO (check-only): gateway up; secret sync not verified")
        return 0

    payload = {"secret": secret}
    if a.upstream:
        payload["upstream"] = a.upstream
    try:
        code, body = call(base, token, "POST",
                          "/keygate/operator/rotate-secret", payload,
                          ctx=ctx)
    except OSError as e:
        return nogo("rotate-secret", str(e))
    if code == 200:
        print("ok: gateway secret rotated to the file value (live path); "
              "keep the secret store set to the same value (restart path)")
    elif code == 400 and "already the current secret" in body:
        print("ok: gateway secret already matches the file value")
    else:
        return nogo("rotate-secret",
                    f"gateway answered {code}; do not film until the "
                    "gateway and the file agree")

    try:
        code, _ = call(base, token, "GET", "/keygate/operator/metrics",
                       ctx=ctx)
    except OSError as e:
        return nogo("gateway after rotate", str(e))
    if code != 200:
        return nogo("gateway after rotate", f"metrics answered {code}")
    print("GO: gateway secret matches the file. Next, in the machine: "
          "keygate doctor --wait all-good, then one /v1/charges call "
          "answering 200 real_secret_received=true "
          "secret_value_returned=false -- only then film. (If charges "
          "answers 502, restart the echo upstream from the same file.)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
