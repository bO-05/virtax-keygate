#!/usr/bin/env python3
"""keygate CLI — the incumbent-shaped front door (doppler run / infisical run),
inverted: incumbents inject the REAL secret into your process env; keygate
injects only a dummy token + gateway base URL, so the real key never enters
this machine at all.

  keygate doctor            plain ✓/✗ checks, exit 1 if anything is wrong
  keygate whoami            which machine the gateway thinks this is
  keygate check             is the saved dummy token valid for this machine?
  keygate register          get a fresh dummy token (rotates: old ones die)
  keygate revoke            kill the saved dummy token
  keygate env               print export lines (dummy token: a scoped bearer
                            credential, treat it like one)
  keygate run -- <cmd...>   run cmd with KEYGATE_URL + KEYGATE_TOKEN set;
                            auto-registers if the saved token is missing,
                            revoked, or bound to another machine (a fork)
  keygate run --as OPENAI_API_KEY --base-as OPENAI_BASE_URL -- <cmd...>
                            also drop the dummy/base into your SDK's env names

Env: KEYGATE_URL (default http://169.254.169.254), KEYGATE_CA (pin CA for
https, verified only), KEYGATE_TOKEN_FILE (default /tmp/keygate-token).
Stdlib only, same as the gateway.
"""
import json, os, ssl, subprocess, sys, urllib.error, urllib.request

BASE = os.environ.get("KEYGATE_URL", "http://169.254.169.254").rstrip("/")
TOKEN_FILE = os.environ.get("KEYGATE_TOKEN_FILE", "/tmp/keygate-token")
CTX = ssl.create_default_context(cafile=os.environ["KEYGATE_CA"]) if os.environ.get("KEYGATE_CA") else None


def call(method, path, token=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=b"{}" if method == "POST" else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=5, context=CTX) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:  # unreachable / TLS / DNS: say what to do next
        hint = ("check KEYGATE_CA points at the gateway CA" if isinstance(e, ssl.SSLError)
                else "is the keygate host service running and this machine's egress set to none?")
        print(f"✗ cannot reach gateway at {BASE}: {e}\n  → {hint}", file=sys.stderr)
        sys.exit(1)


def saved_token():
    try:
        return open(TOKEN_FILE).read().strip() or None
    except Exception:
        return None


def register(why=None):
    st, out = call("POST", "/keygate/register")
    if st != 200:
        print(f"✗ register failed ({st}): {out.get('error', out)}", file=sys.stderr); sys.exit(1)
    tok = out["dummy_token"]
    with open(TOKEN_FILE, "w") as f:
        f.write(tok)
    os.chmod(TOKEN_FILE, 0o600)
    if why:
        print(f"keygate: {why}; registered a fresh dummy token for {out.get('identity')}", file=sys.stderr)
    return tok


def ensure_token():
    """Valid saved token, or a fresh one. A fork inherits the parent's token
    file; check tells us it is bound elsewhere, so we re-register instead of
    letting the app fail with a bare 403 (the noob trap incumbents avoid)."""
    tok = saved_token()
    if not tok:
        return register("no saved dummy token")
    st, out = call("GET", "/keygate/check", tok)
    if st == 200 and out.get("valid"):
        return tok
    return register(f"saved token not usable here ({out.get('code', st)})")


def doctor():
    ok = True
    st, who = call("GET", "/keygate/whoami")
    print(f"✓ gateway reachable at {BASE}" + (" (TLS, CA-verified)" if BASE.startswith("https") else " (plain HTTP — set KEYGATE_URL=https://… + KEYGATE_CA to pin TLS)"))
    src = who.get("identity_source")
    if src == "whois":
        print(f"✓ identity {who.get('identity')} via worker WhoIs (fork-safe)")
    else:
        ok = False
        print(f"✗ identity {who.get('identity')} via {src} — WhoIs unavailable, fork binding is only as strong as the source address")
    if who.get("registration") == "allowlist":
        if who.get("allowed"):
            print("✓ this machine is on the operator allowlist for secret use")
        else:
            ok = False
            print("✗ this machine is NOT on the operator allowlist → register/forward will 403; ask the operator to add " + str(who.get("identity")))
    else:
        print("✓ registration open: any machine in the cluster may register and use allowlisted routes (operator can set allowed_identities to restrict)")
    tok = saved_token()
    if not tok:
        ok = False
        print("✗ no saved dummy token → run: keygate register  (or just keygate run -- <cmd>, it auto-registers)")
    else:
        st, out = call("GET", "/keygate/check", tok)
        if out.get("valid"):
            print(f"✓ dummy token {tok[:8]}… valid for this machine (real key is not on this machine)")
        else:
            ok = False
            print(f"✗ dummy token {tok[:8]}… not valid here: {out.get('error')} → {out.get('hint')}")
    print("doctor: " + ("all good" if ok else "problems above"))
    sys.exit(0 if ok else 1)


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__); return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "doctor":
        doctor()
    elif cmd == "whoami":
        _, out = call("GET", "/keygate/whoami")
        print(f"{out.get('identity')}  (via {out.get('identity_source')}, src {out.get('src')})")
    elif cmd == "check":
        tok = saved_token()
        if not tok:
            print("✗ no saved dummy token → keygate register"); return 1
        st, out = call("GET", "/keygate/check", tok)
        print(("✓ valid for " + str(out.get("identity"))) if out.get("valid")
              else f"✗ {out.get('error')} → {out.get('hint')}")
        return 0 if out.get("valid") else 1
    elif cmd == "register":
        tok = register("rotating")
        print(f"✓ dummy token {tok[:8]}… saved to {TOKEN_FILE} (earlier tokens for this machine are revoked)")
    elif cmd == "revoke":
        tok = saved_token()
        if not tok:
            print("✗ no saved dummy token to revoke"); return 1
        st, out = call("POST", "/keygate/revoke", tok)
        if st == 200:
            os.unlink(TOKEN_FILE); print("✓ revoked; next call with it gets 403 token_revoked")
        else:
            print(f"✗ {out.get('error')} → {out.get('hint', '')}"); return 1
    elif cmd == "env":
        tok = ensure_token()
        print(f"export KEYGATE_URL={BASE}\nexport KEYGATE_TOKEN={tok}")
    elif cmd == "run":
        as_names, base_names = [], []
        while rest and rest[0] != "--":
            if rest[0] == "--as" and len(rest) > 1:
                as_names.append(rest[1]); rest = rest[2:]
            elif rest[0] == "--base-as" and len(rest) > 1:
                base_names.append(rest[1]); rest = rest[2:]
            else:
                print(f"✗ unknown run flag {rest[0]} (use --as NAME / --base-as NAME, then -- <cmd>)", file=sys.stderr); return 2
        if len(rest) < 2:
            print("✗ usage: keygate run [--as NAME] [--base-as NAME] -- <cmd...>", file=sys.stderr); return 2
        tok = ensure_token()
        env = {**os.environ, "KEYGATE_URL": BASE, "KEYGATE_TOKEN": tok}
        for n in as_names: env[n] = tok
        for n in base_names: env[n] = BASE
        return subprocess.run(rest[1:], env=env).returncode
    else:
        print(f"✗ unknown command {cmd!r} → keygate --help", file=sys.stderr); return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
