#!/usr/bin/env python3
"""keygate CLI — dummy keys in, real keys never enter. Stdlib only.

3 things: dummy token here; gateway swaps it host-side on allowlisted
routes only; forks/wakes get their own dummy automatically.

Everyday (2 commands):
  keygate doctor [--wait] [--verbose]   ✓/✗ checks (--wait: boot race)
  keygate run [--upstream NAME] [--as NAME] [--base-as NAME[/path]] -- <cmd...>
      dummy + gateway URL in env (SDK names via --as/--base-as;
      --base-as OPENAI_BASE_URL=/v1 adds the version path OpenAI's
      SDK expects in its base; --upstream NAME = /NAME multi-API);
      auto-registers if token missing/revoked/inherited from a parent

Rarely: whoami | check | register (rotates) | revoke | env
Env: KEYGATE_URL=http://169.254.169.254, KEYGATE_CA (https pin),
KEYGATE_TOKEN_FILE=/tmp/keygate-token
KEYGATE_PLAIN=1 forces OK:/FAIL: words instead of symbols (screen
readers, plain terminals); KEYGATE_WIDTH=N wraps human lines to N
columns (default: terminal width on a tty, unwrapped when piped).
Machine output (env) is never wrapped or reworded.
"""
import difflib, json, os, shutil, ssl, subprocess, sys, textwrap, time, urllib.error, urllib.request

VERSION = "0.1.0"
COMMANDS = ["doctor", "whoami", "check", "register", "revoke", "env", "run"]

# CA distribution: guest service embeds ca.pem beside this CLI; when it is
# there and env says nothing, default to verified HTTPS (live finding
# 2026-12-26: TLS-on gateway + plain-HTTP defaults silently broke wake
# rotation and doctor). Explicit env always wins.
_BESIDE_CA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ca.pem")
_CA = os.environ.get("KEYGATE_CA") or (_BESIDE_CA if os.path.isfile(_BESIDE_CA) and os.path.getsize(_BESIDE_CA) else None)
BASE = os.environ.get("KEYGATE_URL",
                      "https://169.254.169.254" if _CA else "http://169.254.169.254").rstrip("/")
TOKEN_FILE = os.environ.get("KEYGATE_TOKEN_FILE", "/tmp/keygate-token")
CTX = ssl.create_default_context(cafile=_CA) if _CA else None
SOFT = False  # doctor --wait retries instead of exiting on unreachable
WAIT_DEADLINE = None  # doctor --wait: cap each call by the remaining budget

# --- accessible human output -------------------------------------------
# Status is never symbol-only when the reader cannot see symbols:
# KEYGATE_PLAIN=1, or a stream whose encoding cannot carry them
# (LANG=C / ascii stdout used to crash --help with UnicodeEncodeError),
# gets OK:/FAIL: words. Human lines wrap to the terminal width so a
# phone-width SSH session stays readable; URLs/ids/tokens are never
# split (a long word may exceed the width, copyable beats pretty).
# Piped output stays unwrapped so scripts/tests see stable lines,
# unless KEYGATE_WIDTH forces a width. env output bypasses this.
_PLAIN_MAP = {"\u2713 ": "OK: ", "\u2717 ": "FAIL: ", "\u2192": "->",
              "\u2026": "...", "\u221e": "unlimited", "\u2264": "<=",
              "\u2014": "--", "\u2013": "-", "\u2018": "'", "\u2019": "'"}

def _plain(text, stream):
    if os.environ.get("KEYGATE_PLAIN") not in (None, "", "0"):
        plain = True
    else:
        try:
            text.encode(getattr(stream, "encoding", None) or "utf-8")
            plain = False
        except (UnicodeEncodeError, LookupError):
            plain = True
    if not plain:
        return text
    for k, v in _PLAIN_MAP.items():
        text = text.replace(k, v)
    enc = getattr(stream, "encoding", None) or "utf-8"
    return text.encode(enc, "replace").decode(enc, "replace")

def _width(stream):
    forced = os.environ.get("KEYGATE_WIDTH")
    if forced:
        try:
            return max(20, min(200, int(forced)))
        except ValueError:
            return None
    if getattr(stream, "isatty", lambda: False)():
        return max(20, min(100, shutil.get_terminal_size().columns))
    return None

def say(text="", file=None, wrap=True):
    stream = file or sys.stdout
    text = _plain(str(text), stream)
    width = _width(stream) if wrap else None
    if not width:
        print(text, file=stream); return
    out = []
    for line in text.split("\n"):
        indent = line[:len(line) - len(line.lstrip())]
        body = line.strip()
        if not body:
            out.append(""); continue
        out.extend(textwrap.wrap(
            body, width=width, initial_indent=indent,
            subsequent_indent=indent + "  ",
            break_long_words=False, break_on_hyphens=False) or [indent + body])
    print("\n".join(out), file=stream)


def call(method, path, token=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=b"{}" if method == "POST" else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {})})
    try:
        timeout = 5
        if WAIT_DEADLINE is not None:
            timeout = max(0.2, min(5, WAIT_DEADLINE - time.time()))
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:  # unreachable / TLS / DNS: say what to do next
        if SOFT:  # doctor --wait: caller decides whether to retry
            return 0, {"_unreachable": str(e)}
        # urlopen wraps TLS failures in URLError; unwrap or the CA hint
        # never fires (live finding 2026-12-26)
        reason = getattr(e, "reason", e)
        hint = ("check KEYGATE_CA points at the gateway CA" if isinstance(reason, ssl.SSLError)
                else "is the keygate host service running and this machine's egress set to none?")
        say(f"✗ cannot reach gateway at {BASE}: {e}\n  → {hint}", file=sys.stderr)
        sys.exit(1)


def save_token(tok):
    """Atomic 0600 token write (same shape as guest agent): tmp created
    0600, fsync, os.replace — concurrent readers never see empty/partial,
    bearer dummy never world-readable during a chmod window."""
    tmp = f"{TOKEN_FILE}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, tok.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, TOKEN_FILE)


def saved_token():
    try:
        return open(TOKEN_FILE).read().strip() or None
    except Exception:
        return None


def fmt_err(out, st=None):
    """Gateway errors carry code + plain message + hint + request_id;
    show all of it — dropping the hint was the old register failure."""
    if not isinstance(out, dict) or not out.get("error"):
        return f"gateway said {st}: {out}" if st else str(out)
    msg = f"{out['error']} [{out.get('code', '?')}]"
    if out.get("hint"):
        msg += f"\n  → {out['hint']}"
    if out.get("retry_after_seconds"):
        msg += f" (retry after {out['retry_after_seconds']}s)"
    if out.get("request_id"):
        msg += f"\n  request_id {out['request_id']} (operator: grep the audit chain for it)"
    return msg


def register(why=None):
    st, out = call("POST", "/keygate/register")
    if st != 200:
        say(f"✗ register failed ({st}): {fmt_err(out, st)}", file=sys.stderr); sys.exit(1)
    tok = out["dummy_token"]
    save_token(tok)
    if why:
        say(f"keygate: {why}; registered a fresh dummy token for {out.get('identity')}", file=sys.stderr)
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
    if out.get("code") in ("identity_not_allowed", "identity_unverified",
                           "identity_revoked"):
        # Re-registering cannot fix these; say so instead of looping into
        # a second, more confusing register failure.
        say(f"✗ {fmt_err(out, st)}", file=sys.stderr); sys.exit(1)
    return register(f"saved token not usable here ({out.get('code', st)})")


def doctor_once(quiet=False, verbose=False):
    ok, transient = True, False
    emit = (lambda *a: None) if quiet else say
    st, who = call("GET", "/keygate/whoami")
    if who.get("_unreachable"):
        emit(f"✗ cannot reach gateway at {BASE}: {who['_unreachable']}")
        emit("  → is the keygate host service running and this machine's egress set to none?")
        return False, True
    emit(f"✓ gateway reachable at {BASE}" + (" (TLS, CA-verified)" if BASE.startswith("https") else " (plain HTTP; TLS optional — README)"))
    src = who.get("identity_source")
    if src == "whois":
        emit(f"✓ identity {who.get('identity')} via worker WhoIs (fork-safe)")
    else:
        ok = False
        emit(f"✗ identity {who.get('identity')} via {src} — WhoIs unavailable, fork binding is only as strong as the source address")
    # Limits in ONE line by default (cognitive load: bounds are operator
    # detail until something fails); --verbose expands every bound.
    ttl = who.get("token_ttl_seconds")
    ttl_s = (f"{ttl // 3600}h" if ttl and ttl >= 3600 else f"{ttl}s" if ttl else "never")
    ups = [(u.get("name") + " (default, bare paths)" if u.get("default")
            else u.get("name"))
           for u in who.get("upstreams") or []
           if u.get("name") and u.get("name") != "default"]
    scope = who.get("route_scope")
    routes = (", ".join(f"{s.get('method')} {s.get('prefix')}" for s in scope) or "no routes") if scope is not None else None
    permanent = bool(who.get("revoked")) or (
        who.get("registration") == "allowlist" and not who.get("allowed"))
    if who.get("revoked"):
        ok = False
        emit("✗ the operator revoked this machine → register/forward will 403 identity_revoked; ask the operator to unrevoke " + str(who.get("identity")))
    elif who.get("registration") == "allowlist" and not who.get("allowed"):
        ok = False
        emit("✗ this machine is NOT on the operator allowlist → register/forward will 403; ask the operator to add " + str(who.get("identity")))
    elif verbose:
        if who.get("registration") == "allowlist":
            emit("✓ this machine is on the operator allowlist for secret use")
        else:
            emit("✓ registration open but bounded: any machine may register, dummy tokens "
                  + (f"expire after {ttl_s}" if ttl else "never expire (operator set TTL 0)")
                  + f", max {who.get('max_identities') or 'unbounded'} identities, "
                  + f"{who.get('global_rate_limit_per_min') or 'unbounded'} req/min gateway-wide "
                  + "(operator can set allowed_identities to restrict who may use it)")
        if routes is not None:
            emit(f"✓ this machine's dummy is route-scoped to: {routes} (narrower than the gateway allowlist is normal)")
        emit(f"✓ size bounds: requests up to {who.get('max_request_bytes') or 'unbounded'} bytes, "
              f"responses up to {who.get('max_response_bytes') or 'unbounded'} bytes")
        if who.get("budget_usd_per_machine") or who.get("budget_usd_total"):
            emit(f"✓ dollar budget: ${who.get('spent_usd_this_machine', 0):g} spent by this machine"
                  + (f" of ${who['budget_usd_per_machine']:g}" if who.get("budget_usd_per_machine") else "")
                  + f", ${who.get('spent_usd_total', 0):g} gateway-wide"
                  + (f" of ${who['budget_usd_total']:g}" if who.get("budget_usd_total") else "")
                  + f" (${who.get('cost_per_call_usd', 0):g} per call, charged before forwarding"
                  + (f"; budget resets in {who['budget_resets_in_seconds']}s)"
                     if who.get("budget_resets_in_seconds") is not None
                     else ")"))
        emit(f"✓ audit chain: {who.get('audit_records')} records, "
              f"state {who.get('state_status')} "
              "(operator: --audit-report answers who/what/denied-why)")
    else:
        reg = "allowlisted" if who.get("registration") == "allowlist" else "open registration"
        emit(f"✓ limits: {reg}, token {ttl_s}, {who.get('max_identities') or '∞'} identities, "
              f"{who.get('global_rate_limit_per_min') or '∞'} req/min, "
              f"req ≤{who.get('max_request_bytes') or '∞'}B resp ≤{who.get('max_response_bytes') or '∞'}B"
              + (f", scoped to {routes}" if routes is not None else "")
              + (f", upstreams: {', '.join(ups)} (base /<name>)" if ups else "")
              + "  (doctor --verbose expands)")
    if who.get("audit_write_failures"):
        # Decisions are being made that the chain could not record:
        # that is a problem even though this machine cannot fix it.
        ok = False
        emit(f"✗ gateway audit write failures: {who['audit_write_failures']} "
            "→ operator: check the audit path/disk; some decisions are "
            "missing from the chain (stderr has AUDIT-WRITE-FAILED lines)")
    tok = saved_token()
    if not tok:
        ok = False
        # Not enrolled/revoked: waiting cannot fix it and register would
        # 403 — fail fast with the enroll step (fresh-host live finding
        # 2026-12-28: doctor --wait hung instead of saying this).
        transient = not permanent  # else guest agent may still be registering
        emit("✗ no saved dummy token → " + (
            "operator must enroll this machine first (above), then: keygate register"
            if permanent else
            "run: keygate register  (or just keygate run -- <cmd>, it auto-registers)"))
    else:
        st, out = call("GET", "/keygate/check", tok)
        if out.get("valid"):
            exp = out.get("expires_at")
            left = ""
            if exp:
                import time as _t
                h = max(0, (exp - _t.time()) / 3600)
                left = f", expires in {h:.1f}h (keygate run re-registers automatically)"
            emit(f"✓ dummy token {tok[:8]}… valid for this machine{left} (real key is not on this machine)")
        else:
            ok = False
            # Permanent codes will not heal by waiting (not enrolled,
            # revoked, parent-bound dummy): fail fast. Expired/rotated
            # tokens stay transient — the guest agent re-registers.
            transient = not permanent and out.get("code") not in (
                "identity_not_allowed", "identity_revoked",
                "identity_unverified", "token_bound_to_other_machine")
            emit(f"✗ dummy token {tok[:8]}… not valid here: {fmt_err(out)}")
    emit("doctor: " + ("all good" if ok else "problems above"))
    return ok, transient


def doctor(wait=0, verbose=False):
    """--wait: a fresh machine needs a few seconds before the guest agent
    has registered and put the CLI on PATH; polling doctor by hand (or in
    a script) is the TTFS rough edge. Wait out only boot-race failures
    (unreachable / no token yet); permanent problems fail fast."""
    global SOFT, WAIT_DEADLINE
    if not wait:
        ok, _ = doctor_once(verbose=verbose)
        sys.exit(0 if ok else 1)
    SOFT = True
    t0 = time.time()
    WAIT_DEADLINE = t0 + wait
    while True:
        ok, transient = doctor_once(quiet=True)
        if ok or not transient or time.time() - t0 >= wait:
            break
        say(f"keygate: waiting for gateway/token… {time.time() - t0:.0f}s", file=sys.stderr)
        time.sleep(1)
    SOFT = False
    WAIT_DEADLINE = None
    ok, _ = doctor_once(verbose=verbose)
    if ok:
        say(f"doctor: ready in {time.time() - t0:.1f}s")
    sys.exit(0 if ok else 1)


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        say(__doc__); return 0
    if argv[0] in ("--version", "version"):
        say(f"keygate {VERSION}"); return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "doctor":
        wait, verbose = 0, False
        for a in rest:
            if a in ("--verbose", "-v"):
                verbose = True
            elif a == "--wait":
                wait = 30
            elif a.startswith("--wait="):
                try: wait = max(0, int(a.split("=", 1)[1]))
                except ValueError:
                    say(f"✗ --wait needs whole seconds, got {a!r}", file=sys.stderr); return 2
            else:
                say(f"✗ unknown doctor flag {a} (use --wait[=SECONDS] or --verbose)", file=sys.stderr); return 2
        doctor(wait, verbose)
    elif cmd == "whoami":
        _, out = call("GET", "/keygate/whoami")
        say(f"{out.get('identity')}  (via {out.get('identity_source')}, src {out.get('src')})", wrap=False)
    elif cmd == "check":
        tok = saved_token()
        if not tok:
            say("✗ no saved dummy token → keygate register"); return 1
        st, out = call("GET", "/keygate/check", tok)
        say(("✓ valid for " + str(out.get("identity"))) if out.get("valid")
              else f"✗ {fmt_err(out)}")
        return 0 if out.get("valid") else 1
    elif cmd == "register":
        tok = register("rotating")
        say(f"✓ dummy token {tok[:8]}… saved to {TOKEN_FILE} (earlier tokens for this machine are revoked)")
    elif cmd == "revoke":
        tok = saved_token()
        if not tok:
            say("✗ no saved dummy token to revoke"); return 1
        st, out = call("POST", "/keygate/revoke", tok)
        if st == 200:
            os.unlink(TOKEN_FILE); say("✓ revoked; next call with it gets 403 token_revoked")
        else:
            say(f"✗ {fmt_err(out, st)}"); return 1
    elif cmd == "env":
        tok = ensure_token()
        print(f"export KEYGATE_URL={BASE}\nexport KEYGATE_TOKEN={tok}")
        if _CA and BASE.startswith("https://"):
            # App needs CA trust too, not just the CLI (live 2026-12-28:
            # doctor fine, app died CERTIFICATE_VERIFY_FAILED).
            print(f"export KEYGATE_CA={_CA}\nexport SSL_CERT_FILE={_CA}")
    elif cmd == "run":
        as_names, base_names, upstream = [], [], None
        while rest and rest[0] != "--":
            if rest[0] == "--as" and len(rest) > 1:
                as_names.append(rest[1]); rest = rest[2:]
            elif rest[0] == "--base-as" and len(rest) > 1:
                base_names.append(rest[1]); rest = rest[2:]
            elif rest[0] == "--upstream" and len(rest) > 1:
                upstream = rest[1]; rest = rest[2:]
            else:
                say(f"✗ unknown run flag {rest[0]} (use --upstream NAME / --as NAME / --base-as NAME[/path], then -- <cmd>)", file=sys.stderr); return 2
        if len(rest) < 2:
            say("✗ usage: keygate run [--upstream NAME] [--as NAME] [--base-as NAME[/path]] -- <cmd...>", file=sys.stderr); return 2
        if upstream is not None and not all(
                c.islower() or c.isdigit() or c in "_-" for c in upstream):
            say(f"✗ --upstream {upstream!r} is not a plain name (doctor lists them)", file=sys.stderr); return 2
        # --base-as NAME=/v1: some SDKs (OpenAI) expect the version path
        # inside the base URL and append only /chat/completions, so a
        # bare gateway base would miss a /v1/... allowlist on call one.
        parsed_bases = []
        for entry in base_names:
            name, eq, suffix = entry.partition("=")
            if not name.replace("_", "").isalnum() or name[0].isdigit():
                say(f"✗ --base-as {entry!r}: want NAME or NAME=/path (e.g. OPENAI_BASE_URL=/v1)", file=sys.stderr); return 2
            if eq:
                suffix = suffix.rstrip("/")
                if (not suffix.startswith("/") or ".." in suffix
                        or any(c in suffix for c in " ?#:\\")
                        or "//" in suffix):
                    say(f"✗ --base-as {entry!r}: path must be plain like /v1 (no scheme, query, or ..)", file=sys.stderr); return 2
            parsed_bases.append((name, suffix if eq else ""))
        tok = ensure_token()
        base = BASE + "/" + upstream if upstream else BASE
        env = {**os.environ, "KEYGATE_URL": BASE, "KEYGATE_TOKEN": tok}
        if _CA and BASE.startswith("https://"):
            # https base URL without CA trust = app CERTIFICATE_VERIFY_
            # FAILED while doctor passes (live 2026-12-28). Inject the
            # gateway CA under the names SDKs read; never clobber a
            # bundle the operator already chose.
            env["KEYGATE_CA"] = _CA
            for n in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE",
                      "NODE_EXTRA_CA_CERTS"):
                env.setdefault(n, _CA)
        if upstream: env["KEYGATE_UPSTREAM"] = upstream
        for n in as_names: env[n] = tok
        for n, suffix in parsed_bases: env[n] = base + suffix
        try:
            return subprocess.run(rest[1:], env=env).returncode
        except FileNotFoundError:
            say(f"✗ command not found: {rest[1]} → check the name/path, keygate itself is fine (keygate doctor)", file=sys.stderr)
            return 127
        except PermissionError:
            say(f"✗ not executable: {rest[1]} → chmod +x it or run it via its interpreter", file=sys.stderr)
            return 126
    else:
        near = difflib.get_close_matches(cmd, COMMANDS, n=1)
        hint = f"did you mean `keygate {near[0]}`?" if near else "keygate --help lists commands"
        say(f"✗ unknown command {cmd!r} → {hint}", file=sys.stderr); return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
