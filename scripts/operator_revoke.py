#!/usr/bin/env python3
"""Operator kill switch, host side: revoke (or unrevoke) ONE machine.

Vault/Infisical/Doppler let an operator kill a leaked credential;
Keygate's equivalent must also stop the machine re-registering itself
(wake hook / keygate run auto-register), so revoke blocks the identity
until unrevoke. Run this on the HOST, never inside a machine: the
operator token (KEYGATE_OPERATOR_TOKEN, from the secret store) must
never enter a machine -- that is the whole point of Keygate.

  KEYGATE_OPERATOR_TOKEN=... python3 scripts/operator_revoke.py revoke mch_...
  KEYGATE_OPERATOR_TOKEN=... python3 scripts/operator_revoke.py unrevoke mch_...

  operator_revoke.py allow <identity>    (enroll a machine/fork live:
       secure-default registration is deny-all until the operator
       enrolls each identity; no restart, persists across restarts)
  operator_revoke.py unallow <identity>  (remove enrollment; a
       config-listed identity stays allowed and the reply says so)
  operator_revoke.py reset-spend [<identity>|all]  (fresh dollar budget)
  operator_revoke.py metrics  (Prometheus text: denials, spend, audit
       health -- point a scraper at GET /keygate/operator/metrics with
       the operator token, or just read it here)
  KEYGATE_NEW_SECRET=... operator_revoke.py rotate-secret [<upstream>]
      (swap the real key at the gateway, no restart, dummies untouched;
       new secret via env or stdin, NEVER argv; then update the secret
       store too -- a gateway restart reverts to the store value)

Gateway URL: KEYGATE_GATEWAY_URL (default http://169.254.169.254).
"""
import json, os, sys, urllib.request, urllib.error


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    payload = None
    if argv == ["metrics"]:
        action, identity = "metrics", None
    elif argv[:1] == ["rotate-secret"] and len(argv) <= 2:
        action, identity = "rotate-secret", None
        new_secret = os.environ.get("KEYGATE_NEW_SECRET", "").strip()
        if not new_secret and not sys.stdin.isatty():
            new_secret = sys.stdin.read().strip()
        if not new_secret:
            print("set KEYGATE_NEW_SECRET or pipe the new secret on "
                  "stdin (never argv: it would show in ps)", file=sys.stderr)
            return 2
        payload = {"secret": new_secret}
        if len(argv) == 2:
            payload["upstream"] = argv[1]
    elif argv[:1] == ["reset-spend"] and len(argv) <= 2:
        action = "reset-spend"
        identity = argv[1] if len(argv) == 2 else None
    elif len(argv) == 2 and argv[0] in ("revoke", "unrevoke", "allow", "unallow"):
        action, identity = argv
    else:
        print("usage: operator_revoke.py revoke|unrevoke|allow|unallow <identity> | "
              "reset-spend [<identity>|all] | rotate-secret [<upstream>] | "
              "metrics",
              file=sys.stderr)
        return 2
    token = os.environ.get("KEYGATE_OPERATOR_TOKEN", "").strip()
    if not token:
        print("KEYGATE_OPERATOR_TOKEN is not set; get it from the secret "
              "store on the host (never inside a machine)", file=sys.stderr)
        return 2
    base = os.environ.get("KEYGATE_GATEWAY_URL",
                          "http://169.254.169.254").rstrip("/")
    req = urllib.request.Request(
        f"{base}/keygate/operator/{action}",
        data=None if action == "metrics" else
        json.dumps(payload if payload is not None else
                   {} if identity in (None, "all")
                   else {"identity": identity}).encode(),
        headers={"Authorization": "Bearer " + token,
                 "Content-Type": "application/json"},
        method="GET" if action == "metrics" else "POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            if action == "metrics":
                print(raw.decode(), end="")
                return 0
            out = json.loads(raw)
    except urllib.error.HTTPError as e:
        try:
            out = json.loads(e.read())
        except Exception:
            out = {}
        print(f"✗ {action} failed ({e.code}): {out.get('code', '')} "
              f"{out.get('error', '')} — {out.get('hint', '')}",
              file=sys.stderr)
        return 1
    except Exception as e:
        print(f"✗ cannot reach gateway at {base}: {e}", file=sys.stderr)
        return 1
    if action == "rotate-secret":
        print(f"\u2713 secret rotated for upstream "
              f"{out.get('upstream', '?')} (fingerprint "
              f"{out.get('fingerprint', '?')}): machines keep their "
              "dummies, next call carries the new key. Now update "
              "the secret store too -- a gateway restart reverts "
              "to the store value.")
    elif action == "reset-spend":
        print(f"✓ spend reset ({out.get('scope', identity or 'all')}): "
              f"cleared ${out.get('cleared_usd', 0):.2f}, "
              f"gateway total now ${out.get('spent_usd_total', 0):.2f}")
    elif action == "allow":
        print(f"\u2713 enrolled {identity}: it can register its own dummy now"
              + (" (was already allowed)" if out.get("already_allowed") else ""))
    elif action == "unallow":
        if out.get("still_allowed_via_config"):
            print(f"\u2713 enrollment removed for {identity}, but it is in "
                  "the config allowed_identities list, so it stays "
                  "allowed until you edit config and restart")
        else:
            print(f"\u2713 unallowed {identity}: register/check/forward "
                  "denied from the next call")
    elif action == "revoke":
        print(f"✓ revoked {identity}: {out.get('revoked_tokens', 0)} dummy(s) "
              "killed, re-register refused until unrevoke"
              + (" (was already revoked)" if out.get("already_revoked") else ""))
    else:
        print(f"✓ unrevoked {identity}: old dummies stay dead, "
              "the machine registers fresh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
