# Keygate — dummy keys in, real keys never enter

Secrets-proxy host service for virtax (answers boxd-sh/virtax#1432). Machines
hold only dummy tokens (`dmy_…`). A host service at `169.254.169.254`
identifies the caller via the worker `WhoIs` call, checks the dummy token is
bound host-side to that exact machine id, checks route/method allowlist and
rate limit, then forwards with the real secret injected from a virtax
write-only secret store. Every decision is audit-logged without secret values.

Fork safety by construction: a fork inherits the parent's dummy token file,
but presenting it fails — the token is bound to the parent machine id and
`WhoIs` reports the fork's new id. The fork registers its own token. This
closes the guest-hook race window even before any hook runs.

## Honest limits (read first)
- Explicit proxy, not transparent interception. Programs must use the
  gateway as base URL; hardcoded upstream hosts bypass the story (egress
  `none` makes the gateway the only way out, which is the intended setup).
- Plain HTTP to the gateway inside the cluster fabric; no TLS termination /
  CA story yet.
- Bindings persist to a state file (`KEYGATE_STATE`, token hashes only,
  atomic write + fsync) and survive gateway restart where that path is on
  persistent storage; audit is a hash-chained JSONL (`--verify-audit`
  detects edits/deletes/reordering) with a forward-intent record before
  every upstream call, so a crash mid-forward is visible. Still one worker:
  no multi-worker policy sync, and the chain has no external anchor, so a
  host operator could rewrite it wholesale. Re-registering rotates: earlier
  tokens for the same machine are revoked. `POST /keygate/revoke` self-revokes.
- Guest agent auto-rotation on fork/wake hooks is written but NOT yet proven
  live (see RESULTS-2026-12-26.md); host-side binding is the enforced part.
- Secret rotation: worker reads secret at host-service start; rotating the
  store value needs a service restart (`virtax-install up`) today.

## Layout
- `src/keygate.py` — host-service gateway, pure stdlib (incl. minimal
  HTTP/2 gRPC WhoIs client), runs from stock `python:3.12-slim` via command
  override, no custom image/registry needed.
- `src/guest_agent.py` — guest service (Configure/Hook gRPC server, token
  rotation, machine-id regen). Written, live start unproven.
- `src/upstream_echo.py` — demo upstream proving real secret arrived
  without echoing it back.
- `scripts/demo_client.py` — run inside a machine.
- `tests/test_keygate.py`, `tests/test_durable.py` — local tests, all
  passing (register/allow/fork-reject/route-deny; restart persistence,
  rotation-revokes-old, self-revoke, audit chain + tamper detection).

## Demo (3 min, one server)
1. agent-1 env/files contain only `dmy_…`; grep for real key: absent.
2. Allowlisted call via 169.254.169.254 succeeds, upstream confirms real
   secret received, audit shows machine id. Direct egress fails
   (`--egress eth0=none`). Non-allowlisted route: 403, logged.
3. Capture point, fork agent-2: parent token rejected (bound to other
   machine), fork registers own token, call succeeds. Both audit identities
   side by side.
4. Revoke + rotation: `POST /keygate/revoke`, next call 403
   `token_revoked`; re-register rotates and the old token dies the same way.
   Restart the gateway: bindings reload from state file, live token still
   works; `--verify-audit` prints chain OK.

Measured on nested L3 cluster 2026-12-26: capture-to-point-ready
1.13/1.29/1.85 s; fork-create-to-exec 41/43/49 ms. See RESULTS file.
