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

## First principles: what this protects, and what it does not
Keygate protects key **material**, not key **use**. The real secret never
enters a machine, so forking, snapshotting, or leaking a machine's disk
cannot leak it. But a dummy token is still a bearer credential: whoever
presents a valid one *from the machine it is bound to* can use the
allowlisted routes, within the rate limit. Binding stops a token being
carried to another machine; it does not make the token harmless.

Trusted: the host operator, the worker's `WhoIs` answer, the upstream.
Untrusted: code inside machines, including forks. Two consequences are
explicit config, not fine print:
- **Registration is open by default**: any machine that can reach the
  gateway can register and use allowlisted routes (that is what makes
  forks just work in the demo). To restrict *use*, set
  `allowed_identities` in config or `KEYGATE_ALLOWED_IDENTITIES=mch_…,mch_…`;
  unlisted machines get `403 identity_not_allowed` on register, check,
  and forward. Incumbents (Vault leases, AWS IAM, 1Password service
  accounts, Cloudflare tokens, Doppler/Infisical project tokens) all
  scope *who may obtain material*; Keygate's equivalent scope is this
  list, and without it the scope is "the whole cluster".
- **Identity never silently downgrades**: with a worker socket
  configured, a `WhoIs` failure refuses register/forward with
  `503 identity_unverified` instead of quietly binding tokens to source
  addresses (a weaker claim than the fork story). Address fallback is
  opt-in (`allow_address_fallback` / `KEYGATE_ALLOW_ADDRESS_FALLBACK=1`);
  with no worker socket (local dev) address identity is explicit and
  `keygate doctor` flags it.
- **The allowlist judges routes, not strings**: paths are percent-decoded
  and dot-segments, `//`, backslashes, and absolute-form URLs are
  rejected before the prefix check, prefixes match on segment boundaries
  (`/v1` does not bless `/v1evil`), and query strings are forwarded but
  never written to the audit log.
- **Fail closed at startup**: empty `REAL_SECRET` refuses to start
  (exit 2), like half-configured TLS. A gateway forwarding empty Bearer
  tokens looks alive and protects nothing.

Assumptions the story still rests on: egress `none` (the gateway is the
only way out), fabric trust or TLS (below), and one upstream secret with
route/method allowlist as the whole authorization model — no per-machine
route scopes or spend caps yet.

## Quickstart (30 seconds, inside a machine)
Incumbents inject the real secret into your process (`doppler run -- app`,
`infisical run -- app`). Keygate keeps that shape and inverts the secret:
only a dummy token and the gateway URL enter the machine.

    keygate doctor                       # plain ✓/✗: gateway, identity, token
    keygate run -- python app.py         # KEYGATE_URL + KEYGATE_TOKEN set
    keygate run --as OPENAI_API_KEY --base-as OPENAI_BASE_URL -- python app.py
                                         # SDK env names, dummy value, no code change
    keygate check | whoami | register | revoke | env

`run` auto-registers when the saved token is missing, revoked, or bound to
another machine — a fork inherits the parent's token file, and instead of a
bare 403 the CLI notices via `GET /keygate/check` and gets the fork its own.
Every gateway error is structured: stable `code` for programs, plain
`error` + `hint` (the next step) for humans. CLI: `src/keygate_cli.py`,
stdlib only. Local proof: `tests/test_cli.py` (doctor, run injection,
fork-token auto-re-register, structured route deny, revoke); live-cluster
CLI run not yet proven.

TLS cert for the gateway (SAN must cover the link-local IP):
`openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 -subj /CN=keygate -addext subjectAltName=IP:169.254.169.254`

## Vs incumbents (honest)
| | Vault / Infisical / Doppler / AWS SM / 1Password / CF secrets | Keygate |
|---|---|---|
| Where the real secret lives | delivered to the workload (env/file/API) | never enters the machine; injected host-side per request |
| Fork/snapshot of the workload | copies whatever secret was delivered | copies a dummy bound to the parent id; presenting it fails |
| Onboarding | dashboard + login + setup/init, then `run --` | no account; `keygate run --` (host service pre-placed by operator) |
| Scope today | multi-secret, teams, rotation, sync, SDKs, HA | one upstream secret, allowlist+rate limit, one worker, explicit proxy |
Keygate is not a secrets manager replacement; it removes one constraint
those tools cannot: an agent machine you fork freely must never hold a
usable real key.

## Honest limits (read first)
- Explicit proxy, not transparent interception. Programs must use the
  gateway as base URL; hardcoded upstream hosts bypass the story (egress
  `none` makes the gateway the only way out, which is the intended setup).
- Plain HTTP by default inside the cluster fabric. HTTPS termination is
  opt-in and fail-closed: set `KEYGATE_TLS_CERT` + `KEYGATE_TLS_KEY`
  (or `--tls-cert=/--tls-key=`, port defaults to 443, TLS 1.2+); half a
  config refuses to start rather than fall back to plain HTTP. Guests pin
  the CA with `KEYGATE_URL=https://169.254.169.254` + `KEYGATE_CA=<ca.pem>`
  (guest agent and demo client; never unverified). The cert needs SAN
  `IP:169.254.169.254`. Proven locally 2026-12-26 (`tests/test_tls.py`:
  CA-verified whoami/register, plain HTTP and unverified TLS rejected);
  not yet proven live on the cluster, and CA distribution into machines
  plus transparent DNAT interception are still open.
- Bindings persist to a state file (`KEYGATE_STATE`, token hashes only,
  atomic write + fsync) and survive gateway restart where that path is on
  persistent storage; audit is a hash-chained JSONL (`--verify-audit`
  detects edits/deletes/reordering) with a forward-intent record before
  every upstream call, so a crash mid-forward is visible. Still one worker:
  no multi-worker policy sync, and the chain has no external anchor, so a
  host operator could rewrite it wholesale. Re-registering rotates: earlier
  tokens for the same machine are revoked. `POST /keygate/revoke` self-revokes.
- Guest agent auto-rotation on wake is proven live 2026-12-26 (token file
  changed across hibernate/wake, register in hash-chained audit). Root cause
  of the earlier failure: tonic Huffman-encodes HPACK header values, so a
  byte scan for "Hook" in `:path` never matches; the agent now rotates on
  any Guest call (before-capture included, which is safe: host-side binding
  still rejects a fork presenting the parent-bound token). Fork
  after-start-from-point rotation uses the same path, not yet re-proven
  live. Note: changing a guest service's command in cluster.toml does not
  update files already kept on the worker or in existing machines; ship a
  versioned service name (keygate-agent2) and assign it, then stop/start.
- Secret rotation: worker reads secret at host-service start; rotating the
  store value needs a service restart (`virtax-install up`) today.
- Authorization is coarse: one secret, one route allowlist for every
  machine, per-machine rate limit. Per-machine route scopes, spend caps,
  and token TTLs are not built; `allowed_identities` (above) is the only
  use-scope today, and it is unproven live on the cluster like the rest
  of this unit (`tests/test_first_principles.py` is local proof).

## Layout
- `src/keygate.py` — host-service gateway, pure stdlib (incl. minimal
  HTTP/2 gRPC WhoIs client), runs from stock `python:3.12-slim` via command
  override, no custom image/registry needed.
- `src/guest_agent.py` — guest service (Configure/Hook gRPC server, token
  rotation, machine-id regen). Written, live start unproven.
- `src/upstream_echo.py` — demo upstream proving real secret arrived
  without echoing it back.
- `scripts/demo_client.py` — run inside a machine.
- `tests/test_keygate.py`, `tests/test_durable.py`, `tests/test_tls.py`,
  `tests/test_guest_agent.py`, `tests/test_cli.py`,
  `tests/test_first_principles.py` — local tests, all passing
  (register/allow/fork-reject/route-deny; restart persistence,
  rotation-revokes-old, self-revoke, audit chain + tamper detection;
  fail-closed HTTPS; guest rotation; traversal/encoded-path rejection,
  query-free audit, segment-boundary prefixes, allowed-identities use
  policy, WhoIs fail-closed, empty-secret refusal).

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
