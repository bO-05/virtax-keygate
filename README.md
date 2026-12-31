# Keygate — dummy keys in, real keys never enter

HashiCorp Vault, Infisical, Doppler, AWS Secrets Manager and
1Password/Bitwarden all store your secrets safely, then hand the real
secret to the machine that asks for it. That breaks for forked agent
machines: copy the machine and you copy the real secret with it. Keygate
is different: the machine never holds the real key, a gateway outside
the machine checks who is asking and injects the real key only into
allowed calls, and a fork gets a new dummy instead of a copy of the key.

## Who this unblocks, and how to check it in 30 seconds
The blocked person: someone running AI agents in machines they fork,
snapshot, and hand to code they do not trust, on a virtax cluster they
run themselves. Their hard constraint is simple: any real API key put
inside such a machine can be copied by the agent, the fork, or the
snapshot, and rotating it breaks every other machine using it. The
vendor versions of this trick (Claude Code / Codex network secrets,
boxd's dummy swap) only exist inside those vendors' clouds, so on your
own cluster the choice today is "real key in the forkable machine" or
"no paid API for the agent". Keygate makes the third option possible:
fork freely, every fork gets its own dummy bound to its own machine id,
the real key stays outside, and every use is policy-checked and
audit-logged per machine. It does not make key *use* safe — a dummy
inside its own machine can still spend on allowlisted routes within the
bounds below — and it is not a secrets-manager replacement.
Check it yourself, no trust needed: (1) inside a machine, grep for your
real key — absent, only a `dmy_…` dummy; (2) fork the machine and
present the copied dummy — `403 token_bound_to_other_machine`, then the
fork registers its own and the same call returns 200; (3) call a route
outside the allowlist — 403, and the audit log shows who asked and why
it was denied. All three were exercised live on a native virtax cluster
2026-12-26 (proof index below).

Secrets-proxy host service for virtax (built for boxd-sh/virtax#1432;
its federation half is not built yet). Machines
hold only dummy tokens (`dmy_…`). A host service at `169.254.169.254`
identifies the caller via the worker `WhoIs` call, checks the dummy token is
bound host-side to that exact machine id, checks route/method allowlist and
rate limit, then forwards with the real secret injected from a virtax
write-only secret store. Every decision is audit-logged without secret values.

Your existing SDK code keeps working with only a base-URL swap: the dummy
may arrive the way your SDK already sends a key — `Authorization: Bearer`
(OpenAI, and Anthropic since its 2026-10-21 SDKs), `x-api-key` (legacy Anthropic), `api-key` (Azure-style) or `x-goog-api-key` (Gemini) —
and the real secret is injected back in that same style. The SDK's own
headers (`anthropic-version`, `Idempotency-Key`, `OpenAI-Organization`, …)
are forwarded, and upstream response headers (`Content-Type`,
`x-request-id`, `Retry-After` on a 429) come back, so SDK typing and
retry loops behave. Credential headers, cookies and hop-by-hop headers
never pass in either direction, and an upstream response that contains
the real secret — exact, base64, hex, or URL-encoded — is blocked
(502 `secret_in_response`), never delivered; a secret split, compressed, or otherwise transformed by upstream framing is not caught (labelled limit).
Streaming answers stream: an upstream `text/event-stream` response passes through chunk by chunk (chunked encoding, first token before the upstream finishes), the secret scan running on the unreleased buffer behind a prefix holdback so a secret split across stream chunks is caught before any of its bytes are delivered; a secret or cap breach mid-stream aborts the stream (headers already sent, no error status possible) and is audit-logged, completed streams audit `streamed: true` with byte/chunk counts. Local proof: `tests/test_streaming.py`; SSE pass-through proven live in a machine 2026-12-27 (first token 0.02s into a 0.62s stream, chunked, real secret received upstream and never returned).
Many APIs, one dummy: incumbents hold many secrets, and an agent
machine usually needs several APIs at once. The operator names each
upstream in config (`upstreams`: name, URL, `secret_env` naming the env
var the secret store fills, its own route allowlist; or the same JSON in
`KEYGATE_UPSTREAMS`), and the machine picks by base-URL path —
`OPENAI_BASE_URL=http://169.254.169.254/openai/v1` (`/v1`: SDK appends `/chat/completions`),
`ANTHROPIC_BASE_URL=http://169.254.169.254/anthropic`, same dummy for
both (`keygate run --upstream openai --as OPENAI_API_KEY
--base-as OPENAI_BASE_URL=/v1 -- app`). The gateway strips the name, judges
that upstream's allowlist only, and injects only that upstream's secret. Mark one `"default": true` and bare paths (`/v1/...`) keep routing to it, so adding a second upstream breaks no existing base URL (named wins; two defaults refuse to start).
Without one, an unknown name is a structured 403 `unknown_upstream` listing the
choices, `keygate doctor` names the upstreams, and an upstream echoing
*another* upstream's secret back is blocked like its own. Secret values
never sit in the config file, and a missing/empty `secret_env`, a
duplicate name, or an empty `upstreams` list refuses to start. An
unknown config or upstream key also refuses to start, naming the typo
and the likely key — a misspelled `"default"` or budget key must never
silently leave a guard off. An upstream secret that is the operator
token itself also refuses to start (and a rotation onto it is refused):
the kill switch must never be injected to a provider because
`secret_env` pointed at the wrong store entry. Local
proof: `tests/test_multi_upstream.py` (two upstreams, per-upstream
allowlist, cross-secret echo blocked, legacy single-secret unchanged).
Proven live 2026-12-26 on the native cluster: two named upstreams
(`demo-a`/`demo-b`, second secret in the same write-only store, second
echo upstream), one dummy in native-ttfs — `doctor` listed both
upstreams, `/demo-a/v1/charges` and `/demo-b/v1/messages` each returned
200 with only their own secret received upstream, a route outside
demo-b's allowlist and a nameless `/v1/charges` both 403'd
(`route_not_allowlisted` / `unknown_upstream`), audit chain OK with
per-upstream allow counts; legacy single-secret config then restored
and re-proven (doctor all-good, `/v1/charges` 200) for the demo path.
Proven live 2026-12-26 inside
native-ttfs on the native cluster: all three auth styles returned 200
with `real_secret_received=true`, `secret_value_returned=false` and the
matching `auth_style` upstream, `anthropic-version` seen upstream;
`keygate doctor --wait` all-good before and after the gateway upgrade.

Fork safety by construction: a fork inherits the parent's dummy token file,
but presenting it fails — the token is bound to the parent machine id and
`WhoIs` reports the fork's new id. The fork registers its own token. This
closes the guest-hook race window even before any hook runs.

## Three things to hold in your head
1. **Dummy in the machine** (`dmy_…`) — bound to this exact machine id.
2. **Gateway on the host** (`169.254.169.254`) — swaps dummy → real
   secret host-side, allowlisted routes only, audit-logged.
3. **Forks/wakes re-register** — a copied dummy fails; the fork gets
   its own. Nothing else to learn to use it; everything below the
   quickstart is operator/security detail, read only when you need it.
Machine user: 2 commands (`doctor`, `run`). Operator: host+guest
service in cluster.toml, allowlist, egress `none` — see Layout/Demo.

The whole idea in one picture (text version right below it, for
screen readers and plain terminals):

```mermaid
flowchart TD
    A["Agent machine<br/>holds only a dummy: dmy_..."] -->|"allowed call + dummy"| G
    F["Fork of the machine<br/>copied dummy"] -->|"copied dummy"| G
    G{"Gateway outside the machine<br/>WhoIs: who is asking?<br/>route allowlisted?"}
    G -->|"yes: inject real key, forward"| U["Real API<br/>sees the real key"]
    G -->|"no: 403 + plain reason"| D["Denied<br/>audit log says who and why"]
    F -.->|"registers its own dummy"| A
```

In words: the machine sends its dummy with each call. The gateway,
outside the machine, asks the worker who is really calling, checks
the dummy belongs to that exact machine and the route is allowed,
and only then injects the real key and forwards. A fork presenting
the copied dummy is denied, registers its own dummy, and works.
Every allow and deny lands in the audit log with who and why.

## Quickstart (30 seconds, inside a machine)
Incumbents inject the real secret into your process (`doppler run -- app`,
`infisical run -- app`). Keygate keeps that shape and inverts the secret:
only a dummy token and the gateway URL enter the machine.

    keygate doctor --wait     # ✓/✗ checks (--wait rides the boot race;
                              # --verbose expands the one-line limits)
    keygate run -- python app.py
    keygate run --as OPENAI_API_KEY --base-as OPENAI_BASE_URL=/v1 -- python app.py
                              # SDK env names, dummy value, no code change
                              # (=/v1: OpenAI SDK appends /chat/completions)
    # rarely: check | whoami | register | revoke | env
    # no guest service? sh scripts/install.sh  (~/.local/bin, no pip)

`run` auto-registers when the saved token is missing, revoked, or bound to
another machine — a fork inherits the parent's token file, and instead of a
bare 403 the CLI notices via `GET /keygate/check` and gets the fork its own.
Every gateway error is structured: stable `code` for programs, plain
`error` + `hint` (the next step) for humans; a typo'd command suggests the
nearest real one and a missing `run` target is a plain 127, not a traceback.
CLI: `src/keygate_cli.py`, stdlib only, installed by `scripts/install.sh`.
Readable anywhere: status is never symbol-only for readers who cannot see symbols — `KEYGATE_PLAIN=1` (or an ascii/`LANG=C` terminal, which used to crash `--help`) prints `OK:`/`FAIL:` words, human lines wrap to the terminal width so a phone-width session stays readable without splitting URLs or ids (`KEYGATE_WIDTH=N` forces a width; piped output stays unwrapped for scripts), and `env` machine output is never wrapped or reworded. No color is used anywhere, so nothing is lost in monochrome. Local proof: `tests/test_accessibility.py` (ascii help/doctor, plain words, 40-column doctor, env intact); proven live 2026-12-26 in a real machine on guest service `keygate-agent9` (`KEYGATE_PLAIN=1 KEYGATE_WIDTH=40 keygate doctor` all OK at phone width, ascii `--help` no crash). Note: assigning a new guest service to a hibernated machine then waking resumes the old CLI files; stop/start installs the new one.
Proven live 2026-12-26 inside a native virtax machine: `doctor` all-good
(WhoIs identity, bounds stated, token valid), `check`, and
`run --as OPENAI_API_KEY --base-as OPENAI_BASE_URL -- <app>` reaching the
upstream with the real secret injected host-side and never returned. The
machine image ships no `python3`, and none is needed: the guest service
embeds agent + CLI (`python3 scripts/make_guest_service.py --name
keygate-agentN` prints the cluster.toml snippet; ship a new versioned name
per upgrade, kept service files do not update in place; the current live
guest service is `keygate-agent13`, older names below are history), writes them inside
the machine on start, and installs a `/usr/local/bin/keygate` wrapper using
the service's own Python — proven live 2026-12-26: fresh start of native-1
with `keygate-agent3`, `which keygate` on PATH with no hand-placement,
`doctor`/`check`/`run` all rc 0, `command -v python3` empty.
`keygate-agent4` (current CLI: `doctor --wait`, one-line limits,
`--verbose` expands) proven live 2026-12-26 on native-ttfs after a
fresh stop/start: `--help` leads with the 3-thing model + 2 everyday
commands, `doctor --wait` all-good in 5 lines, `run --as/--base-as`
reached the upstream, real secret received, never returned. Local proof:
`tests/test_cli.py` (doctor, run injection, fork-token auto-re-register,
structured route deny, revoke, install script, typo/missing-command) and
`tests/test_guest_agent.py` (wrapper install/idempotence, snippet embeds
agent+CLI byte-exact).

Measured time-to-first-success, live 2026-12-26, fresh machine from a
fresh `ubuntu:24.04` disk (no python3, no account, no login, nothing
typed inside the machine): disk ready 0.7s, machine created 0.7s,
`keygate doctor` all-good at 4.9s, first allowlisted call
(`run --as OPENAI_API_KEY --base-as OPENAI_BASE_URL -- <app>`,
real secret injected host-side, never returned) at 6.2s. The only
rough edge was polling doctor while the guest agent registered;
`doctor --wait` now absorbs that. Incumbent onboarding (Doppler /
Infisical / Vault) starts with account + login + project setup before
the first `run --`; Keygate's operator-side setup is the host+guest
service in cluster.toml, and the machine user does nothing.
Operator gotcha, learned live: `vx machine create <disk> --service
keygate-agent3 --net eth0=<net>:10.64.0.4 --egress eth0=none
--command /bin/sleep -- infinity` — without the positional arg the
image's own `/bin/bash` is appended (`sleep infinity /bin/bash` dies
instantly and the machine stops).

TLS cert for the gateway (SAN must cover the link-local IP):
`openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 -subj /CN=keygate -addext subjectAltName=IP:169.254.169.254`

## Operator: fresh cluster, start to first call
You run the virtax host; machines never see the real key. In order —
this is the sequence proven live on a fresh host 2026-12-28 (below),
including the traps a brand-new host actually has:

0. Get the virtax tools first — a fresh host has neither. On Linux/macOS:
   `curl -fsSL https://storage.googleapis.com/virtax-releases/install-virtax-install.sh | sh`
   and `curl -fsSL https://storage.googleapis.com/virtax-releases/install-vx.sh | sh`.
1. Render the cluster file (gateway + guest service embedded, secret
   references only, no values; registration deny-all and money caps are
   flags on this same command), then rehearse it before any host sees
   it (boots the exact embedded gateway locally, proves deny-all →
   enroll → register → allowed 200 → off-list 403 → revoke):

       python3 scripts/fresh_cluster.py --ssh op@myhost --at 10.0.0.5 \
           --upstream https://api.example.com --allow GET:/v1/ \
           --cost-per-call-usd 0.01 --budget-per-machine-usd 0.03 \
           --budget-total-usd 0.10 --out cluster.toml
       python3 scripts/fresh_boot_rehearsal.py --cluster cluster.toml

2. Bring the cluster up: `virtax-install up cluster.toml`. Then create
   the write-only secret store and put `REAL_SECRET` (your real API
   key) and `KEYGATE_OPERATOR_TOKEN` (16+ chars, yours alone) in it —
   the secret store exists only after the first `up`, because it is a
   cluster resource; there is nowhere to put secrets before that.
   Re-render with `--secret-store sto_...` and `virtax-install up`
   again. Until the store is wired the gateway refuses to start —
   fail-closed, never forwards an empty key.
3. Create a machine network — the render creates no network, and a
   subnet outside the cluster's machine address range is rejected, so
   pick a range inside it. Then make a machine on that network with
   the rendered guest service and no egress
   (`--service keygate-agent1 --egress eth0=none`). Forking through
   the SDK needs the network device named explicitly on the fork.
4. Enroll that machine, then use it. Registration is deny-all by
   default: inside the machine `keygate register` is refused
   `identity_not_allowed` and `keygate whoami` shows its `mch_...`
   identity with `allowed: false`; from the host run
   `KEYGATE_OPERATOR_TOKEN=<operator token> python3 scripts/operator_revoke.py allow <identity>`
   (same for every fork, no restart), then inside the machine plain
   `keygate doctor` (all good) and `keygate run -- <app>` reach the
   real API with only a dummy inside. On the fresh host
   `keygate doctor --wait` hung for minutes while plain `doctor`
   answered instantly: `--wait` treated permanent problems (not
   enrolled, revoked, a fork's parent-bound dummy) as a boot race
   and waited out its whole budget. Fixed in the CLI (permanent
   problems fail fast with the enroll/register step; each call is
   capped by the remaining wait budget), test-pinned; the fix rides
   the next guest-service deploy, so until your guest service
   carries it, plain `doctor` and retry is the safe path.

Honest label: proven live on a fresh host 2026-12-28 — isolated
Frankfurt host (kernel 6.18.0-boxd6), public clone, render rc0,
rehearsal rc0, first `up` 47s, store + re-render + second `up` 16s,
parent register 403 `identity_not_allowed` → enroll → doctor all
good → first call 200 (`real_secret_received=true`,
`secret_value_returned=false`) → off-list 403; fork enrolled,
parent dummy 403 `token_bound_to_other_machine`, fork's own dummy
200; operator revoke → call and register 403 `identity_revoked`;
dollar cap $0.01/call, $0.03/machine → 429 `budget_exceeded` before
the upstream. Host destroyed after, demo cluster untouched. Limits:
the upstream was our echo server, not a real provider, and we were
the operator — no external user has installed this yet. Detail and
upgrade/rollback: Operate section below.

Adoption docs: PROVIDER-RECIPES.md (OpenAI/Groq/OpenRouter/Anthropic/Mistral/Gemini/Azure-style
setups; Mistral proven live against the real provider 2026-12-29,
the rest render-checked only),
SECURITY.md (private reporting, operator duties), and
RELEASE-CHECKLIST.md (what still blocks a stranger install).
License: MIT (LICENSE), approved by the owner 2026-12-29.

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
- **Registration: deny-all on a fresh install, open only if chosen.**
  A fresh `scripts/fresh_cluster.py` render writes
  `allowed_identities = []`: no machine can register or spend until the
  operator enrolls it live from the host
  (`operator_revoke.py allow <identity>`, same for every fork, no
  restart, persists across restarts; `unallow` removes it). Pre-list
  with `--allowed-identity mch_...`, or choose the old behaviour
  explicitly with `--open-registration`. A gateway config with no
  `allowed_identities` at all (the demo cluster) is open-but-bounded:
  any machine that can reach the gateway can register and use
  allowlisted routes — within three caps, because a dummy
  is a bearer credential and per-machine rate alone cannot bound spend
  when forks mint identities for free. Dummy tokens expire
  (`token_ttl_seconds` / `KEYGATE_TOKEN_TTL_SECONDS`, default 24h, like a
  Vault lease; `keygate run` and the wake hook re-register automatically,
  expired tokens get `403 token_expired`), distinct identities are capped
  (`max_identities` / `KEYGATE_MAX_IDENTITIES`, default 256; known
  machines rotating are never locked out), and total use is capped
  gateway-wide (`global_rate_limit_per_min` /
  `KEYGATE_GLOBAL_RATE_LIMIT_PER_MIN`, default 600/min — precisely
  10× the per-machine limit, floored at 600). Setting any cap
  to 0 makes it explicitly unbounded and `keygate doctor`/whoami says so.
  Proven locally 2026-12-26 (`tests/test_bounded_registration.py`); the
  bounds themselves are stated live by `whoami`/`doctor` on the native
  cluster (ttl/max/global shown 2026-12-26), and an actual expiry
  denial was forced live 2026-12-27: `KEYGATE_TOKEN_TTL_SECONDS=5`,
  fresh dummy `/v1/charges` 200, same dummy 7s later
  `403 token_expired`, 24h default restored and charges 200 again.
  The aggregate cap was forced live the same day:
  `KEYGATE_GLOBAL_RATE_LIMIT_PER_MIN=2`, `/v1/charges` 200, 200, then
  `429 global_rate_limit` ("gateway-wide rate limit across all
  machines"), variable removed, doctor all-good and charges 200 again.
  The identity-capacity denial was forced live the same day:
  `KEYGATE_MAX_IDENTITIES=1`, an existing machine whose binding had
  expired tried to register and got `403 identity_capacity`
  ("gateway identity capacity reached; new machines cannot
  register"), variable removed, the same machine registered fine and
  the demo machine's doctor + charges answered 200 again. Known
  machines rotating are never locked out by the cap.
  To restrict *use*, set
  `allowed_identities` in config or `KEYGATE_ALLOWED_IDENTITIES=mch_…,mch_…`,
  then enroll each new machine/fork live with
  `operator_revoke.py allow <identity>` (host only; a machine dummy
  cannot enroll anyone, and enrolling in open mode is refused
  `409 registration_open` rather than pretending);
  unlisted machines get `403 identity_not_allowed` on register, check,
  and forward, with the exact enroll command in the hint. Absent means
  open (stated in whoami/doctor/startup); an
  empty config list `[]` is deny-all until enrolled (the fresh-install
  default), and
  `KEYGATE_ALLOWED_IDENTITIES` set but naming nobody refuses to start
  (exit 2) instead of silently opening registration. Incumbents (Vault leases, AWS IAM, 1Password service
  accounts, Cloudflare tokens, Doppler/Infisical project tokens) all
  scope *who may obtain material*; Keygate's equivalent scope is this
  list, and without it the scope is "the whole cluster".
- **Dollar caps**: rate limits bound calls per minute, not money — a
  fork minting identities could still burn the real key's budget all
  day. The operator can price each forwarded call
  (`cost_per_call_usd` / `KEYGATE_COST_PER_CALL_USD`) and cap spend per
  machine (`budget_usd_per_machine` / `KEYGATE_BUDGET_USD_PER_MACHINE`)
  and across the whole gateway (`budget_usd_total` /
  `KEYGATE_BUDGET_USD_TOTAL`), the budget forks cannot multiply. The
  charge is reserved before forwarding (the upstream may bill even if
  its reply is lost), denied routes never charge, and spend is persisted
  so a restart, redeploy, or fresh fork identity cannot reset it;
  `whoami`/`keygate doctor --verbose` state spent vs budget, and the
  operator page shows the denial in plain words. It is a flat operator
  estimate per call, not metered upstream billing — honest bound, not
  an invoice. A budget with no cost per call refuses to start, because
  it could never trip. The only way spend returns to zero is the
  operator, host-side: `scripts/operator_revoke.py reset-spend
  mch_...` (one machine) or `reset-spend all`, or the Reset spend
  button on the operator page — a machine dummy cannot reset its own
  budget, and every reset is audited with the cleared amount. Set
  `budget_window_seconds` / `KEYGATE_BUDGET_WINDOW_SECONDS` (say
  86400) and it is "$1 a day", not "$1 forever": spend clears itself
  when the window rolls, the roll is audited, the anchor persists so
  a restart cannot shift it, and a budget denial carries
  `retry_after_seconds` saying when budget returns. No window means
  operator-only reset, stated in `whoami`. Proven live 2026-12-27:
  $0.01/call, $1/machine, $5 total, 86400s window on the demo cluster,
  cap-exhaustion denial forced in a real machine (429
  `budget_exceeded` at $1.00/machine; rate-limited calls never charge),
  and operator reset-spend restored 200 (`tests/test_dollar_caps.py`).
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
  never written to the audit log. Encodings another decoder might read
  differently are refused rather than forwarded mangled: invalid or
  overlong UTF-8 (`%c0%ae`), dot segments hidden under extra encoding
  layers (`%252e%252e`), and semicolon dot segments (`..;`).
- **Fail closed at startup**: empty `REAL_SECRET` refuses to start
  (exit 2), like half-configured TLS. A gateway forwarding empty Bearer
  tokens looks alive and protects nothing.

- **Per-machine route scopes + size bounds**: the global allowlist says
  what the *secret* may do; `identity_scopes` in config (or
  `KEYGATE_IDENTITY_SCOPES` JSON) says what *this machine* may ask it to
  do, as an intersection — a scoped machine gets only routes passing
  both (`403 route_out_of_scope`), an empty scope gets none, and no
  scope entry keeps the global allowlist. That is the Vault-policy /
  IAM per-principal shape, applied to use instead of material. Request
  bodies are capped (`max_request_bytes` / `KEYGATE_MAX_REQUEST_BYTES`,
  default 1 MiB, `413 request_too_large`, refused at the HTTP layer
  before the body is read) and upstream responses too
  (`max_response_bytes` / `KEYGATE_MAX_RESPONSE_BYTES`, default 10 MiB,
  `502 response_too_large`, never silently truncated). Proven locally
  (`tests/test_scopes_and_size.py`) and live 2026-12-26: scope-deny
  forwarding and oversize 413 on the native cluster (see Honest limits).

Assumptions the story still rests on: egress `none` (the gateway is the
only way out), fabric trust or TLS (below), and the named upstreams'
secrets with per-upstream route/method allowlists, per-machine scopes
(a scope entry may name an `upstream`; un-named applies to all), and the bounds above as the
whole authorization model — the caps bound count, lifetime, identity
number, routes, and bytes, not upstream dollars per request (a small
request can still be an expensive one).

## Vs incumbents (honest)
| | Vault / Infisical / Doppler / AWS SM / 1Password / CF secrets | Keygate |
|---|---|---|
| Where the real secret lives | delivered to the workload (env/file/API) | never enters the machine; injected host-side per request |
| Fork/snapshot of the workload | copies whatever secret was delivered | copies a dummy bound to the parent id; presenting it fails |
| Onboarding | dashboard + login + setup/init, then `run --` | no account; `keygate run --` (host service pre-placed by operator) |
| Scope today | multi-secret, teams, rotation, sync, SDKs, HA | multi-secret/multi-upstream (one dummy, per-upstream allowlist, proven live), allowlist+rate limit, one worker, explicit proxy; no teams/HA yet |
| Audit | Vault audit devices / cloud audit trails (who obtained material) | hash-chained JSONL of every use decision + `--audit-report` who/what/denied-why summary, filterable by the `request_id` in any error |
Keygate is not a secrets manager replacement; on a cluster you run
yourself it removes the constraint the material-delivering tools leave
you with: an agent machine you fork freely must never hold a usable
real key. (Vendor-cloud dummy swaps remove it too, inside their cloud;
see the novelty section.)

## What it costs to run
No account, no per-seat or per-secret meter, no vendor bill: Keygate is
one stdlib-only Python file (`src/keygate.py`, ~65 KB, zero dependencies)
running as a host service on the virtax host you already run, plus a guest
service in each machine. The incumbents above price by seats, secrets, or
requests in their cloud (check their current pricing; not quoted here
because it changes) — Keygate's structural difference is that adding a
machine or a fork adds no licence line, only the host capacity the
machine itself uses. Measured locally 2026-12-26 (Python 3.12, this
repo): gateway idle RSS ~24 MB, ~0.5 ms CPU per `whoami`, ~3.3 ms CPU per
forwarded call including two fsynced audit records, audit growth ~712
bytes per forwarded call (~7 MB/day at 10,000 calls/day). That last
number is why audit disk is bounded like everything else: the audit file
rotates at `max_audit_bytes` / `KEYGATE_MAX_AUDIT_BYTES` (default 16 MiB)
keeping `max_audit_files` / `KEYGATE_MAX_AUDIT_FILES` archives (default
4, so ~80 MiB worst case; 0 bytes = explicitly unbounded, stated in
whoami/startup). Rotation opens the new file with an `audit_rotated`
marker whose `prev` is the archived file's tail hash, so `--verify-audit`
checks each file and the chain continues across rotation; pruned
archives are gone, so retention is an operator choice, not an accident
(`tests/test_cost.py`; forced live 2026-12-26 with a 2,000-byte cap:
whoami `audit_records` fell 379 to 3 across rotation, zero write
failures, then the 16 MiB default was restored). Honest costs that remain: operator time
(first cluster.toml renders in one command, below; creating the
secret store and the first machine are still operator steps),
one worker with no HA (gateway down = allowlisted calls down), and the
upstream API spend itself, which the caps bound by count/routes/bytes
and, when the operator prices calls, by dollars (below). A malformed allowlist entry now refuses to start (exit 2)
instead of dropping connections at request time — operator minutes are a
cost too.

## What's actually new here (and what isn't)
Dummy-plus-proxy is **not** new, and this README does not claim it is.
boxd itself swaps a `bxds_` dummy for the real key on the way out;
Claude Code / Codex "network secrets", Docker Sandboxes, E2B, Vercel
Sandbox and Sprites all inject at an egress proxy for allowed hosts;
Infisical Agent Vault brokers credentials with method/path rules. If a
judge knows those, "the machine never holds the key" alone earns
nothing. What is new here is the combination, on infrastructure you
run yourself:

- **Fork-aware identity, checked by the hypervisor, not the guest.**
  Managed network-secrets match a destination host and trust the
  session; Agent Vault trusts a session token the agent holds. Keygate
  asks the virtax worker `WhoIs` who is calling on *every* request and
  binds each dummy to that exact machine id host-side, so a fork that
  copies the parent's dummy file is rejected
  (`token_bound_to_other_machine`) even before any guest hook runs, and
  wake/fork hooks rotate it. Copying the machine copies no usable
  credential — proven live 2026-12-26 (fork + wake + concurrent
  rotation; `tests/test_fork_wake.py`).
- **Self-hosted on your own virtax cluster, answering its own open
  request.** Claude/Codex network secrets exist only inside their
  vendors' clouds (Anthropic's are unavailable on self-hosted
  environments); boxd's swap is boxd-cloud only. Keygate is a host +
  guest service in your `cluster.toml` — the shape boxd-sh/virtax#1432
  asks for — with secrets in virtax's write-only store, no vendor
  account, and egress `none` making the gateway the only way out.
- **Policy on use, not just destination.** Host-allowlist proxies let a
  hijacked agent spend the key anywhere on the listed host. Keygate
  judges method + route per upstream, per-machine scopes intersected
  with the global allowlist, token TTL / identity cap / aggregate rate
  / size bounds, and blocks an upstream response that echoes any real
  secret back (`secret_in_response`) — each proven live 2026-12-26,
  see the proof index below.
- **One dummy, many APIs, SDK unchanged.** Named upstreams picked by
  base-URL path, dummy accepted and real secret injected in the SDK's
  own auth style (Bearer / `x-api-key` / `api-key` /
  `x-goog-api-key`), structured
  code+hint+request_id errors, hash-chained audit of every decision.

Where the incumbents still win, plainly: transparent interception
(boxd/Agent Vault need no base-URL change; Keygate is an explicit
proxy), teams/RBAC, HA/multi-worker, a live dashboard
(Keygate has a localhost operator page with revoke buttons, below, not a hosted multi-user UI), and federation (STS-style short-lived upstream credentials, the other half
of #1432) are not built yet. The claim is narrow on purpose: on a
virtax cluster you operate, a forked agent machine cannot inherit a
usable credential, and every use of the real key is policy-checked
and auditable host-side.

## Latency: measured, not claimed

Identity is checked on every call (WhoIs over the worker's unix socket),
so the gateway leg has to stay cheap or it taxes every request the
machine makes. Measured inside a live machine on the native cluster
2026-12-26 (`scripts/bench_latency.py --n 20`, client-side p50/p95):

| call | before | after |
|---|---|---|
| `whoami` (identity only) | 303.1 / 304.4 ms | 1.3 / 1.9 ms |
| `check` (identity + token) | 302.8 / 303.2 ms | 1.1 / 1.3 ms |
| forward allowlisted `GET /v1/charges` | ~303 ms + upstream | 2.5 / 3.5 ms |

The "before" was one bug: the WhoIs client waited out a 300 ms
trailers-grace timeout on a connection the gRPC server rightly keeps
open, on every request. It now stops when a complete DATA frame carries
the machine id (or END_STREAM ends an error reply), the gateway speaks
HTTP/1.1 keep-alive, and every response carries
`X-Keygate-Elapsed-Ms` so the gateway leg is measurable from any client.
That is the honest comparison against fetch-before-use incumbents: a
cloud secret fetch or token exchange pays a WAN round trip before the
real call starts; Keygate's identity check never leaves the host.
Upstream connection reuse is not implemented yet — each forward opens a
fresh upstream connection, which is the next latency item if a real
(HTTPS, WAN) upstream makes it matter.

## When it says no: the error contract

Every gateway refusal is JSON with four fields — a stable `code` for
programs, a plain `error`, a `hint` naming the next step (and who owns it:
you or the operator), and a `request_id` the operator can grep in the
hash-chained audit. The CLI prints all of it; it never drops the hint.
Rate limits add `retry_after_seconds` plus a matching `Retry-After`
header, so a client knows exactly when to come back instead of guessing.
The common ones:

| code | what happened | recovery |
|---|---|---|
| `unknown_token` / `token_revoked` / `token_expired` | dummy missing, rotated, or past TTL | `keygate register` (`keygate run` does it automatically) |
| `token_bound_to_other_machine` | fork guard: dummy belongs to the parent | register this machine's own token |
| `route_not_allowlisted` / `route_out_of_scope` | route outside allowlist / this machine's scope | use an allowlisted route, or operator widens it |
| `identity_not_allowed` / `identity_unverified` | machine not on operator allowlist / WhoIs down | operator adds the identity / fixes the worker socket; re-registering cannot fix these and the CLI says so |
| `identity_revoked` | operator revoked this machine (kill switch) | operator unrevokes it; re-registering cannot fix this and the CLI says so |
| `rate_limit` / `global_rate_limit` | per-machine / gateway-wide cap | retry after `retry_after_seconds` |
| `budget_exceeded` / `budget_exceeded_total` | this machine / the whole gateway spent its dollar budget; the call never left the gateway | operator raises the budget or resets spend host-side, or wait for the budget window (`retry_after_seconds`); re-registering or forking cannot |
| `request_too_large` / `response_too_large` | size bounds | shrink/narrow, or operator raises the cap |
| `upstream_unreachable` | token and route were fine, upstream down | operator checks the upstream |
| `upstream_timeout` | upstream did not answer within `upstream_timeout_seconds` / `KEYGATE_UPSTREAM_TIMEOUT_SECONDS` (default 60s); the call may still have acted upstream | check before retrying a charge; operator raises the timeout if the upstream is legitimately slow |
| `invalid_path` / `method_not_allowed` / `unknown_keygate_route` | malformed path, wrong method, no such route | hint names the accepted shape; `keygate doctor` checks the setup |

GET/POST/PUT/PATCH/DELETE are proxied when allowlisted; anything else is
a structured `405 method_not_supported`, never a bare HTML error page.
The `request_id` also rides in the `X-Keygate-Request-Id` header on every
refusal — including HEAD (no body by HTTP rules) and the early
400/413 refusals — so it is quotable even when there is no body to read.
Proven live on the native cluster 2026-12-26: unknown/revoked token,
route and PUT deny, HEAD 405, wrong-method and unknown-route under
`/keygate/`, and a real 429 whose `retry_after_seconds` matched the
`Retry-After` header (`tests/test_errors.py` covers the same contract).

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
  `IP:169.254.169.254`. Proven live on the native cluster 2026-12-26:
  gateway on :443 only, in-machine `doctor`/`run` with
  `KEYGATE_URL=https://169.254.169.254` + `KEYGATE_CA` reached the
  upstream with the real secret injected, plain HTTP was refused and
  unverified TLS failed certificate verification. Live finding from
  that proof: a TLS-on gateway silently breaks wake rotation unless
  the guest service carries the CA — ship it embedded:
  `scripts/make_guest_service.py --name keygate-agentN --ca ca.pem`
  puts `ca.pem` beside agent+CLI and both default to verified HTTPS
  with no in-machine env. Proven live 2026-12-28 (CA-embedded guest
  service on a sacrificial machine, demo machine untouched): fresh
  start registered over verified HTTPS, `doctor`/`check` all-good,
  token rotated across hibernate/wake under TLS, plain HTTP refused,
  host pre-flight `--ca` GO over verified HTTPS. Live finding from
  that proof: `keygate run` gave the app an https base URL without CA
  trust, so the app died `CERTIFICATE_VERIFY_FAILED` while doctor
  passed; `run`/`env` now inject `KEYGATE_CA` + `SSL_CERT_FILE` /
  `REQUESTS_CA_BUNDLE` / `NODE_EXTRA_CA_CERTS` (never clobbering an
  operator bundle; `tests/test_tls.py`). Fixed-CLI app call proven
  live 2026-12-28: a brand-new machine born with the CA-embedded
  guest service, `doctor` all-good, `keygate run` app call answered
  200 real_secret_received=true secret_value_returned=false over
  verified HTTPS, plain HTTP refused; sacrificial machine+disk
  removed, plain restore + demo-machine proof after. Transparent
  DNAT interception is
  still open.
- Bindings persist to a state file (`KEYGATE_STATE`, token hashes only,
  atomic 0600 write + file and directory fsync) and survive gateway
  restart where that path is on persistent storage. Restart recovery is
  loud, never silent: a corrupt state file is quarantined beside the
  original (`state_status=quarantined:…` in the startup banner, `whoami`,
  and a `gateway_start` audit event) and old tokens fail closed as
  unknown; malformed entries are dropped and counted. Audit is a
  hash-chained JSONL (`--verify-audit` detects edits/deletes/reordering
  and lists unresolved `forward_intent` req ids — a crash mid-forward,
  upstream may or may not have acted) with an intent record before every
  upstream call. A crash mid-audit-append leaves a torn tail that the
  next start truncates and resumes from the last complete record; a
  complete record that does not chain (tamper/deletion) makes the
  gateway refuse to start rather than append onto a broken chain, and
  an audit write failure never advances the chain head, so it cannot
  leave a permanent gap. Overlapping old+new instances during a
  redeploy adopt each other's tail and keep one chain. Rate-limit
  windows are in-memory and reset on restart (bindings, revocations,
  TTLs, and the audit chain do not). Proven live 2026-12-26 on the
  native cluster: gateway redeployed and restarted via
  `virtax-install up`, `gateway_start` audit event reported
  `bindings_loaded=55` with `state_status=loaded`, `whoami` in a real
  machine reported the same, `--verify-audit` printed chain OK
  (305 records), and doctor + an allowlisted call succeeded after the
  restart (the pre-restart dummy itself was then revoked by the wake
  rotation, as designed). Still one worker:
  no multi-worker policy sync; a host operator rewriting the chain
  wholesale is caught only against an external anchor (below), so the
  anchor copy has to actually leave the host. Re-registering rotates: earlier
  tokens for the same machine are revoked. `POST /keygate/revoke` self-revokes.
- Audit observability: `python3 src/keygate.py --audit-report <audit.jsonl>`
  answers who/what/when/denied-why in one screen — chain verdict first
  (a broken chain labels the counts untrusted and exits 1; a missing file
  exits 2 instead of looking like an empty healthy log), event and
  deny-reason counts, per-identity counts, allowed routes, allow-latency
  p50/p95, last `gateway_start`, and unresolved `forward_intent` req ids.
  `--req=<request_id>` follows the id printed in any gateway error,
  `--identity=<mch_…>` shows one machine, `--since-minutes=N` windows it,
  `--json` for scripts. `whoami` also reports `audit_write_failures`, and
  `keygate doctor` fails loudly if decisions could not be recorded
  (`doctor --verbose` shows audit record count + state status). No
  hosted dashboard yet (the operator page below re-reads the audit
  log per view on localhost).
  Proven live 2026-12-26 against the native cluster's real chain:
  310 records, chain OK, allow=101/deny=48/register=57, allowed routes
  and allow-latency p50 1.5ms/p95 22.1ms in one screen; a live deny's
  `request_id` filtered to exactly its record; `--identity` for one
  machine selected its 272 records with deny reasons broken out;
  `doctor --verbose` inside the machine showed the audit line, and an
  allowlisted call succeeded after the gateway redeploy.
- Visual operator page: `python3 scripts/operator_page.py <audit.jsonl>
  --out operator.html` renders the same chain as one self-contained
  HTML file -- machine cards (ACTIVE / REVOKED state from the audit),
  green ALLOWED / red DENIED with the plain reason ("that dummy belongs
  to another machine"), latest-calls timeline, chain verdict banner,
  and the dummy-in-machine / real-key-outside picture at the top.
  Screen-reader and keyboard friendly: every button names its machine
  ("Revoke machine mch_..."), the timeline table is captioned with
  scoped headers, and keyboard focus is outlined.
  `--serve` (with `KEYGATE_OPERATOR_TOKEN` in the host environment)
  turns it into a localhost-only dashboard: each card gets a
  Revoke/Unrevoke and Reset spend button, the page re-reads the audit log per view,
  the token stays in the host process and is never written into the
  page, and button posts must carry a per-run nonce only the served
  page knows, so another website cannot post revocations to it.
  Host-side only, never served to machines; no secret, dummy, or hash
  material on the page; audit text escaped. `--demo` renders labelled
  sample data telling the fork story for the video/README. Local
  proof: `tests/test_operator_page.py` (button proxy, nonce guard,
  token absent from page). Proven live 2026-12-27: rendered from the
  live audit, revoke/unrevoke/reset button clicks returned 200 via
  the page proxy, page copied off-host.
- External audit anchor: the chain alone cannot stop a host operator
  who rewrites the whole audit file consistently -- it would call the
  rewrite OK. `scripts/audit_anchor.py create audit.jsonl --out
  anchor.json` pins the chain head hash + record count in one small
  file; copy it somewhere that operator cannot rewrite (another repo,
  object storage, an email), then `verify audit.jsonl anchor.json`
  requires that exact head to still be the prefix of today's log,
  however much it grew since. A wholesale rewrite or truncation fails
  the anchor even with a perfect new chain; an anchor kept only on the
  same disk proves nothing, and a fresh anchor is owed after audit
  rotation. Not a manual chore: cron `scripts/audit_anchor.py watch
  audit.jsonl --dir anchors/` verifies the previous anchor first
  (refusing to anchor over a rewrite), anchors again only when the
  chain grew, and links each anchor to the previous head; sync
  `anchors/` off-host after each run. Local proof:
  `tests/test_audit_anchor.py`; proven live 2026-12-27 (anchor watch
  39 -> 48 -> 74 records, unchanged chain a no-op, anchor copied
  off-host).
- Operator kill switch: one machine misbehaving? From the host (never
  inside a machine), `scripts/operator_revoke.py revoke mch_...` with
  `KEYGATE_OPERATOR_TOKEN` from the secret store kills that machine's
  dummy AND refuses re-register (`403 identity_revoked`) until
  `unrevoke` -- self-revoke alone would be undone by the wake hook's
  auto re-register. Other machines are untouched, the revocation
  survives gateway restart, a machine dummy cannot operate it, and
  with no operator token configured the routes are disabled and stated
  (`operator_disabled`, `whoami`/`doctor` say so), never open. The
  operator page shows it as red REVOKED BY OPERATOR. Local proof:
  `tests/test_operator_revoke.py`; proven live 2026-12-27 (revoke ->
  doctor `identity_revoked`, unrevoke -> re-register + doctor
  all-good, also via operator-page button clicks).
- Guest agent auto-rotation on wake is proven live 2026-12-26 (token file
  changed across hibernate/wake, register in hash-chained audit). Root cause
  of the earlier failure: tonic Huffman-encodes HPACK header values, so a
  byte scan for "Hook" in `:path` never matches; the agent now rotates on
  any Guest call (before-capture included, which is safe: host-side binding
  still rejects a fork presenting the parent-bound token). Fork
  after-start-from-point rotation is proven live 2026-12-26 on a native
  (non-nested) virtax cluster: the fork registered its own identity, its
  own token reached the upstream with the real secret injected, and the
  parent token presented inside the fork was rejected
  `token_bound_to_other_machine`. Rotations are serialized in the guest
  agent (parallel wake + manual calls cannot leave a revoked token in the
  file) and token writes are atomic 0600 from creation in agent and CLI;
  a CLI register racing an agent rotation is healed by `keygate run`'s
  check-and-re-register. Note: changing a guest service's command in cluster.toml does not
  update files already kept on the worker or in existing machines; ship a
  versioned service name (keygate-agentN) and assign it, then stop/start.
- Secret rotation: the operator swaps the real key at the gateway
  with no restart and no machine change --
  `KEYGATE_NEW_SECRET=... scripts/operator_revoke.py rotate-secret`
  (add the upstream name in multi-upstream mode; new secret via env
  or stdin, never argv). Dummies keep working, the next forwarded
  call carries the new key, the old key is never injected again but
  stays in the leak scan, so an upstream echoing it back is still
  blocked. A machine dummy cannot rotate (`operator_unauthorized`),
  and the audit records fingerprints only. Honest limit: the rotated
  value lives in gateway memory, so update the secret store too -- a
  gateway restart reverts to the store value. Local proof:
  `tests/test_secret_rotation.py`; proven live 2026-12-27 (rotated to
  a new demo value, charges 200 with the same dummy, secret store
  updated after). Measured 2026-12-27: editing the store and
  re-running `virtax-install up` with a variables-only change does
  NOT reload the running gateway (charges stayed 401 until
  rotate-secret set the same value live, then 200) -- rotate is the
  live path, the store is the restart path, set both.
- Metrics export: `GET /keygate/operator/metrics` returns Prometheus
  text an operator can scrape and alert on -- denials by reason,
  allowed/register counts, spend vs budget, audit-write failures,
  revoked identities, and a request-duration histogram
  (`keygate_request_duration_seconds`, `kind="forward"|"keygate"`
  only, so p95 alerting needs no path/identity label; streaming
  counts until the response is ready, a scrape never counts itself)
  (`scripts/operator_revoke.py metrics` prints the
  same scrape from the host). Operator token only: a machine dummy
  gets `operator_unauthorized`, never fleet numbers, and no label
  carries an identity, dummy, or secret. Counters run since gateway
  start (a restart resets them; the audit log stays the durable
  record) and a scrape itself is not audited. Local proof:
  `tests/test_metrics.py`; proven live 2026-12-27 (scrape showed
  spend/budget gauges and the latency histogram).
- Backup/restore: `scripts/backup_restore.py backup --out <dir>`
  bundles the state file (dummy hashes, revocations, dollar spend)
  and the audit log plus rotated archives with a sha256 manifest --
  lose the host, restore both, machines keep their dummies and a
  revoked machine stays revoked. The real secret is never in the
  bundle (the secret store holds it), so a stolen bundle cannot
  spend; it is still credential material, written 0700/0600, copy
  it off-host. Backup refuses a broken audit chain or corrupt state
  rather than laundering them, and restore verifies hashes, chain,
  and state shape before touching live files (existing targets need
  `--force`, kept as `.pre-restore-<timestamp>`; restore with the
  gateway stopped). Local proof: `tests/test_backup_restore.py`; backup + verify proven
  on the live files 2026-12-27 (99 bindings, 48 records, chain OK);
  restore execution proven live 2026-12-27 into a temp target (106 bindings, 91 audit records, chain OK); restoring over the live files themselves remains the operator's stopped-gateway step.
- Authorization bounds: per-upstream secrets and route allowlists
  (legacy single-secret config unchanged), plus
  per-identity route scopes (intersection, never union), token TTL
  (default 24h), identity capacity, aggregate + per-identity rate caps,
  and request/response size caps. Traversal/encoded-path rejection,
  segment-boundary prefixes, oversize 413, and the stated bounds in
  `whoami` are proven live 2026-12-26 on the native cluster.
  `allowed_identities` is also proven live 2026-12-26: an empty list is a
  deny-all lockdown (`registration=allowlist(0)`, doctor/register 403
  `identity_not_allowed` in a real machine), and a single-machine
  allowlist plus a per-identity route scope show correctly in
  `keygate doctor`, and scope-deny forwarding is proven live
  2026-12-26: scoped to `GET /v1/charges`, that route returned 200
  with the real secret injected upstream while `GET /v1/other` and
  `POST /v1/charges` (both allowlisted) returned 403
  `route_out_of_scope` with hint + request_id. Caps bound
  count/lifetime/routes/bytes, not upstream dollars.

## Operate: status, upgrade, rollback (one command each)
After first deploy, the upgrade loop is `scripts/deploy.py` — dry-run
first, hashes only, never config values:

    python3 scripts/deploy.py --cluster ~/native/cluster.toml status
    python3 scripts/deploy.py --cluster ~/native/cluster.toml upgrade --dry-run
    python3 scripts/deploy.py --cluster ~/native/cluster.toml upgrade \
        --guest-name keygate-agent13 --apply
    python3 scripts/deploy.py --cluster ~/native/cluster.toml rollback \
        --to ~/native/cluster.toml.bak-<timestamp> --apply

`status` says whether the deployed gateway matches `src/keygate.py` and
which guest services carry stale agent/CLI. `upgrade` swaps the embedded
gateway code byte-exact (TOML re-parsed before writing), appends a fresh
versioned guest service, backs the old file up beside itself
(`cluster.toml.bak-<timestamp>`, never overwritten), writes atomically,
and with `--apply` runs `virtax-install up`; if that fails it prints the
exact rollback command. A guest name that exists with stale code is
refused — kept service files do not update in place, ship a new name.
Embedded code is gzip+base64, not plain base64: the gateway outgrew the
128 KiB single-argument limit and the host service died with "Argument
list too long" live 2026-12-27; plain payloads still read, and upgrade
converts them.
`rollback` validates the backup, keeps a pre-rollback backup, restores
atomically. This owns the loop after first deploy; the first deploy is
one command too — `scripts/fresh_cluster.py --ssh op@myhost --at
10.0.0.5 --upstream https://api.example.com --allow GET:/v1/
--secret-store sto_... --out cluster.toml` renders the whole one-host
cluster file with gateway + guest service embedded and only
`{store, name}` secret references (never values), refuses to overwrite
an existing cluster file, and self-checks before writing: the TOML
re-parses, every embedded payload (gateway, guest agent, CLI) unpacks
and compiles, and each command argument fits under the 128 KiB
single-argument limit that killed the host service live 2026-12-27 —
a renderer regression now dies on the operator's laptop with a plain
reason, not on the host. The check lines print with the result.
Without `--secret-store` it still renders and prints the exact
`variables` block to add; until then the gateway refuses to start
(empty secret, fail-closed). Dollar caps ride the same command
(`--cost-per-call-usd`, `--budget-per-machine-usd`,
`--budget-total-usd`, `--budget-window-seconds`) as plain variables
beside the store references, so a fresh cluster is money-bounded from
minute one instead of unbounded until someone edits the file; nonsense
caps (negative, zero, a window with no budget) refuse and write
nothing. Secure by default on the one hop that carries the real key:
a plain-`http://` public upstream refuses to render and the gateway
refuses to start on one (the real secret would travel in cleartext);
`http://` stays for loopback/private/link-local addresses and
localhost (demo echo, LAN box), and a lab upstream needs the explicit
`--allow-insecure-upstream` / `allow_insecure_upstream = true` opt-out,
stated in the file. Registration is deny-all in the render
(`allowed_identities = []`) until the operator enrolls each
machine/fork with `operator_revoke.py allow <identity>` — open
registration needs the explicit `--open-registration` flag. Local
proof: `tests/test_fresh_cluster.py`, `tests/test_secure_defaults.py`,
`tests/test_enrollment.py`; enrollment proven live 2026-12-28
(allowlist mode on the demo cluster, restored after), and the rendered
file itself proven live on a fresh host 2026-12-28 (isolated host,
echo upstream, full deny-all → enroll → fork → revoke → dollar-cap
sequence, host destroyed after; see Operator section above).
Before a host ever sees the rendered file,
`scripts/fresh_boot_rehearsal.py --cluster cluster.toml` boots the
exact embedded gateway command locally with the file's own config and
plain variables (secret-store references faked, upstream swapped for a
local echo, both stated in its output) and proves register →
allowlisted call 200 with the real secret seen upstream → off-list
403 → operator revoke kills the machine. The rehearsal alone does not
prove host/installer behaviour or WhoIs/fork binding — those were
proven on the fresh host 2026-12-28, and the rehearsal says so.
Proven live
2026-12-26 on the native cluster: status (gateway in sync, five stale
guests named), upgrade appending `keygate-agent7` with `--apply`,
rollback to the upgrade's own backup with `--apply`, re-upgrade, then
the ttfs machine on agent7: `keygate doctor` all good and
`/v1/charges` 200 with the real secret received upstream, never returned.

## Proof index (claim → check it yourself)
Run the whole local suite from a fresh clone, stdlib only, no account,
no real keys, no network beyond localhost:

    python3 scripts/run_tests.py            # all 38 suites (~36s here), exit 0 = pass
    python3 scripts/run_tests.py fork       # or one area, by name substring
    pytest -q                               # same suites, via tests/pytest_suites.py

Each row below names the suite behind the claim and whether it was also
proven live on the native cluster.
| claim | local test | live on native cluster (date in row) |
|---|---|---|
| fork copy of dummy fails, fork gets its own | `tests/test_keygate.py`, `tests/test_fork_wake.py` | yes: parent token 403 in fork, fork call 200 |
| wake rotation, concurrent rotations safe | `tests/test_guest_agent.py`, `tests/test_fork_wake.py` | yes: token changed across hibernate/wake |
| traversal/encoded paths never reach upstream | `tests/test_first_principles.py` | yes: `../`, `%2e%2e`, `/v1evil` all 403 |
| allowlist lockdown + per-machine scopes | `tests/test_first_principles.py`, `tests/test_scopes_and_size.py` | yes: empty list deny-all, scope-deny 403 |
| bounded registration (TTL/capacity/aggregate) | `tests/test_bounded_registration.py` | yes: TTL expiry denial live 2026-12-27 (5s TTL, 200 then 403 token_expired) and aggregate denial live 2026-12-27 (2/min, 200,200 then 429 global_rate_limit) and capacity denial live 2026-12-27 (max_identities=1, expired-binding machine register 403 identity_capacity, registered after restore) |
| TLS fail-closed, CA-pinned guest | `tests/test_tls.py` | yes: :443 only, plain/unverified refused; CA-embedded guest doctor/check + wake rotation live 2026-12-28; app CA-trust injection + `keygate run` app call 200 live 2026-12-28 (new machine born with CA-embedded guest) |
| CLI doctor/run, fork auto-re-register | `tests/test_cli.py` | yes: in-machine, no python3 in image |
| error contract (code+hint+request_id) | `tests/test_errors.py` | yes: incl. real 429, HEAD 405 |
| latency 303ms → 1–3ms | `tests/test_latency.py` | yes: bench n=20 in machine |
| restart recovery loud, chain intact | `tests/test_restart.py`, `tests/test_durable.py` | yes: bindings_loaded=55, chain OK |
| audit report who/what/denied-why | `tests/test_audit_report.py` | yes: real 310-record chain |
| external audit anchor catches wholesale rewrite | `tests/test_audit_anchor.py` | yes: watch anchored live chain 39→48→74 records 2026-12-27, unchanged re-run no-op, anchor copied off host |
| deploy status/upgrade/rollback | `tests/test_deploy.py` | yes: upgrade, rollback, re-upgrade |
| SDK auth styles, secret-in-response block | `tests/test_interop.py` | yes: Bearer/x-api-key/api-key 200 live; x-goog-api-key (Gemini), Azure deployment/v1 paths and Groq/OpenRouter upstream-prefix join local suite only, ride next deploy |
| multi-secret/multi-upstream, one dummy | `tests/test_multi_upstream.py` | yes: demo-a/demo-b 200 own-secret, denials 403, legacy restored 200; adding a second upstream to an existing cluster rendered + gateway-validated by `scripts/add_upstream.py` locally 2026-12-29 (demo default preserved, store refs only, dangerous shapes refused; not yet run on the live cluster) |
| bounded audit disk, malformed allowlist refuses start | `tests/test_cost.py` | yes: rotation forced live under a 2,000-byte cap, counter tracks current file |
| readable CLI (plain words, phone width, ascii-safe) | `tests/test_accessibility.py` | yes: agent9 in-machine, plain words at 40 cols, ascii help |
| encoded secret echo blocked, not just exact | `tests/test_trust.py` | gateway deployed live, doctor + `/v1/charges` 200 regression 2026-12-27; encoded-echo block itself local-only |
| secure default: public http upstream refused (real key never cleartext) | `tests/test_secure_defaults.py` | no: local only, demo upstream is a local echo; rides next redeploy |
| secure-default registration: fresh render deny-all, operator enrolls machine/fork live, unrelated denied | `tests/test_enrollment.py` | yes: enrollment proven live 2026-12-28 on the demo cluster in allowlist mode (register 403 identity_not_allowed → operator allow → doctor all-good + charges 200 → unallow → 403 again), then restored open-but-bounded for filming, preflight GO |
| encoded traversal paths refused, never forwarded mangled | `tests/test_first_principles.py` | yes: %2e%2e, double-encoded, ..; all 403 invalid_path in-machine, legit path 200, live 2026-12-27 |
| streaming SSE pass-through, secret holdback | `tests/test_streaming.py` | yes: in-machine stream 2026-12-27, first token 0.02s / total 0.62s, chunked; split-secret holdback local-only |
| operator revoke-one-machine kill switch | `tests/test_operator_revoke.py` | yes: revoke → doctor identity_revoked, unrevoke → re-register + doctor all-good, live 2026-12-27 |
| fresh-cluster one-command assembly | `tests/test_fresh_cluster.py`, `tests/test_fresh_boot.py` (rendered file's embedded gateway boots + serves locally) | yes: fresh host 2026-12-28, isolated Frankfurt host from public clone, up 47s + store/re-render/up 16s, deny-all 403 → enroll → doctor all good → 200, fork parent-dummy 403, fork own 200, revoke 403 identity_revoked, cap 429 budget_exceeded; echo upstream, host destroyed after |
| dollar caps forks cannot multiply, operator-only spend reset | `tests/test_dollar_caps.py` | yes: $0.01/call, $1/machine, $5 total, 86400s window in live whoami/doctor, reset-spend cleared live 2026-12-27; cap-exhaustion denial live 2026-12-27 (429 budget_exceeded at $1.00/machine, reset restored 200; rate-limited calls never charge, fixed live same day), flat per-call estimate |
| secret rotation, no restart, dummies untouched | `tests/test_secret_rotation.py` | yes: rotated to a new demo value live 2026-12-27, charges 200 with same dummy, store updated after |
| metrics export, operator-only Prometheus text | `tests/test_metrics.py` | yes: live scrape 2026-12-27 (spend/budget gauges, latency histogram); counters since start |
| backup/restore state+audit, tamper refused | `tests/test_backup_restore.py` | yes: backup+verify+restore on live state/audit 2026-12-27 (106 bindings, 91 records, chain OK, restored to temp target) |
| demo rehearsal one-command, eight asserted beats | `tests/test_demo_rehearsal.py` | no: local rehearsal only, fake upstream/identities; live demo still owes cluster proof |
| demo frames page, per-frame live/local labels + storyboard time cues | `tests/test_demo_page.py` | no: filming frames, not live data; each frame labels its own proof (revoke, streaming and cap-denial live 2026-12-27) |
| demo-day pre-flight one command, GO/NO-GO | `tests/test_demo_preflight.py` | yes: run live 2026-12-27 against the demo cluster after a box stop/start -- gateway memory had drifted from the file again, pre-flight rotated it back, GO, then doctor all-good and /v1/charges 200 real_secret_received=true secret_value_returned=false in the machine |
| visual operator page (machine cards + revoke/reset buttons) | `tests/test_operator_page.py` | yes: rendered from live audit + revoke/unrevoke/reset button clicks 200 via page proxy 2026-12-27, page copied off host |
| upstream down vs slow failure modes | `tests/test_failure_modes.py` | yes: 2026-12-28 in-machine slow echo (3s) + 1s timeout -> 504 `upstream_timeout`, fast route still 200; echo killed -> 502 `upstream_unreachable`; stalled error body (500 + partial body, then silence) + 1s timeout -> 504 `upstream_timeout`, fast route still 200; restored, doctor all-good + charges 200 |
| real-provider proof harness, streaming chat sequence | `tests/test_provider_proof.py` | yes: live vs real Mistral 2026-12-29 (mistral-small-latest, dummy-only parent stream 200 TTFT 452ms total 494ms usage 23/5/28 est. $0.00000645, off-list 403, cap 429 after 4 probes; fork parent-dummy 403 token_bound_to_other_machine zero spend, fork own stream 200 TTFT 957ms, bare demo /v1/charges 200 demo secret only, revoke 403 identity_revoked; --verify COMPLETE over 4 JSON pieces; disposable key removed from store after, we as operator, no external operator yet); harness history: `--local-fake` proven vs fake OpenAI-style provider in the exact one-wake topology (demo upstream default + provider named second upstream: deny-all enroll, named stream TTFT/usage, bare demo path 200 with only the demo secret, fork copied-dummy 403, fork own dummy 200, revoke, dollar cap 429, off-list 403; rehearsed 2026-12-29 before the live run); live command was `keygate-provider-proof --live --cap-probe 8` in-machine (bounded tiny calls prove the dollar cap stopping use as a JSON beat, not manual host repeats; `--cap-probe` preflights whoami cost/budget/spent and refuses before spending any provider call when the cap is unbounded, already spent, or cannot trip within N; honours `KEYGATE_CA`/embedded `ca.pem` like the CLI, so a TLS gateway does not kill the proof; local https stand-in suite-proven 2026-12-28; fork/revoke beats machine-checked via `--expect-denied token_bound_to_other_machine` / `--expect-denied identity_revoked` in-machine, exact 403 code required, zero provider spend on a pass, unexpected 200 fails as a spent real call; `--plan` sizes the cap variables with no network/token/spend so the cap trips inside `--cap-probe` and a shared total budget cannot silently block the fork beat, added 2026-12-29; `--verify` assembles the four one-wake JSON pieces into one verdict with no network/spend — every beat ok, denied beats zero-spend, same model/upstream, local-fake/plan pieces refused as not live, a duplicated piece (same file twice, a renamed copy, or the same JSON re-serialized) refused so one run cannot stand in for the fork beat, model-less or measurement-free live pieces refused (latency and cost must be recorded, not just claimed), secret-shaped strings refuse the packet — failing with each owed beat named, added 2026-12-29) |
| this README matches code/files | `tests/test_docs.py` | n/a (guards the labels above) |

## Layout
- `src/keygate.py` — host-service gateway, pure stdlib (incl. minimal
  HTTP/2 gRPC WhoIs client), runs from stock `python:3.12-slim-bookworm` via command
  override, no custom image/registry needed. Pin the image variant to the
  worker host's libraries: host-service programs load libraries from the
  worker, and `python:3.12-slim` (trixie, OpenSSL 3.3+) crash-loops on an
  Ubuntu 24.04 worker (OpenSSL 3.0); the bookworm variant matches.
- `src/guest_agent.py` — guest service (Configure/Hook gRPC server, token
  rotation, machine-id regen). Proven live: startup, wake, and fork
  rotation on the native cluster.
- `src/upstream_echo.py` — demo upstream proving real secret arrived
  without echoing it back.
- `scripts/demo_client.py` — run inside a machine.
- `scripts/demo_page.py` — filmable demo frames (machine cards,
  dummy vs real key, allow/deny, audit timeline; arrow-key stepping,
  per-frame live/local proof labels and storyboard time cues
  (0:00-2:55, pacing for the 3-minute filming), no secret material;
  screen-reader named frames with an aria-live counter, captioned
  audit table, reduced-motion aware stepping).
- `scripts/demo_preflight.py` — demo-day GO/NO-GO: operator token +
  gateway reachability + rotate-secret to the demo-secret file value
  (already-current counts as in sync), secret/token never printed;
  prints the in-machine doctor/charges steps still owed on GO.
- `scripts/demo_rehearsal.py` — one-command local rehearsal of the
  demo story (eight asserted, timed beats against the real gateway
  code, fake upstream/identities; renders the operator page from
  the rehearsal's own audit; labelled local, not live proof).
- `scripts/provider_proof.py` — real-provider proof harness:
  `--local-fake` runs the full sequence vs a fake OpenAI-style
  provider in the one-wake topology (demo default + named provider
  upstream, bare demo path proven alongside); `--live --model <id>` inside an enrolled machine streams
  one real chat call with the dummy (env, never argv), measures
  first-token/total time and usage (with `--price-input-per-mtok`
  + `--price-output-per-mtok`, also the estimated provider cost),
  probes an off-list route. On a
  TLS gateway it pins the same CA as the CLI (`KEYGATE_CA` or the
  embedded `ca.pem`) and defaults to the https gateway URL. When the
  provider is a named second upstream, `--upstream <name>` sends the
  proof to `/<name>/v1/...` so the existing upstream stays untouched
  (proven live against real Mistral 2026-12-29: parent stream
  TTFT 452ms/total 494ms, usage 23/5/28, estimated cost
  $0.00000645, off-list 403, dollar cap 429 after 4 probes; fork
  parent-dummy 403, fork own stream 200 TTFT 957ms, bare demo
  charges 200, revoke 403; `--verify` verdict COMPLETE).
  Every live failure still writes the JSON report — rejected or
  unreachable call, gateway that accepts then hangs, connection
  dropped mid-reply, missing dummy, bad arguments, scheme-less
  gateway base (dummy redacted; nothing reached reports
  `live_provider: false`, and a gateway denial before the provider
  reports `provider_reached: gateway_denied`, never a live claim)
  — so one run leaves evidence either way.
- `scripts/install.sh` — installs the CLI as `keygate` and the proof
  harness as `keygate-provider-proof` (`--dry-run`,
  optional PREFIX; upgrade = run it again).
- `scripts/make_guest_service.py` — prints the cluster.toml guest-service
  snippet embedding agent + CLI; the agent puts `keygate` on PATH inside
  the machine (no python3 in the machine image needed).
- `scripts/fresh_cluster.py` — renders a complete first cluster.toml
  (gateway + guest embedded, secret-store references only, no values).
- `scripts/fresh_boot_rehearsal.py` — boots a rendered cluster.toml's
  embedded gateway locally (store refs faked, upstream echo) and
  proves it serves before a host sees the file.
- `scripts/add_upstream.py` — renders the validated variables
  additions that add a second upstream to an existing cluster
  (existing upstream marked default so bare paths keep working, new
  secret only as a store reference; validated against the real
  gateway config with fake secrets in a scrubbed subprocess, no real
  secret read; same-secret-env and operator-token shapes refused).
- `scripts/deploy.py` — status/upgrade/rollback for an existing
  cluster.toml (dry-run, backup, atomic write, `--apply` runs
  `virtax-install up`).
- `scripts/operator_page.py` — audit log -> visual operator page
  (machine cards, allow/deny timeline; `--demo` for labelled sample).
- `scripts/operator_revoke.py` — host-side operator actions:
  revoke/unrevoke one machine identity, reset-spend one machine or all,
  rotate-secret swaps the real key (env/stdin, never argv),
  metrics prints the Prometheus scrape
  (operator token from secret store env).
- `scripts/audit_anchor.py` — pin the audit chain head to a small file
  kept off-host; verify catches a wholesale log rewrite.
- `scripts/backup_restore.py` — backup/verify/restore the state file
  + audit log (sha256 manifest, chain checked, no real secret).
- `scripts/run_tests.py` — runs all local suites, one fresh temp dir
  each (shared-temp flakes removed); exit 0 only if all pass.
- `tests/` — 38 local suites, all passing, one per claim in the proof
  index above: `tests/test_keygate.py` (register/allow/fork-reject),
  `tests/test_durable.py` (persistence, rotation, revoke, audit chain),
  `tests/test_tls.py` (fail-closed HTTPS), `tests/test_guest_agent.py`
  (wake rotation, CLI-on-PATH wrapper), `tests/test_cli.py` (doctor/run),
  `tests/test_first_principles.py` (traversal, allowlist, WhoIs
  fail-closed), `tests/test_multi_upstream.py` (one dummy, many upstreams),
  `tests/test_bounded_registration.py` (TTL/capacity/
  aggregate), `tests/test_scopes_and_size.py` (per-machine scopes, size
  caps), `tests/test_errors.py` (error contract), `tests/test_fork_wake.py`
  (rotation races, atomic token file), `tests/test_latency.py` (WhoIs
  keep-open, keep-alive), `tests/test_restart.py` (corrupt-state
  quarantine, torn audit tail, tamper refusal), `tests/test_audit_report.py`
  (who/what/denied-why), `tests/test_deploy.py` (status/upgrade/rollback),
  `tests/test_interop.py` (SDK auth styles, header passthrough),
  `tests/test_cost.py` (audit rotation/pruning, allowlist shape),
  `tests/test_accessibility.py` (plain words, phone width, ascii-safe),
  `tests/test_trust.py` (encoded secret echo blocked),
  `tests/test_code_quality.py` (no dead imports/functions, no bare
  except, no TODO markers — stdlib AST gate, no linter install),
  `tests/test_failure_modes.py` (upstream down vs slow vs stalled
  error body), `tests/test_operator_page.py` (visual operator page,
  escaping, demo label), `tests/test_streaming.py` (SSE pass-through,
  secret holdback), `tests/test_operator_revoke.py` (operator kill
  switch, re-register refused), `tests/test_fresh_cluster.py` (one-
  command first cluster.toml), `tests/test_fresh_boot.py` (rendered
  file's embedded gateway boots and serves), `tests/test_dollar_caps.py` (dollar caps
  per machine + gateway-wide, persisted), `tests/test_audit_anchor.py` (audit anchor
  catches wholesale rewrite), `tests/test_secret_rotation.py`
  (secret rotation, no restart), `tests/test_metrics.py` (operator-only
  Prometheus metrics), `tests/test_backup_restore.py` (state+audit
  bundle, tampered restore refused), `tests/test_demo_rehearsal.py`
  (eight-beat local demo rehearsal, page from its own audit),
  `tests/test_demo_page.py` (filmable frames, truthful labels),
  `tests/test_demo_preflight.py` (demo-day GO/NO-GO, no secret printed),
  `tests/test_secure_defaults.py` (public http upstream refused),
  `tests/test_enrollment.py` (deny-all fresh render, operator enrolls
  machine/fork live),
  `tests/test_docs.py` (this
  README vs code/files).

## Demo (3 min, one server)
Rehearse it anywhere first, no cluster needed:
`python3 scripts/demo_rehearsal.py --out rehearsal-operator.html`
runs the story below end to end against the real gateway code with a
fake upstream and fake local identities -- parent allowed, fork's
copied dummy denied, fork's own dummy allowed, off-list route denied,
operator revokes the fork only, answer streams token by token (first
token before the upstream finished), spend stops at the dollar bound
($0.10 a call, $0.30 a machine, $0.40 gateway-wide, so forks cannot
multiply it), audit chain verified -- each beat
asserted and timed in plain words, and the operator page rendered
from that rehearsal's own audit file (both cards, fork REVOKED, plain
reasons, no secret/dummy/hash). It exits nonzero naming the first
failed beat. Labelled LOCAL REHEARSAL in its own output: it proves
the gateway code tells the story, not that the live cluster does --
that proof is the demo itself. Local proof:
`tests/test_demo_rehearsal.py`.

Demo-day pre-flight, off camera, measured live 2026-12-27: the demo
echo upstream dies when the box stops, so a cold start answers 502.
One more measured trap (2026-12-29): after `virtax-install up`, the
host-service state directory can come back owned by root, so the
gateway user cannot create its tmp state file and every
state-saving call fails; if register/charges answer 500
`gateway_internal_error`, chown the state directory to the gateway
user on the host and retry. Preflight GO alone does not catch it —
the in-machine doctor + charges below do. Kernel-upgrade trap,
measured live 2026-12-30: when the host kernel moved
(6.18.0-boxd6 → boxd7), the virtax worker crash-looped on
`modprobe: FATAL: Module virtax_host not found` because the DKMS
module was built only for the old kernel, so the gateway was down
and preflight answered NO-GO. Fix: install the new kernel's headers
package, let DKMS build `virtax-host` for it, `modprobe virtax_host`,
restart the worker, chown the state directory again (the worker
restart re-roots it), then preflight GO + doctor all-good +
/v1/charges 200 re-proven on the new kernel the same wake.
until it is restarted from the host's demo-secret file; and after a
restart the gateway's in-memory secret can disagree with that file
(401), because editing the secret store and re-running
`virtax-install up` with a variables-only change does not reload the
running gateway. Proven sequence, now one host command:
`KEYGATE_OPERATOR_TOKEN=… python3 scripts/demo_preflight.py --secret-file <demo-secret file>`
(operator token + reachability + rotate to the file value, plain
GO/NO-GO, secret never printed; a TLS gateway works too:
KEYGATE_GATEWAY_URL=https://169.254.169.254 with --ca <ca.pem>,
verified only, https without a CA is a plain NO-GO -- proven live
2026-12-28 against the TLS gateway, GO rc=0); restart the echo from
the file,
`rotate-secret` to the same file value (the live path; keep the store
set to it too, that is the restart path), then `keygate doctor --wait`
all-good and one `/v1/charges` call answering 200 with
`real_secret_received=true, secret_value_returned=false` — only then film.
1. agent-1 env/files contain only `dmy_…`; grep for real key: absent.
2. Allowlisted call via 169.254.169.254 succeeds, upstream confirms real
   secret received, audit shows machine id. Direct egress fails
   (`--egress eth0=none`). Non-allowlisted route: 403, logged.
3. Capture point, fork agent-2: parent token rejected (bound to other
   machine), fork registers own token, call succeeds. Show the operator
   page (`scripts/operator_page.py`): both machines as cards, the fork's
   red DENIED then green ALLOWED, plain reasons -- picture before words,
   terminal only as proof inset.
4. Revoke + rotation: `POST /keygate/revoke`, next call 403
   `token_revoked`; re-register rotates and the old token dies the same way.
   Then the operator kill switch from the host:
   `scripts/operator_revoke.py revoke <fork-id>` -- the fork's next call
   and its re-register both 403 `identity_revoked`, shown red on the
   operator page, while the parent machine keeps working; `unrevoke`
   and it registers fresh.
   Restart the gateway: bindings reload from state file and a token whose
   machine stayed running still works (a hibernated machine's dummy is
   revoked by wake rotation instead, by design); `--verify-audit` prints
   chain OK.

Measured on nested L3 cluster 2026-12-26: capture-to-point-ready
1.13/1.29/1.85 s; fork-create-to-exec 41/43/49 ms. See RESULTS file.

Timed rehearsal on the native cluster, live 2026-12-26 (fork pre-staged,
operator wake of both machines 1.0 s before the clock): the whole
on-screen path took 3.2 s — `keygate doctor --wait` all-good at 0.6 s,
`keygate run --as OPENAI_API_KEY --base-as OPENAI_BASE_URL -- <app>`
upstream `real_secret_received=true, secret_value_returned=false` at
1.3 s, dummy-only token file (`dmy_…`, 0600, no key in env) at 1.3 s,
parent dummy presented in the fork rejected
`403 token_bound_to_other_machine` with a plain hint at 1.9 s, fork's
own doctor + run 200 at 2.9 s, denied route
`403 route_not_allowlisted` at 3.2 s. Closing frame is
`--audit-report`: chain OK, who/what/denied-why on one screen. One
rehearsal find: the fork still carried an older guest service
(`keygate-agent6`) than the parent (`keygate-agent7`); doctor/run
worked in both, but demo scripts must derive the guest Python path
from the `/usr/local/bin/keygate` wrapper, never hardcode a versioned
service name. Honest limits, said once after the wow: streaming is
SSE-only (other content types buffered), proven live 2026-12-27, and
the proxy is explicit (gateway URL in env), not transparent.
