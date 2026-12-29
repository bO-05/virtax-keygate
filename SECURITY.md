# Security

Keygate's promise is narrow: the real key never enters a forkable
machine. A dummy inside its own machine can still spend on
allowlisted routes within rate/dollar caps — that is key *use*, and
no proxy can make it safe. Read README "Honest limits" before
trusting it with a production key.

## Reporting a vulnerability

Do not open a public issue with a real key, a dummy token, an
operator token, or a working exploit against someone's cluster.
Report privately to the maintainer through the repository's private
security advisory route (or the contact on the maintainer's profile
if advisories are unavailable), with: what you did, what the gateway
did, and the audit `request_id` if you have one. Never include a
real key value — a redacted prefix and the route are enough.

Especially wanted: any way for a machine or fork to (a) learn the
real key, (b) spend outside its allowlist/caps, (c) present another
machine's dummy successfully, (d) register without operator
enrollment on a deny-all install, or (e) edit the audit chain
undetected against an external anchor.

## Operator duties (the parts software cannot do)

- Keep `KEYGATE_OPERATOR_TOKEN` host-only, 16+ chars; anyone with it
  can enroll/revoke machines and reset spend.
- Real keys live only in the virtax write-only secret store, never
  in `cluster.toml`, the repo, chat, or a machine.
- Machines get egress `none`; the gateway must be the only way out.
- Copy the audit anchor off the host; a host operator rewriting the
  whole chain is caught only against that external copy.
- Use a capped, deletable provider key for first runs; revoke the
  machine and delete the key if anything looks wrong.
- Plain HTTP inside the fabric is the default; opt into the
  embedded-CA TLS guest service (README "Honest limits") when the
  fabric itself is not trusted.

## Supported versions

Pre-release: only the latest commit on the default branch is
supported. There is no release yet (see RELEASE-CHECKLIST.md).
The code is MIT-licensed (LICENSE, owner-approved 2026-12-29).
