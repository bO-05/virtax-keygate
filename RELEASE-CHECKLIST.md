# Release checklist — what stands between this repo and a stranger

Status 2026-12-28: proven live on our own native virtax cluster
(demo path) and on an isolated fresh host from the public clone,
not yet installed by any external user, no release, no LICENSE.
Nothing here is published without owner approval.

## Blockers, in order

- [ ] Real-provider proof: one streaming call to a real API through
      a dummy-only machine (fork parent-dummy denied, fork own
      dummy allowed, revoke + dollar cap stop it). Needs owner to
      create one capped disposable key into the secret store.
      Recipes ready: PROVIDER-RECIPES.md; harness ready:
      `scripts/provider_proof.py --live`.
- [x] Stranger fresh-install proof: done live on a fresh host
      2026-12-28 — isolated Frankfurt host, public clone, README
      operator sequence only: deny-all 403 → enroll → doctor all
      good → first call 200, fork parent-dummy 403, fork own
      dummy 200, revoke 403, dollar cap 429; echo upstream,
      host destroyed after. We were the operator, so this is
      not external-user evidence yet.
- [ ] LICENSE: **owner approval required before adding one.**
      Recommendation: MIT — virtax itself is open, the wedge is
      adoption by self-hosted operators, and copyleft would slow
      exactly the embedding (host service in someone else's
      cluster.toml) Keygate wants. Apache-2.0 is the alternative
      if patent-grant language matters more than brevity. Until
      the owner picks, the repo is all-rights-reserved by default
      and SECURITY.md says so.
- [x] Remote reconciliation (2026-12-28): remote head verified,
      selected tracked files secret-scanned and snapshot-pushed;
      local-only submission/demo files excluded, never force.
- [ ] Tag + release notes from the proof index (README), with the
      honest limits copied in, not linked away.
- [ ] Support surface: issue form asks for audit `request_id`,
      never keys (`.github/ISSUE_TEMPLATE/bug_report.yml`, added
      2026-12-28); SECURITY.md private-report route still needs
      verifying as enabled on the public repo (owner setting).

## Done already

- [x] Secure defaults: deny-all registration + operator enrollment,
      plain-http public upstream refused (real key never cleartext).
- [x] Provider recipes render-checked; SECURITY.md drafted.
- [x] 38/38 test suites; demo preflight GO proven live.

## Explicitly not in the first release

Multi-node/HA, teams/RBAC, transparent DNAT interception,
federation. Named as not built in README; do not imply otherwise
in release notes.
