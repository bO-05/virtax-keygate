"""Docs accuracy: README claims must match the code and files on disk.

Docs rot silently: a test suite added without a README mention, a default
changed in code but not in prose, an env var renamed, a "live proof still
pending" label left after the proof landed. This suite makes that drift
fail a test instead of misleading a judge. It also pins the plain-language
shape: incumbent-first opening, first command early.
"""
import os, re, sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
README = open(os.path.join(ROOT, "README.md")).read()
SRC = ""
for d in ("src", "scripts"):
    for f in sorted(os.listdir(os.path.join(ROOT, d))):
        if f.endswith((".py", ".sh")):
            SRC += open(os.path.join(ROOT, d, f)).read()

fails = []
def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

# Plain-language opening: big incumbents named, break + difference, early.
head = "\n".join(README.splitlines()[:12])
for name in ("HashiCorp Vault", "Infisical", "Doppler", "AWS Secrets Manager", "1Password"):
    check(f"opening names incumbent {name}", name in head)
check("opening states the break (copy machine copies secret)",
      "copy the machine" in head and "copy the real secret" in head)
check("opening states the difference (never holds the real key)",
      "never holds the real key" in head and "fork gets a new dummy" in head)

# Judge 30-second read: matter section + first command near the top.
# (Matter section added metric 18; it legitimately pushes the first
# doctor mention down, so the bound moved 40 -> 65 and the matter
# position is pinned instead of pretending both fit in 40.)
lines = README.splitlines()
first_cmd = next((i for i, l in enumerate(lines, 1) if "keygate doctor" in l), 999)
check("first doctor command within 65 lines", first_cmd <= 65, f"line {first_cmd}")
matter_at = next((i for i, l in enumerate(lines, 1)
                  if "Who this unblocks" in l), 999)
check("matter section within 15 lines", matter_at <= 15, f"line {matter_at}")

# Every test suite and script on disk is mentioned in the README.
for f in sorted(os.listdir(os.path.join(ROOT, "tests"))):
    if f.startswith("test_") and f.endswith(".py"):
        check(f"README mentions tests/{f}", f"tests/{f}" in README)
for f in sorted(os.listdir(os.path.join(ROOT, "scripts"))):
    if f.endswith((".py", ".sh")):
        check(f"README mentions scripts/{f}", f"scripts/{f}" in README)
for f in sorted(os.listdir(os.path.join(ROOT, "src"))):
    if f.endswith(".py"):
        check(f"README mentions src/{f}", f"src/{f}" in README)

# Every KEYGATE_* env var the README tells operators to set exists in code.
for var in sorted(set(re.findall(r"KEYGATE_[A-Z_]+", README))):
    check(f"env var {var} exists in src/scripts", var in SRC)

# Documented defaults match code defaults.
check("token TTL default 24h in code and README",
      '"token_ttl_seconds", 86400' in SRC and "default 24h" in README)
check("max_identities default 256 in code and README",
      '"max_identities", 256' in SRC and "default 256" in README)
check("request cap default 1 MiB in code and README",
      '"max_request_bytes", 1048576' in SRC and "default 1 MiB" in README)
check("response cap default 10 MiB in code and README",
      '"max_response_bytes", 10485760' in SRC and "default 10 MiB" in README)
check("global rate default formula stated, not flat 600",
      "max(600, 10 * self.rate_limit)" in SRC
      and "10×" in README.replace("10x", "10×"))

# No stale proof labels: scope-deny forwarding was proven live 2026-12-26,
# so the scopes paragraph must not still call live proof pending.
check("no stale 'live-cluster proof still pending' labels",
      "live-cluster proof still pending" not in README)
# Current guest service is agent13; older names may appear only as history,
# never as the name to ship now.
check("quickstart does not tell reader to ship keygate-agent4",
      "--name\nkeygate-agent4" not in README and "--name keygate-agent4" not in README)
check("README names current guest service keygate-agent13",
      "current live" in README and "keygate-agent13" in README)

# Trust (metric 21): suite count in prose matches suites on disk, stale
# "not yet live" proof labels for proofs that landed stay out, and the
# encoded-echo limit is stated, not implied away.
n_suites = len([f for f in os.listdir(os.path.join(ROOT, "tests"))
                if f.startswith("test_") and f.endswith(".py")])
check(f"README suite count matches disk ({n_suites})",
      f"{n_suites} local suites" in README)
check("no stale 'rotation not yet forced live' label",
      "rotation not yet forced live" not in README)
check("no stale 'not yet redeployed live' label",
      "not yet redeployed live" not in README)
check("encoded secret echo block + split/compressed limit stated",
      "base64, hex, or URL-encoded" in README
      and "split, compressed," in README)

# Novelty honesty: dummy-plus-proxy prior art is named, never claimed as
# new; the claim stays the fork-aware/self-hosted/policy combination.
check("novelty section present", "What's actually new here (and what isn't)" in README)
check("novelty does not claim dummy-plus-proxy as new",
      "Dummy-plus-proxy is **not** new" in README)
for prior in ("bxds_", "network secrets", "Agent Vault", "Docker Sandboxes"):
    check(f"novelty names prior art {prior}", prior in README)
check("novelty claim is fork-aware WhoIs binding",
      "Fork-aware identity" in README and "token_bound_to_other_machine" in README)
check("novelty names incumbent wins (transparent/streaming/teams)",
      "transparent interception" in README and "federation" in README)

# Matter test (metric 18): who is hard-blocked, impossible-to-possible,
# stranger-repeatable 30s check; claims that fail it stay killed.
for phrase in ("fork,\n", "snapshot", "only exist inside those vendors' clouds",
               "third option possible", "Check it yourself, no trust needed",
               "token_bound_to_other_machine", "not a secrets-manager replacement",
               "does not make key *use* safe"):
    check(f"matter section states {phrase.strip()!r}", phrase in README)
check("no unqualified 'answers #1432' claim",
      "(answers boxd-sh/virtax#1432)" not in README
      and "federation half is not built" in README)
check("no absolute 'constraint those tools cannot' claim",
      "one constraint\nthose tools cannot" not in README
      and "Vendor-cloud dummy swaps remove it too" in README)

# Error codes in the README table exist in the gateway source.
for code in ("unknown_token", "token_revoked", "token_expired",
             "token_bound_to_other_machine", "route_not_allowlisted",
             "route_out_of_scope", "identity_not_allowed",
             "identity_unverified", "rate_limit", "global_rate_limit",
             "request_too_large", "response_too_large",
             "upstream_unreachable", "invalid_path", "method_not_allowed",
             "unknown_keygate_route", "secret_in_response"):
    check(f"error code {code} in README and code",
          f"`{code}`" in README and f'"{code}"' in SRC)

# Atomic queue truth-sync: every judge-visible capability has a proof-index
# row with an honest live/local label, and stale pre-build limits stay out.
for claim in ("streaming SSE pass-through, secret holdback",
              "operator revoke-one-machine kill switch",
              "fresh-cluster one-command assembly",
              "dollar caps forks cannot multiply, operator-only spend reset",
              "visual operator page (machine cards + revoke/reset buttons)",
              "upstream down vs slow failure modes",
              "secret rotation, no restart, dummies untouched",
              "metrics export, operator-only Prometheus text"):
    check(f"proof index row: {claim}", f"| {claim} |" in README)
check("enrollment live in proof row", "enrollment proven live 2026-12-28" in README)
check("stall live in proof row", "stalled error body" in README and "2026-12-28" in README)
for stale in ("rotating the\n  store value needs a service restart",
              "Streaming responses are buffered",
              "Caps bound count, lifetime, routes and bytes, not upstream dollars",
              "Audit chain has no external anchor"):
    check(f"no stale limit: {stale[:40]}", stale not in README)
check("down-vs-slow live, not local-only (fail40 2026-12-28)",
      "504 `upstream_timeout`" in README
      and "502 `upstream_unreachable`" in README
      and "down-vs-slow distinction itself local-only" not in README)
check("layout lists dollar-caps and audit-anchor suites",
      "`tests/test_dollar_caps.py` (dollar caps" in README
      and "`tests/test_audit_anchor.py` (audit anchor" in README)

# Demo-day pre-flight (measured 2026-12-27, restart30): the echo upstream
# dies when the box stops (502) and gateway memory can disagree with the
# secret store after a restart (401; store edit + variables-only up does
# not reload it). The Demo section must carry the proven off-camera
# sequence so filming never starts on a dead or mismatched gateway.
demo = README.split("## Demo", 1)[1] if "## Demo" in README else ""
check("demo pre-flight: restart echo, rotate to file value, verify 200",
      "Demo-day pre-flight" in demo
      and "dies when the box stops" in demo
      and "rotate-secret" in demo
      and "real_secret_received=true" in demo
      and "only then film" in demo)

# Dollar caps truth-sync (live 2026-12-27): cap-exhaustion denial was
# forced live (429 at $1.00/machine, reset restored 200), so the body
# paragraph must not still call it local-only / not yet forced live.
body = README.split("## Proof index", 1)[0]
check("dollar caps body says cap-exhaustion live, not local-only",
      "cap-exhaustion" in body and "429" in body
      and "not yet forced\n  live" not in body)

# Bounded registration truth-sync (live 2026-12-27 ttl33 + agg34 +
# cap35): TTL expiry denial forced live (5s TTL, 200 then 403
# token_expired), aggregate denial forced live (2/min, 200,200 then 429
# global_rate_limit, default restored), and capacity denial forced live
# (max_identities=1, existing expired-binding machine register 403
# identity_capacity, registered fine after restore). No stale
# not-yet-forced wording may remain in any phrasing.
check("bounded registration: TTL+aggregate+capacity denials live",
      "token_expired" in body and "global_rate_limit" in body
      and "identity_capacity" in body
      and "capacity denial not yet forced live" not in README
      and "not yet been forced live" not in README
      and "not yet forced live" not in body)

# Stranger fresh-install: operator sequence must sit before the deep
# detail, not buried in Operate (queue-2 friction, 2026-12-28).
_op = README.find("## Operator: fresh cluster, start to first call")
_fp = README.find("## First principles")
check("operator fresh-cluster section before First principles",
      0 < _op < _fp, f"op={_op} fp={_fp}")
_sec = README[_op:_fp] if 0 < _op < _fp else ""
for _s in ("fresh_cluster.py", "fresh_boot_rehearsal.py", "virtax-install up",
           "REAL_SECRET", "KEYGATE_OPERATOR_TOKEN", "operator_revoke.py allow",
           "install-virtax-install.sh", "install-vx.sh",
           "secret store exists only after the first",
           "render creates no network",
           "proven live on a fresh host 2026-12-28"):
    check(f"operator section names {_s}", _s in _sec)
check("fresh-cluster no longer labelled not-yet-live",
      "not yet used for a live fresh cluster" not in README
      and "no: local only, demo cluster predates it" not in README)

# Adoption packaging (queue 4, 2026-12-28): provider recipes, SECURITY,
# release checklist must exist, stay honest (no real-provider claim yet),
# LICENSE: MIT approved by owner Gilang Adam 2026-12-29; presence,
# holder, year and standard grant text are pinned so it cannot drift.
def _read(name):
    f=os.path.join(ROOT,name)
    return open(f).read() if os.path.exists(f) else ""
_rec=_read("PROVIDER-RECIPES.md"); _secmd=_read("SECURITY.md"); _rel=_read("RELEASE-CHECKLIST.md")
check("provider recipes exist with 4 providers", all(x in _rec for x in ("api.openai.com","api.anthropic.com","api.mistral.ai","generativelanguage.googleapis.com")))
check("second upstream default keeps bare paths", '"default": true' in _rec and "bare paths" in _rec)
# Gemini native SDK sends x-goog-api-key, reads no base-URL env, and
# GOOGLE_API_KEY beats GEMINI_API_KEY (checked 2026-12-28). Recipe must
# name the header + both traps; README style list must include it.
check("gemini recipe x-goog-api-key + env traps",
      "x-goog-api-key" in _rec and "GOOGLE_API_KEY" in _rec
      and "x-goog-api-key" in README)
# Azure has two shapes (Microsoft Learn checked 2026-12-28): legacy
# AzureOpenAI deployment path + api-version query + api-key header, and
# v1 OpenAI() client with base_url .../openai/v1/ and no api-version.
# Neither fits the generic OpenAI recipe; both must be named.
check("azure recipe both shapes + deployment trap",
      "openai.azure.com" in _rec and "/openai/deployments/" in _rec
      and "/openai/v1" in _rec and "deployment name" in _rec)
# OpenAI-compatible bases can carry a path prefix before /v1 (Groq
# api.groq.com/openai/v1, OpenRouter openrouter.ai/api/v1; provider
# docs checked 2026-12-28). Copying the OpenAI recipe with host-only
# upstream drops the prefix: first call 404s while doctor is green.
# Recipe must put the prefix on --upstream, keep allow/base at /v1.
check("groq/openrouter prefix on upstream, not dropped",
      "api.groq.com/openai" in _rec and "openrouter.ai/api" in _rec
      and "path prefix" in _rec)
check("recipes honest: Mistral proven live, others not yet", "Mistral recipe is proven live against the real" in _rec and "not yet proven against a real" in _rec)
check("recipes deny-all enroll + caps + streaming", all(x in _rec for x in ("operator_revoke.py allow","--budget-total-usd","stream")))
# OpenAI SDK appends only /chat/completions to its base, so the recipe
# and quickstart must carry =/v1 or the first real call 403s.
check("openai recipe base carries /v1", "--base-as OPENAI_BASE_URL=/v1" in _rec and "--base-as OPENAI_BASE_URL=/v1" in README)
# Mistral Python SDK reads no MISTRAL_BASE_URL env (docs.mistral.ai/PyPI
# checked 2026-12-28): only server_url= in code. Recipe must say so and
# show the one line, or the dummy goes straight to api.mistral.ai.
check("mistral recipe server_url one-liner, env alone insufficient",
      'server_url=os.environ["MISTRAL_BASE_URL"]' in _rec
      and "does not read" in _rec and "MISTRAL_BASE_URL" in _rec)
# Anthropic SDKs since 2026-10-21 send ANTHROPIC_API_KEY as Bearer, not
# x-api-key (platform.claude.com migration guide checked 2026-12-28);
# x-api-key is the legacy fallback. Recipe/README must say current shape.
check("anthropic recipe current Bearer shape, x-api-key legacy",
      "Authorization: Bearer" in _rec and "legacy" in _rec.lower()
      and "ANTHROPIC_AUTH_TOKEN" in _rec)
check("SECURITY.md private report, never public secret", "do not open a public issue" in _secmd.lower() and "real key" in _secmd.lower())
_lic=_read("LICENSE")
check("LICENSE MIT, Gilang Adam 2026, standard text",
      _lic.startswith("MIT License")
      and "Copyright (c) 2026 Gilang Adam" in _lic
      and "Permission is hereby granted, free of charge" in _lic
      and 'THE SOFTWARE IS PROVIDED "AS IS"' in _lic)
check("docs name MIT license, none claims no LICENSE",
      "MIT" in _rel and "[x] LICENSE" in _rel
      and "no LICENSE" not in _rel and "no release or LICENSE" not in _secmd
      and "LICENSE" in README and "MIT" in README)
check("README links adoption docs", all(x in README for x in ("PROVIDER-RECIPES.md","SECURITY.md","RELEASE-CHECKLIST.md")))
# Public checklist must not contradict the proven README (fresh-host live
# 2026-12-28, 38 suites): a stranger reading stale blockers is misled.
_rel_flat=" ".join(_rel.split())
check("release checklist fresh-install done live, not pending",
      "fresh host 2026-12-28" in _rel_flat
      and "run pending" not in _rel_flat
      and "[x] Stranger fresh-install" in _rel_flat)
check("release checklist suite count current", "38/38" in _rel and "37/37" not in _rel)
# Support surface: issue form asks for audit request_id and warns never
# to paste keys, so the first external report cannot leak a secret.
_tpl=_read(".github/ISSUE_TEMPLATE/bug_report.yml")
check("issue template asks request_id, never keys",
      "request_id" in _tpl and "never" in _tpl.lower() and "real key" in _tpl.lower())

# Local submission draft (excluded from the public repo, so absent for a
# stranger) must not contradict the proven README: fresh-host install is
# live-proven 2026-12-28 with an echo upstream, real-provider Mistral
# proof live 2026-12-29, still no external operator. Guarded only when
# the draft is present.
_sub=_read("SUBMISSION-DRAFT.md")
_sub_flat=" ".join(_sub.split())
check("submission draft fresh-host live, not local-only (when present)",
      not _sub or ("proven live on a fresh host" in _sub_flat
                   and "still local-only (the demo cluster predates it)" not in _sub_flat
                   and "external operator has installed it yet" in _sub_flat
                   and "real Mistral" in _sub_flat
                   and "no real-provider call has been made yet" not in _sub_flat))


# Proof index says "check it yourself" but never gave the command: a
# stranger must be able to run the whole suite from the README alone.
check("README proof index gives suite run command",
      "python3 scripts/run_tests.py" in README
      and "no network" in README.split("## Proof index",1)[1].split("## Layout",1)[0])

# Demo storyboard (local only, guarded when present): the 2:55 closing
# row must match the demo close frame -- fresh-host install proven live
# 2026-12-28 (echo upstream, not re-staged on camera) plus the real
# Mistral proof 2026-12-29 -- or the spoken
# closing undersells/mismatches the frame Gilang films on 30 Dec.
_story=_read("DEMO-STORYBOARD.md")
_story_flat=" ".join(_story.split())
check("storyboard closing matches close frame (when present)",
      not _story or ("fresh host" in _story_flat
                     and "not re-staged" in _story_flat
                     and "echo upstream" in _story_flat
                     and "Mistral" in _story_flat))

# Generated filming artifacts (rehearsal operator page, demo frames)
# land in the repo root by default; they must be gitignored or a
# filming-day rehearsal leaves untracked HTML a selected-file push
# could sweep up.
_gi = _read(".gitignore")
check("generated filming artifacts gitignored",
      "rehearsal-operator.html" in _gi and "demo.html" in _gi)

print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
