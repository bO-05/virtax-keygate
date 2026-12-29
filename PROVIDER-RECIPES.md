# Provider recipes — real APIs through Keygate

Vault/Infisical/Doppler hand the real key to the machine; copy the
machine, copy the key. Keygate keeps the real key on the host: the
machine holds a dummy, the gateway checks who asks and injects the
real key only into allowlisted calls. Below is the shortest path per
provider. Every command here was render-checked 2026-12-28
(`fresh_cluster.py` exits 0, deny-all registration in the file).

Honest label: the **Mistral recipe is proven live against the real
provider** (2026-12-29, mistral-small-latest through a dummy-only
machine: stream 200, fork parent-dummy 403, fork own dummy 200,
revoke 403, dollar cap 429; see README proof index). The other
recipes are render-checked only, not yet proven against a real
provider. Treat a first run as a proof, with a capped key you can
delete.

## The shape, once

1. Render (pick your provider block below), rehearse, secret store,
   `virtax-install up` — README "Operator: fresh cluster" steps 1–4.
   Put the provider key in the write-only store as `REAL_SECRET`;
   never in `cluster.toml`, chat, or the machine.
2. Machine with `--service keygate-agent1 --egress eth0=none`.
   Inside: `keygate whoami` → `allowed: false` (deny-all default).
3. Enroll from the host: `operator_revoke.py allow <mch_...>`
   (same for every fork; a fork presenting the parent dummy gets
   `403 token_bound_to_other_machine`, then enrolls for its own).
4. Inside: `keygate doctor --wait`, then run your app with the dummy:
   `keygate run --as <SDK_KEY_ENV> --base-as <SDK_BASE_ENV> -- <app>`.
5. Stop spend any time: `operator_revoke.py revoke <mch_...>` from
   the host, or let the dollar cap stop it. Caps below are flat
   per-call estimates you set, not provider billing truth — set
   `--cost-per-call-usd` near your real average call, keep
   `--budget-total-usd` as the fork-proof ceiling.

## OpenAI-style (Bearer)

    python3 scripts/fresh_cluster.py --ssh op@myhost --at 10.0.0.5 \
        --upstream https://api.openai.com \
        --allow POST:/v1/chat/completions --allow POST:/v1/responses \
        --cost-per-call-usd 0.01 --budget-per-machine-usd 1 \
        --budget-total-usd 5 --budget-window-seconds 86400 \
        --out cluster.toml
    # inside the machine, after enroll:
    keygate run --as OPENAI_API_KEY --base-as OPENAI_BASE_URL=/v1 -- python app.py

The `=/v1` matters: the OpenAI SDK appends only `/chat/completions`
to its base URL (its own default base ends `/v1`), so a bare gateway
base would send `POST /chat/completions` into the `/v1/...` allowlist
and the first call would 403 while `keygate doctor` is green.
The Anthropic SDK appends `/v1/...` itself and reads
`ANTHROPIC_BASE_URL`, so its recipe below keeps the bare base.
Mistral also appends `/v1/...`, but its Python SDK does not read a
base-URL env var at all — see the one code line in its recipe.

Streaming chat (`stream: true`) passes through chunk by chunk;
first token arrives before the upstream finishes (proven live
against echo SSE 2026-12-27).

### OpenAI-compatible with a path prefix (Groq, OpenRouter)

Some OpenAI-compatible bases carry a path prefix before `/v1`:
Groq is `https://api.groq.com/openai/v1`, OpenRouter is
`https://openrouter.ai/api/v1` (provider docs checked 2026-12-28).
Copying the OpenAI block with a host-only `--upstream` drops that
prefix, so the first call 404s at the provider while
`keygate doctor` is green. Put the prefix on `--upstream` (without
the trailing `/v1`); the allowlist and the in-machine base stay
exactly as above:

    # Groq (OpenRouter: --upstream https://openrouter.ai/api)
    python3 scripts/fresh_cluster.py --ssh op@myhost --at 10.0.0.5 \
        --upstream https://api.groq.com/openai \
        --allow POST:/v1/chat/completions \
        --cost-per-call-usd 0.01 --budget-per-machine-usd 1 \
        --budget-total-usd 5 --budget-window-seconds 86400 \
        --out cluster.toml
    # inside the machine, after enroll (env name = what your SDK reads:
    # OPENAI_API_KEY for the OpenAI SDK, GROQ_API_KEY / OPENROUTER_API_KEY
    # for the native SDKs):
    keygate run --as OPENAI_API_KEY --base-as OPENAI_BASE_URL=/v1 -- python app.py

The gateway joins upstream + path, so the provider sees
`POST /openai/v1/chat/completions` (Groq) or
`POST /api/v1/chat/completions` (OpenRouter) with the real key
injected as Bearer; the dummy never leaves the machine. Proven in
the local interop suite (`tests/test_interop.py`, prefix join),
not yet against Groq/OpenRouter themselves.

## Anthropic (Bearer today, x-api-key legacy)

    python3 scripts/fresh_cluster.py --ssh op@myhost --at 10.0.0.5 \
        --upstream https://api.anthropic.com \
        --allow POST:/v1/messages \
        --cost-per-call-usd 0.01 --budget-per-machine-usd 1 \
        --budget-total-usd 5 --budget-window-seconds 86400 \
        --out cluster.toml
    keygate run --as ANTHROPIC_API_KEY --base-as ANTHROPIC_BASE_URL -- python app.py

Current Anthropic SDKs (API version 2026-10-21 onward,
platform.claude.com migration guide checked 2026-12-28) send
`ANTHROPIC_API_KEY` as `Authorization: Bearer <key>`, not
`x-api-key`; `x-api-key` is now the legacy fallback, and the Claude
API accepts the real key in either header. Keygate handles both:
the dummy may arrive in either style and the real key is injected
back in that same style, `anthropic-version` forwarded (x-api-key
shape proven live 2026-12-26 against echo; Bearer shape covered by
`tests/test_interop.py`). One trap: if `ANTHROPIC_AUTH_TOKEN` is
also set in the machine environment, unset it — the SDK holds one
credential, and a leftover auth token is not the dummy Keygate
issued, so calls would fail identity checks while `doctor` is green.

## Mistral (Bearer, native chat completions)

    python3 scripts/fresh_cluster.py --ssh op@myhost --at 10.0.0.5 \
        --upstream https://api.mistral.ai \
        --allow POST:/v1/chat/completions \
        --cost-per-call-usd 0.01 --budget-per-machine-usd 1 \
        --budget-total-usd 5 --budget-window-seconds 86400 \
        --out cluster.toml
    keygate run --as MISTRAL_API_KEY --base-as MISTRAL_BASE_URL -- python app.py

One code line is required: the Mistral Python SDK does not read
`MISTRAL_BASE_URL` (or any base-URL env var; Mistral docs/PyPI
checked 2026-12-28) — without this, your app calls
`api.mistral.ai` directly with the dummy and fails while
`keygate doctor` is green:

    import os
    from mistralai import Mistral
    client = Mistral(api_key=os.environ["MISTRAL_API_KEY"],
                     server_url=os.environ["MISTRAL_BASE_URL"])

Cheapest proof model: `mistral-small-latest` ($0.15 input / $0.60
output per million tokens, Mistral pricing checked 2026-12-28; the
proof prompt with `max_tokens: 16` costs a fraction of a cent).
Mistral-native differences the harness already handles: validation
errors are 422 (a rejected `stream_options` is retried without it,
usage still arrives in the final chunk) and `delta.content` can be
a list of text parts. Not yet run against the real Mistral API.

## Gemini (x-goog-api-key)

    python3 scripts/fresh_cluster.py --ssh op@myhost --at 10.0.0.5 \
        --upstream https://generativelanguage.googleapis.com \
        --allow POST:/v1beta/models/ \
        --cost-per-call-usd 0.01 --budget-per-machine-usd 1 \
        --budget-total-usd 5 --budget-window-seconds 86400 \
        --out cluster.toml
    keygate run --as GEMINI_API_KEY --base-as GEMINI_BASE_URL -- python app.py

The native google-genai SDK sends the key in an `x-goog-api-key`
header (checked 2026-12-28); the gateway accepts the dummy there
and injects the real key in the same header. Two traps, both fail
while `keygate doctor` is green: the SDK reads no base-URL env var,
so pass it in code, and it reads `GOOGLE_API_KEY` before
`GEMINI_API_KEY`, so a leftover `GOOGLE_API_KEY` silently replaces
the dummy — unset it.

    import os
    from google import genai
    from google.genai import types
    client = genai.Client(
        api_key=<redacted>["GEMINI_API_KEY"],
        http_options=types.HttpOptions(
            base_url=os.environ["GEMINI_BASE_URL"]))

The allowlist prefix covers every model name under
`/v1beta/models/`; narrow it to one model path if you want only
that model reachable. Key-in-query-string (`?key=`) REST calls are
not accepted — header only, so the dummy never lands in a URL.

## Azure OpenAI (v1 Bearer, or legacy api-key deployment path)

Azure is not the generic OpenAI recipe with a different host
(Microsoft Learn checked 2026-12-28): your resource name is in the
upstream host, `model=` takes your **deployment name**, not the
model name, and there are two client shapes. Pick one shape; the
render below allowlists both so either client works.

    python3 scripts/fresh_cluster.py --ssh op@myhost --at 10.0.0.5 \
        --upstream https://YOUR-RESOURCE.openai.azure.com \
        --allow POST:/openai/v1/chat/completions \
        --allow POST:/openai/v1/responses \
        --allow POST:/openai/deployments/ \
        --cost-per-call-usd 0.01 --budget-per-machine-usd 1 \
        --budget-total-usd 5 --budget-window-seconds 86400 \
        --out cluster.toml

Current shape (v1 API): plain `OpenAI()` client, no `api-version`.
Inside the machine, after enroll:

    keygate run --as OPENAI_API_KEY --base-as OPENAI_BASE_URL=/openai/v1 -- python app.py

The `=/openai/v1` is the Azure twin of the OpenAI `=/v1` trap: the
SDK appends only `/chat/completions`, so a bare or `/v1` base 403s
against the `/openai/v1/...` allowlist while `doctor` is green.
The dummy arrives as Bearer and the real key is injected as Bearer.

Legacy shape: `AzureOpenAI(azure_endpoint=..., api_version=...)`
posts `/openai/deployments/<deployment>/chat/completions` with an
`api-version` query and the key in an `api-key` header. Point
`azure_endpoint` at the gateway (`http://169.254.169.254`, or your
`KEYGATE_URL`), pass the dummy as `api_key` — for example
`keygate run --as AZURE_OPENAI_API_KEY -- python app.py` with the
endpoint and version read from your own env in code. The gateway
forwards path and query unchanged and injects the real key in
`api-key`. Narrow `/openai/deployments/` to one deployment path if
only that deployment should be reachable. Entra ID / managed
identity token-provider auth is not a static key and does not go
through Keygate; use a resource API key as `REAL_SECRET`.

## Several providers, one dummy

Name each upstream in config (`upstreams`: name, URL, `secret_env`,
own allowlist); the machine picks by base-URL path
(`http://169.254.169.254/openai`, `.../anthropic`), same dummy.
Proven live 2026-12-26 with two echo upstreams; see README
"Many APIs, one dummy".

## Prove it against your provider (one command)

    python3 scripts/provider_proof.py --local-fake
    # inside the enrolled machine, real key only in the secret store:
    keygate run --as KEYGATE_TOKEN -- keygate-provider-proof \
        --live --model <your-model> --json proof.json

Local-fake proves the harness (deny-all enroll, streaming, fork
copied-dummy denied, fork own dummy, revoke, dollar cap). Live
streams one small real call and measures first-token time and usage;
add `--price-input-per-mtok <usd> --price-output-per-mtok <usd>`
(both, or neither) and the proof JSON also records the estimated
provider cost from the reported usage — unknown usage stays unknown
cost, never $0;
the fork/revoke/cap host steps are listed in its JSON report. On a
TLS gateway, `--live` honours `KEYGATE_CA` (or the embedded
`ca.pem`) exactly like the CLI — no extra flag, and an unreachable
gateway is a plain sentence with the doctor hint, not a traceback.
If you added the provider as a named second upstream (the safe way),
mark your existing upstream `"default": true` in the `upstreams` list:
bare paths (`/v1/...`) keep routing to it unchanged, named paths win,
and existing machines need no base-URL change. Then add
`--upstream <name>` so the proof calls `/<name>/v1/...` instead of the
bare path. Without a default, a bare path is 403 `unknown_upstream`.

## What a recipe does not give you

No teams/RBAC, no HA/multi-node, no transparent interception
(programs must use the gateway base URL; egress `none` makes it
the only way out). A dummy inside its own machine can still spend
on allowlisted routes within caps — Keygate protects key material,
not key use. Full limits: README "Honest limits".
