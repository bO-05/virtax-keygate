#!/usr/bin/env python3
"""Render the cluster.toml variables additions that add a second
upstream to an existing Keygate cluster, validated before printing.

Why: adding a provider (e.g. Mistral) beside the demo upstream used to
mean hand-writing KEYGATE_UPSTREAMS JSON inside the host service
variables table -- one typo and the gateway refuses to start, or the
existing bare paths (/v1/...) die because nothing is marked default.
This renders the exact two additions (existing upstream marked
"default": true so bare paths keep working, new upstream reachable at
/<name>/v1/...), with secrets only as secret-store references, and
validates the result by constructing the real gateway config with
fake secrets in a scrubbed subprocess. No real secret is read, taken
as an argument, or printed.

Example (demo upstream stays default, Mistral joins as second):
  python3 scripts/add_upstream.py \
      --existing-upstream http://127.0.0.1:18080 \
      --existing-allow GET:/v1/charges --existing-allow POST:/v1/charges \
      --name mistral --upstream https://api.mistral.ai \
      --secret-env PROVIDER_SECRET --allow POST:/v1/chat/completions \
      --secret-store sto_...
Merge the printed lines into the keygate host service `variables`
table (keep the existing REAL_SECRET / KEYGATE_OPERATOR_TOKEN / cap
entries), put the provider key in the secret store under the
--secret-env name, then `virtax-install up`. Rollback is removing the
two printed entries and running `virtax-install up` again.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
ENV_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")


def die(msg):
    print(f"add_upstream: {msg}", file=sys.stderr)
    sys.exit(2)


def parse_allow(raw_list, flag):
    allow = []
    for raw in raw_list or []:
        method, sep, prefix = raw.partition(":")
        if not sep or not re.fullmatch(r"[A-Z]{2,10}", method) \
                or not prefix.startswith("/"):
            die(f"{flag} wants METHOD:/prefix (e.g. POST:/v1/chat), "
                f"got {raw!r}")
        allow.append({"method": method, "prefix": prefix})
    if not allow:
        die(f"{flag} is required at least once: an upstream with no "
            "allowlist would forward nothing (or, worse, be widened "
            "by hand later)")
    return allow


def check_url(url, flag):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        die(f"{flag} wants an http(s) URL, got {url!r}")
    if parsed.username or parsed.password:
        die(f"{flag} must not carry userinfo: secrets belong in the "
            "secret store, never in a URL in cluster.toml")
    if parsed.query or parsed.fragment:
        die(f"{flag} must not carry a query or fragment, got {url!r}")
    return url.rstrip("/")


def validate(entries):
    """Construct the real gateway config with fake secrets, scrubbed.

    The subprocess env holds only fakes, so validation can never read
    or leak a real secret from the operator's shell; the gateway's own
    parser is the single source of truth for name/allow/URL rules
    (including plain-http public upstreams refusing to start).
    """
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "KEYGATE_OPERATOR_TOKEN": "fake-operator-token-for-validation"}
    for i, entry in enumerate(entries):
        env[entry["secret_env"]] = f"fake-validation-secret-{i}"
    code = (
        "import json, os, sys, tempfile\n"
        f"sys.path.insert(0, {os.path.join(ROOT, 'src')!r})\n"
        "from keygate import Keygate\n"
        "entries = json.load(sys.stdin)\n"
        "tmp = tempfile.mkdtemp(prefix='kg-add-upstream-')\n"
        "kg = Keygate({'upstreams': entries}, '', worker_sock=None,\n"
        "             audit_path=os.path.join(tmp, 'audit.jsonl'))\n"
        "print(json.dumps([u['name'] for u in kg.upstreams]))\n")
    p = subprocess.run([sys.executable, "-c", code],
                       input=json.dumps(entries),
                       capture_output=True, text=True, env=env)
    if p.returncode != 0:
        die("gateway refuses this config: "
            + (p.stderr.strip().splitlines() or ["unknown error"])[-1])


def main():
    ap = argparse.ArgumentParser(
        description="Render validated KEYGATE_UPSTREAMS variables "
                    "additions for an existing cluster.")
    ap.add_argument("--existing-name", default="demo",
                    help="name for the current upstream (default: demo)")
    ap.add_argument("--existing-upstream", required=True,
                    help="current upstream URL, e.g. http://127.0.0.1:18080")
    ap.add_argument("--existing-secret-env", default="REAL_SECRET",
                    help="env var holding the current secret "
                         "(default: REAL_SECRET)")
    ap.add_argument("--existing-allow", action="append", default=[],
                    metavar="METHOD:/prefix",
                    help="current allowlist entry, repeatable")
    ap.add_argument("--name", required=True,
                    help="new upstream name; becomes the first URL "
                         "path segment, e.g. mistral")
    ap.add_argument("--upstream", required=True,
                    help="new upstream URL, e.g. https://api.mistral.ai")
    ap.add_argument("--secret-env", required=True,
                    help="env var / secret-store name for the new "
                         "secret, e.g. PROVIDER_SECRET (never the value)")
    ap.add_argument("--allow", action="append", default=[],
                    metavar="METHOD:/prefix",
                    help="new upstream allowlist entry, repeatable")
    ap.add_argument("--secret-store",
                    help="secret store id (sto_...) for the store "
                         "reference line; omit to get a placeholder")
    a = ap.parse_args()

    for name, flag in ((a.existing_name, "--existing-name"),
                       (a.name, "--name")):
        if not NAME_RE.fullmatch(name) or name == "keygate":
            die(f"{flag} must be lowercase [a-z][a-z0-9_-]* and not "
                f"'keygate', got {name!r}")
    if a.name == a.existing_name:
        die(f"--name {a.name!r} duplicates the existing upstream name")
    for env_name, flag in ((a.existing_secret_env, "--existing-secret-env"),
                           (a.secret_env, "--secret-env")):
        if not ENV_RE.fullmatch(env_name):
            die(f"{flag} wants an env var NAME like PROVIDER_SECRET, "
                f"got {env_name!r} (never pass the secret value)")
        if env_name == "KEYGATE_OPERATOR_TOKEN":
            die(f"{flag} must not be KEYGATE_OPERATOR_TOKEN: the "
                "operator kill switch must never be injected to a "
                "provider")
    if a.secret_env == a.existing_secret_env:
        die("--secret-env equals --existing-secret-env: the existing "
            "secret would be injected to the new provider on every "
            "call; give the new upstream its own store entry")
    if a.secret_store and not a.secret_store.startswith("sto_"):
        die(f"--secret-store wants a store id (sto_...), "
            f"got {a.secret_store!r}")

    entries = [
        {"name": a.existing_name,
         "upstream": check_url(a.existing_upstream, "--existing-upstream"),
         "secret_env": a.existing_secret_env,
         "allow": parse_allow(a.existing_allow, "--existing-allow"),
         "default": True},
        {"name": a.name,
         "upstream": check_url(a.upstream, "--upstream"),
         "secret_env": a.secret_env,
         "allow": parse_allow(a.allow, "--allow")},
    ]
    validate(entries)

    store = a.secret_store or "sto_..."
    print("# Merge into the keygate host service variables table in")
    print("# cluster.toml, keeping the existing REAL_SECRET,")
    print("# KEYGATE_OPERATOR_TOKEN and dollar-cap entries. The")
    print(f"# existing upstream ({a.existing_name}) is marked default,")
    print(f"# so bare paths keep working; the new one answers at")
    print(f"# /{a.name}/... with only its own secret injected.")
    if not a.secret_store:
        print(f"# Replace sto_... with your secret store id, and put")
        print(f"# the provider key in that store as {a.secret_env} "
              "(never in this file).")
    print(f"{a.secret_env} = {{ store = {json.dumps(store)}, "
          f"name = {json.dumps(a.secret_env)} }}")
    print(f"KEYGATE_UPSTREAMS = {json.dumps(json.dumps(entries))}")
    print("# validated: the real gateway config accepts this exactly "
          "(fake secrets, scrubbed subprocess; no real secret read).")
    print("# Then: virtax-install up, keygate doctor, one bare-path "
          "call,")
    print(f"# one /{a.name}/ call. Rollback: remove the two lines "
          "above and")
    print("# virtax-install up again -- the single-upstream demo "
          "returns as-is.")


if __name__ == "__main__":
    main()
