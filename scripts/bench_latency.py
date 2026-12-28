#!/usr/bin/env python3
"""Measure what Keygate adds, from inside a machine (or anywhere the
gateway answers). Stdlib only; prints p50/p95, never prints the token.

  KEYGATE_URL=http://169.254.169.254 \
  KEYGATE_TOKEN_FILE=/tmp/keygate-token \
  python3 scripts/bench_latency.py [--n 50] [--path /v1/charges]

whoami/check isolate gateway overhead (identity + checks, no upstream);
the allowlisted path adds the upstream round trip. Compare against a
cloud secret manager's fetch-before-use or a per-request token exchange:
those pay a WAN round trip before the real call even starts. Keygate's
identity check is a unix-socket call on the host, so the whole gateway
leg should stay in single-digit milliseconds on the fabric.
"""
import argparse, os, ssl, statistics, sys, time
import urllib.request, urllib.error

def timed(fn, n):
    samples = []
    for _ in range(n):
        t0 = time.time()
        fn()
        samples.append((time.time() - t0) * 1000)
    samples.sort()
    p50 = statistics.median(samples)
    p95 = samples[min(len(samples) - 1, int(len(samples) * 0.95))]
    return p50, p95, samples[0], samples[-1]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--path", default="/v1/charges",
                    help="allowlisted upstream path to time through the gateway")
    args = ap.parse_args()
    base = os.environ.get("KEYGATE_URL", "http://169.254.169.254").rstrip("/")
    token = ""
    tf = os.environ.get("KEYGATE_TOKEN_FILE", "/tmp/keygate-token")
    if tf and os.path.exists(tf):
        token = open(tf).read().strip()
    ctx = None
    if base.startswith("https") and os.environ.get("KEYGATE_CA"):
        ctx = ssl.create_default_context(cafile=os.environ["KEYGATE_CA"])

    def call(path, auth=False):
        req = urllib.request.Request(base + path)
        if auth and token:
            req.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
                r.read()
                return r.status, r.headers.get("X-Keygate-Elapsed-Ms")
        except urllib.error.HTTPError as e:
            e.read()
            return e.code, e.headers.get("X-Keygate-Elapsed-Ms")

    print(f"gateway {base} n={args.n} token={'present' if token else 'absent'}")
    for label, path, auth in (("whoami (identity only)", "/keygate/whoami", False),
                              ("check (identity+token)", "/keygate/check", True),
                              (f"forward {args.path}", args.path, True)):
        status, elapsed = call(path, auth)  # warm-up + sanity
        p50, p95, lo, hi = timed(lambda: call(path, auth), args.n)
        print(f"{label:28s} status={status} p50={p50:6.1f}ms p95={p95:6.1f}ms "
              f"min={lo:6.1f}ms max={hi:6.1f}ms gateway_elapsed_last={elapsed}ms")
    return 0

if __name__ == "__main__":
    sys.exit(main())
