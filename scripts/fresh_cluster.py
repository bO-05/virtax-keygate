#!/usr/bin/env python3
"""Render a complete first cluster.toml with Keygate already in it.

Fresh-cluster assembly used to be operator homework: copy the one-host
template, fix every address in four places, hand-embed the gateway,
append the guest service, wire the secret store. One command now:

  python3 scripts/fresh_cluster.py --ssh op@myhost --at 10.0.0.5 \
      --upstream https://api.example.com --allow GET:/v1/ \
      --secret-store sto_... --out ~/keygate-cluster/cluster.toml

Then `virtax-install up cluster.toml`, create a machine with
`--service keygate-agent1 --egress eth0=none`, and inside it
`keygate doctor --wait`. Secret VALUES are never written to the file:
variables carry only {store, name} references into virtax's write-only
secret store. Without --secret-store the file still renders, but the
gateway refuses to start (empty REAL_SECRET, fail-closed) until the
operator creates the store and adds the variables block this prints.
Refuses to overwrite an existing cluster.toml: that file is the
cluster's identity, use scripts/deploy.py to change a live one.
"""
import argparse, base64, gzip, ipaddress, json, pathlib, re, sys
from urllib.parse import urlparse

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_guest_service  # noqa: E402

METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


def die(msg):
    print(f"✗ {msg}", file=sys.stderr)
    raise SystemExit(2)


def parse_allow(items):
    allow = []
    for item in items or ["GET:/v1/"]:
        method, sep, prefix = item.partition(":")
        if not sep or method.upper() not in METHODS or not prefix.startswith("/"):
            die(f"--allow wants METHOD:/prefix (e.g. GET:/v1/), got {item!r}")
        allow.append({"method": method.upper(), "prefix": prefix})
    return allow


def render(a):
    try:
        ipaddress.IPv4Address(a.at)
    except ValueError:
        die(f"--at wants the host's IPv4 address, got {a.at!r}")
    up = urlparse(a.upstream)
    if up.scheme not in ("http", "https") or not up.hostname:
        die(f"--upstream wants an http(s) URL, got {a.upstream!r}")
    if up.username or up.password:
        die("--upstream must not carry credentials; the real secret "
            "belongs in the secret store, never in cluster.toml")
    # Secure default: the gateway injects the real secret into this
    # call, so plain http to a public host sends the real key in
    # cleartext. http stays for loopback/private/link-local literals
    # and localhost (demo echo, LAN box); anything else needs https
    # or the explicit lab opt-out, which is rendered into the config
    # so the gateway's own startup check agrees.
    if up.scheme == "http" and not getattr(a, "allow_insecure_upstream", False):
        host = (up.hostname or "").lower()
        local = host == "localhost" or host.endswith(".localhost")
        if not local:
            try:
                ip = ipaddress.ip_address(host)
                local = ip.is_loopback or ip.is_private or ip.is_link_local
            except ValueError:
                local = False
        if not local:
            die(f"--upstream {a.upstream!r} is plain http to a public "
                "host: the gateway would send the real secret in "
                "cleartext. Use https://, or pass "
                "--allow-insecure-upstream only for a lab upstream "
                "you control on a network you trust")
    # Secure-default registration: deny-all until the operator enrolls
    # each machine/fork live (operator_revoke.py allow <identity>).
    # Open registration -- any machine that can reach the gateway may
    # mint a dummy and spend -- must be chosen explicitly, never the
    # silent default a stranger copies from the README.
    if getattr(a, "open_registration", False) and getattr(a, "allowed_identity", None):
        die("--open-registration and --allowed-identity contradict: "
            "pick open (any machine may register) or an allowlist")
    for ident in getattr(a, "allowed_identity", None) or []:
        if not ident.strip() or any(c in ident for c in '",\\'):
            die(f"--allowed-identity wants a machine identity, got {ident!r}")
    if a.secret_store and not a.secret_store.startswith("sto_"):
        die(f"--secret-store wants a store id (sto_...), got {a.secret_store!r}")
    allow = parse_allow(a.allow)
    gateway = base64.b64encode(gzip.compress((ROOT / "src" / "keygate.py").read_bytes(), 9, mtime=0)).decode()  # gzip: plain b64 outgrew the 128 KiB arg limit
    cmd = ["/usr/local/bin/python3", "-c",
           f"import base64,gzip;exec(gzip.decompress(base64.b64decode('{gateway}')))"]
    config = {"upstream": a.upstream.rstrip("/"), "allow": allow}
    # Dollar caps are plain variables beside the store references, so a
    # fresh cluster is money-bounded from minute one (forks cannot
    # multiply spend) instead of unbounded until someone edits the file.
    caps = []
    for flag, env, raw in (
            ("--cost-per-call-usd", "KEYGATE_COST_PER_CALL_USD",
             a.cost_per_call_usd),
            ("--budget-per-machine-usd", "KEYGATE_BUDGET_USD_PER_MACHINE",
             a.budget_per_machine_usd),
            ("--budget-total-usd", "KEYGATE_BUDGET_USD_TOTAL",
             a.budget_total_usd),
            ("--budget-window-seconds", "KEYGATE_BUDGET_WINDOW_SECONDS",
             a.budget_window_seconds)):
        if raw is None:
            continue
        try:
            value = float(raw)
        except ValueError:
            die(f"{flag} wants a positive number, got {raw!r}")
        if not (value > 0) or value != value or value in (float("inf"),):
            die(f"{flag} wants a positive number, got {raw!r}")
        caps.append((env, raw))
    if a.budget_window_seconds and not (
            a.budget_per_machine_usd or a.budget_total_usd):
        die("--budget-window-seconds needs a budget to reset: add "
            "--budget-per-machine-usd and/or --budget-total-usd")
    parts = []
    if a.secret_store:
        parts.append(
            "REAL_SECRET = "
            f"{{ store = {json.dumps(a.secret_store)}, name = \"REAL_SECRET\" }}")
        parts.append(
            "KEYGATE_OPERATOR_TOKEN = "
            f"{{ store = {json.dumps(a.secret_store)}, "
            "name = \"KEYGATE_OPERATOR_TOKEN\" }")
    parts += [f"{env} = {json.dumps(raw)}" for env, raw in caps]
    variables = ("variables = { " + ", ".join(parts) + " }\n") if parts else ""
    text = f"""# Keygate on one virtax host, rendered by scripts/fresh_cluster.py.
# Machines hold only a dummy; the gateway host service below injects the
# real secret (from the write-only secret store, never in this file)
# only for allowlisted routes. Keep .virtax-state/ beside this file
# private: it holds the cluster's secrets and the operator API key.
[release]
url = "https://storage.googleapis.com/virtax-releases"
version = "latest"

[cluster]
ssh = {json.dumps(a.ssh)}
at = {json.dumps(a.at)}
name_servers = ["1.1.1.1", "8.8.8.8"]

[[cluster.ranges]]
name = "ports"
use = "ports"
blocks = [{json.dumps(a.at + "/32")}]
only = [{{ from = 30000, to = 32767 }}]

[[cluster.ranges]]
name = "hosts"
use = "hosts"
blocks = [{json.dumps(a.at + "/32")}]

[cluster.worker]
outside = {json.dumps(a.outside)}

[[cluster.host_services]]
name = "keygate"
at = "169.254.169.254"
image = "docker.io/library/python:3.12-slim-bookworm"
command = {json.dumps(cmd)}
config = {{ upstream = {json.dumps(config["upstream"])}, allow = [{", ".join("{ method = " + json.dumps(x["method"]) + ", prefix = " + json.dumps(x["prefix"]) + " }" for x in allow)}]{", allow_insecure_upstream = true" if getattr(a, "allow_insecure_upstream", False) else ""}{"" if getattr(a, "open_registration", False) else ", allowed_identities = [" + ", ".join(json.dumps(i) for i in (getattr(a, "allowed_identity", None) or [])) + "]"} }}
{variables}
[[control]]
name = "ctl-0"

[[worker]]
name = "worker-0"

[worker.storage.pools.local]
file = "/var/lib/virtax/pool.img"
size = {json.dumps(a.pool_size)}

[[ingress]]
name = "ingress-0"
addresses = [{json.dumps(a.at)}]
"""
    text += make_guest_service.snippet(a.guest_name)
    return text


ARG_LIMIT = 100_000  # headroom under the 128 KiB single-argument limit


def self_check(text):
    """Refuse to hand over a cluster file that would die on the host.

    Re-parses the TOML, unpacks every embedded payload (gateway, guest
    agent, CLI), compiles the Python, and checks each command argument
    fits the single-argument limit -- the exact failure that killed the
    host service live 2026-12-27 ("Argument list too long") when plain
    base64 outgrew it. Returns plain summary lines for the operator.
    """
    import tomllib
    try:
        parsed = tomllib.loads(text)
    except Exception as e:
        die(f"self-check: rendered file does not parse as TOML ({e})")
    cluster = parsed.get("cluster", {})
    services = ([("host service", s) for s in cluster.get("host_services", [])]
                + [("guest service", s)
                   for s in cluster.get("guest_services", [])])
    if not cluster.get("host_services") or not cluster.get("guest_services"):
        die("self-check: rendered file is missing its host or guest service")
    lines = []
    for kind, svc in services:
        cmd = svc.get("command") or []
        if not cmd:
            die(f"self-check: {kind} {svc.get('name')!r} has no command")
        biggest = max(len(str(c)) for c in cmd)
        if biggest >= ARG_LIMIT:
            die(f"self-check: {kind} {svc.get('name')!r} command argument "
                f"is {biggest} chars, over the {ARG_LIMIT} safe limit "
                "(128 KiB single-argument limit kills the service)")
        payloads = re.findall(r"'([A-Za-z0-9+/=]{100,})'", " ".join(
            str(c) for c in cmd))
        if not payloads:
            die(f"self-check: {kind} {svc.get('name')!r} embeds no payload")
        for payload in payloads:
            try:
                code = gzip.decompress(base64.b64decode(payload, validate=True))
                compile(code, svc.get("name", kind), "exec")
            except Exception as e:
                die(f"self-check: {kind} {svc.get('name')!r} embedded "
                    f"payload does not unpack/compile ({type(e).__name__})")
        lines.append(f"{kind} {svc.get('name')}: {len(payloads)} embedded "
                     f"payload(s) unpack + compile, biggest argument "
                     f"{biggest} chars")
    host = cluster["host_services"][0]
    for name, value in (host.get("variables") or {}).items():
        if isinstance(value, dict) and set(value) != {"store", "name"}:
            die(f"self-check: variable {name} is not a plain "
                "{store, name} secret reference")
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ssh", required=True,
                    help="how the installer reaches the host: user@address")
    ap.add_argument("--at", required=True, help="the host's IPv4 address")
    ap.add_argument("--upstream", required=True,
                    help="real API base URL the gateway forwards to")
    ap.add_argument("--allow", action="append", metavar="METHOD:/prefix",
                    help="allowlisted route (repeatable; default GET:/v1/)")
    ap.add_argument("--secret-store", default=None,
                    help="write-only secret store id (sto_...) holding "
                         "REAL_SECRET and KEYGATE_OPERATOR_TOKEN")
    ap.add_argument("--cost-per-call-usd", default=None, metavar="USD",
                    help="flat estimated cost charged per allowed call")
    ap.add_argument("--budget-per-machine-usd", default=None, metavar="USD",
                    help="dollar cap per machine identity")
    ap.add_argument("--budget-total-usd", default=None, metavar="USD",
                    help="dollar cap across all machines (forks share it)")
    ap.add_argument("--budget-window-seconds", default=None, metavar="N",
                    help="budget resets itself every N seconds "
                         "(needs a budget flag)")
    ap.add_argument("--allowed-identity", action="append", default=None,
                    metavar="IDENTITY",
                    help="pre-list a machine identity that may register "
                         "(repeatable). Default: deny-all until the "
                         "operator enrolls each machine/fork live with "
                         "KEYGATE_OPERATOR_TOKEN=<operator token> python3 scripts/operator_revoke.py allow <identity>")
    ap.add_argument("--open-registration", action="store_true",
                    help="any machine that can reach the gateway may "
                         "register and spend (bounded by caps). "
                         "Explicit opt-out of the deny-all default")
    ap.add_argument("--allow-insecure-upstream", action="store_true",
                    help="lab only: allow a plain-http public upstream "
                         "(the real secret would travel in cleartext)")
    ap.add_argument("--guest-name", default="keygate-agent1")
    ap.add_argument("--outside", default="eth0",
                    help="host network card machines leave by")
    ap.add_argument("--pool-size", default="32GiB")
    ap.add_argument("--out", default="cluster.toml")
    a = ap.parse_args()
    out = pathlib.Path(a.out)
    if out.exists():
        die(f"{out} already exists — refusing to overwrite a cluster file; "
            "use scripts/deploy.py for a live cluster, or pick a new --out")
    text = render(a)
    checked = self_check(text)  # never hand over a file that dies on the host
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    print(f"✓ wrote {out} (gateway + guest service embedded, "
          "no secret values in the file)")
    for line in checked:
        print(f"✓ self-check: {line}")
    if a.budget_per_machine_usd or a.budget_total_usd:
        print("dollar budget in the file from minute one: "
              + ", ".join(x for x in (
                  f"${a.cost_per_call_usd}/call" if a.cost_per_call_usd else "",
                  f"${a.budget_per_machine_usd}/machine"
                  if a.budget_per_machine_usd else "",
                  f"${a.budget_total_usd} total shared by forks"
                  if a.budget_total_usd else "",
                  f"resets every {a.budget_window_seconds}s"
                  if a.budget_window_seconds else "") if x))
    print("next, in order:\n"
          "1. rehearse before any host sees it: "
          f"python3 scripts/fresh_boot_rehearsal.py --cluster {out}")
    if not a.secret_store:
        print("2. create a write-only secret store on the cluster, put "
              "REAL_SECRET and KEYGATE_OPERATOR_TOKEN (16+ chars) in it, "
              "then add to the keygate host service"
              + (" (merge into the existing variables table, keep the "
                 "budget entries)" if a.budget_per_machine_usd
                 or a.budget_total_usd or a.cost_per_call_usd else "")
              + ":\n"
              '  variables = { REAL_SECRET = { store = "sto_...", '
              'name = "REAL_SECRET" }, KEYGATE_OPERATOR_TOKEN = '
              '{ store = "sto_...", name = "KEYGATE_OPERATOR_TOKEN" } }\n'
              "until then the gateway refuses to start (empty secret, "
              "fail-closed by design), it does not forward empty keys")
    else:
        print("2. secret store already referenced in the file; make sure "
              "REAL_SECRET and KEYGATE_OPERATOR_TOKEN (16+ chars) are in it")
    print("3. virtax-install up cluster.toml   (in the file's directory), "
          "make a machine with --service " + a.guest_name +
          " --egress eth0=none, and inside it: keygate whoami "
          "(note the mch_... id; allowed: false is expected before step 4)")
    if a.open_registration:
        print("4. registration is OPEN (you chose --open-registration): any "
              "machine that can reach the gateway may register and spend, "
              "bounded only by the caps. Re-render without the flag for "
              "deny-all + operator enrollment")
    elif a.allowed_identity:
        print("4. registration allowlist pre-listed: "
              + ", ".join(a.allowed_identity)
              + ". Enroll each new machine/fork live from the host: "
              "KEYGATE_OPERATOR_TOKEN=<operator token> python3 scripts/operator_revoke.py allow <identity> (no restart)")
    else:
        print("4. registration is deny-all by default: no machine can "
              "register or spend until you enroll it from the host with "
              "KEYGATE_OPERATOR_TOKEN=<operator token> python3 scripts/operator_revoke.py allow <identity> (the mch_... id from "
              "virtax / keygate whoami; same for every fork, no restart)")
    print("5. inside the machine: keygate doctor --wait, then "
          "keygate run -- <app> (only a dummy is inside)")


if __name__ == "__main__":
    main()
