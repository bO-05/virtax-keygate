#!/usr/bin/env python3
"""Operate a Keygate cluster.toml: status, upgrade, rollback.

One command each, dry-run first, never prints config values or payloads
(hashes and service names only):

  python3 scripts/deploy.py --cluster ~/native/cluster.toml status
  python3 scripts/deploy.py --cluster ~/native/cluster.toml upgrade --dry-run
  python3 scripts/deploy.py --cluster ~/native/cluster.toml upgrade \
      --guest-name keygate-agent7 --apply
  python3 scripts/deploy.py --cluster ~/native/cluster.toml rollback \
      --to ~/native/cluster.toml.bak-20261226-193000 --apply

upgrade swaps the host-service gateway's embedded code for src/keygate.py
(byte-exact, TOML re-parsed before anything is written) and, with
--guest-name, appends a fresh versioned guest service embedding the
current agent + CLI. A guest name that already exists with stale code is
refused: kept service files do not update in place, so ship a new name.
Every write backs the old cluster.toml up beside itself first
(cluster.toml.bak-<timestamp>, never overwritten) and replaces atomically.
--apply then runs `virtax-install up <cluster.toml>`; if that fails, the
exact rollback command is printed. Without --apply nothing is deployed,
only the file changes (or, with --dry-run, not even that).

Fresh-cluster assembly (worker, secret store, machine) is still operator
work; this tool owns the upgrade/rollback loop after first deploy.
"""
import argparse, base64, gzip, hashlib, os, pathlib, re, shutil, subprocess, sys, time, tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_guest_service  # noqa: E402

PAYLOAD = re.compile(
    r"(gzip\.decompress\()?base64\.b64decode\('([A-Za-z0-9+/=]+)'\)(?(1)\))")
# Embedded code is gzip+base64: plain base64 of the gateway outgrew the
# 128 KiB single-argument limit and the host service died with
# "Argument list too long" live 2026-12-27. Plain payloads still read.
# The conditional closing paren matters: without it, upgrading an
# already-gzip payload left the outer decompress paren behind and the
# host service crash-looped on SyntaxError live 2026-12-27.


def encode_payload(code):
    return base64.b64encode(gzip.compress(code, 9, mtime=0)).decode()


def decode_match(m):
    raw = base64.b64decode(m.group(2))
    return gzip.decompress(raw) if m.group(1) else raw


def die(msg):
    print(f"✗ {msg}", file=sys.stderr)
    raise SystemExit(2)


def sha(b):
    return hashlib.sha256(b).hexdigest()[:12]


def load_cluster(path):
    if not path.exists():
        die(f"no cluster file at {path} — pass --cluster PATH to your cluster.toml")
    text = path.read_text()
    try:
        parsed = tomllib.loads(text)
    except Exception as e:
        die(f"{path} does not parse as TOML ({e}); fix it before deploying")
    cluster = parsed.get("cluster", {})
    hosts = [h for h in cluster.get("host_services", []) if h.get("name") == "keygate"]
    if not hosts:
        die(f"{path} has no host service named 'keygate'; nothing to operate on")
    cmd = " ".join(str(c) for c in hosts[0].get("command", []))
    m = PAYLOAD.search(cmd)
    if not m:
        die("keygate host service command carries no embedded code payload")
    code = decode_match(m)
    if b"Keygate host-service gateway" not in code[:400]:
        die("keygate host payload is not the Keygate gateway; refusing to touch it")
    return text, parsed, code


def guest_state(parsed):
    """[(name, in_sync)] — in_sync if embedded agent+CLI match src/ today."""
    want = []
    for fn in ("guest_agent.py", "keygate_cli.py"):
        want.append(encode_payload((ROOT / "src" / fn).read_bytes()))
    out = []
    for g in parsed.get("cluster", {}).get("guest_services", []):
        cmd = " ".join(str(c) for c in g.get("command", []))
        out.append((g.get("name", "?"), all(w in cmd for w in want)))
    return out


def backup(path, label=""):
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dst = path.with_name(path.name + f".bak-{label}{stamp}")
    n = 1
    while dst.exists():
        n += 1
        dst = path.with_name(path.name + f".bak-{label}{stamp}-{n}")
    shutil.copy2(path, dst)
    return dst


def atomic_write(path, text):
    tmp = path.with_name(path.name + ".tmp-deploy")
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def apply(cluster_path, rollback_hint, installer=None):
    installer = installer or os.environ.get("VIRTAX_INSTALL") or shutil.which("virtax-install")
    if not installer:
        die("virtax-install not on PATH — pass --virtax-install PATH or set VIRTAX_INSTALL; "
            "cluster.toml was written but not applied")
    print(f"applying: {installer} up {cluster_path.name} (in {cluster_path.parent})")
    rc = subprocess.run([installer, "up", cluster_path.name],
                        cwd=cluster_path.parent).returncode
    if rc != 0:
        print(f"✗ virtax-install up failed rc={rc}. Roll back with:\n  {rollback_hint}",
              file=sys.stderr)
        raise SystemExit(rc)
    print("✓ virtax-install up ok — verify in a machine: keygate doctor --wait")


def cmd_status(a):
    _, parsed, code = load_cluster(a.cluster)
    src = (ROOT / "src" / "keygate.py").read_bytes()
    print(f"gateway: deployed {sha(code)}  src {sha(src)}  "
          + ("IN SYNC" if code == src else "DRIFT — run upgrade"))
    for name, sync in guest_state(parsed):
        print(f"guest {name}: " + ("agent+CLI in sync" if sync else "stale — ship a new --guest-name"))
    baks = sorted(a.cluster.parent.glob(a.cluster.name + ".bak-*"), key=lambda b: b.stat().st_mtime)
    print(f"backups: {len(baks)}" + (f" (latest {baks[-1].name})" if baks else ""))


def cmd_upgrade(a):
    text, parsed, code = load_cluster(a.cluster)
    src = (ROOT / "src" / "keygate.py").read_bytes()
    guests = dict(guest_state(parsed))
    if a.guest_name and a.guest_name in guests and not guests[a.guest_name]:
        die(f"guest service {a.guest_name} exists with stale code and kept files "
            f"do not update in place — pick a new versioned --guest-name")
    new_text = text
    # replace the exact payload span whose bytes are the gateway code;
    # also converts a plain-base64 payload to gzip form (arg-limit fix)
    for m in PAYLOAD.finditer(text):
        if decode_match(m) == code and not (code == src and m.group(1)):
            span = (f"gzip.decompress(base64.b64decode('{encode_payload(src)}'))")
            new_text = text[:m.start()] + span + text[m.end():]
            new_text = new_text.replace("import base64;exec(",
                                        "import base64,gzip;exec(", 1)
            break
        if code == src and m.group(1):
            break  # already gzip form and in sync: nothing to convert
    else:
        die("gateway payload not found in cluster text; refusing a blind edit")
    add_guest = bool(a.guest_name) and a.guest_name not in guests
    if add_guest:
        new_text += make_guest_service.snippet(a.guest_name, a.ca)
    # verify before writing anything
    try:
        check = tomllib.loads(new_text)
    except Exception as e:
        die(f"edited cluster.toml would not parse ({e}); nothing written")
    host = [h for h in check["cluster"]["host_services"] if h.get("name") == "keygate"][0]
    got = decode_match(PAYLOAD.search(" ".join(map(str, host["command"]))))
    if got != src:
        die("edited gateway payload is not byte-exact src/keygate.py; nothing written")
    try:
        compile(host["command"][-1], "<gateway-command>", "exec")
    except SyntaxError as e:
        die(f"edited gateway command does not compile ({e}); nothing written")
    print(f"gateway: {sha(code)} -> {sha(src)}" + (" (already in sync)" if code == src else ""))
    if a.guest_name:
        print(f"guest {a.guest_name}: " + ("append new versioned service" if add_guest
                                           else "already present, in sync"))
    if new_text == text:
        print("✓ nothing to change")
        return
    if a.dry_run:
        print("dry-run: nothing written. Re-run without --dry-run to upgrade.")
        return
    bak = backup(a.cluster)
    atomic_write(a.cluster, new_text)
    print(f"✓ upgraded {a.cluster} (backup {bak.name})")
    if a.apply:
        apply(a.cluster, f"python3 scripts/deploy.py --cluster {a.cluster} "
                         f"rollback --to {bak} --apply", a.virtax_install)


def cmd_rollback(a):
    if not a.to.exists():
        die(f"no backup at {a.to}")
    load_cluster(a.to)  # validate target parses and carries a Keygate gateway
    _, _, cur = load_cluster(a.cluster)
    _, _, old = load_cluster(a.to)
    print(f"gateway: {sha(cur)} -> {sha(old)} (from {a.to.name})")
    if a.dry_run:
        print("dry-run: nothing written. Re-run without --dry-run to roll back.")
        return
    bak = backup(a.cluster, label="pre-rollback-")
    atomic_write(a.cluster, a.to.read_text())
    print(f"✓ rolled back {a.cluster} (pre-rollback backup {bak.name})")
    if a.apply:
        apply(a.cluster, f"python3 scripts/deploy.py --cluster {a.cluster} "
                         f"rollback --to {bak} --apply", a.virtax_install)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cluster", type=pathlib.Path, default=pathlib.Path("cluster.toml"),
                    help="path to cluster.toml (default ./cluster.toml)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="deployed vs src hashes, guest sync, backups")
    up = sub.add_parser("upgrade", help="swap gateway code (+ optional new guest service)")
    up.add_argument("--guest-name", help="append this versioned guest service if absent")
    up.add_argument("--ca", help="gateway CA PEM to embed in the new guest service")
    up.add_argument("--dry-run", action="store_true")
    up.add_argument("--apply", action="store_true", help="run virtax-install up after writing")
    up.add_argument("--virtax-install", help="path to virtax-install (default PATH or $VIRTAX_INSTALL)")
    rb = sub.add_parser("rollback", help="restore a cluster.toml.bak-* backup")
    rb.add_argument("--to", type=pathlib.Path, required=True)
    rb.add_argument("--dry-run", action="store_true")
    rb.add_argument("--apply", action="store_true", help="run virtax-install up after writing")
    rb.add_argument("--virtax-install", help="path to virtax-install (default PATH or $VIRTAX_INSTALL)")
    a = ap.parse_args()
    {"status": cmd_status, "upgrade": cmd_upgrade, "rollback": cmd_rollback}[a.cmd](a)
