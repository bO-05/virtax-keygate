#!/usr/bin/env python3
"""Backup / restore the gateway's durable state, host side.

Vault/Infisical/Doppler survive a lost host because their state is
backed up. Keygate's durable state is two files: the state file
(dummy-token hashes bound to machines, revoked identities, dollar
spend) and the hash-chained audit log (plus rotated archives). This
bundles them with a sha256 manifest so a restore is verifiable, and
refuses -- before touching anything -- to back up or restore a broken
audit chain, corrupt state, or a tampered bundle.

The real secret is never in the bundle: it lives in the secret store,
so a stolen bundle cannot spend. Dummy tokens appear only as their
stored hashes; the bundle is still credential material, so it is
written 0700/0600 and should be copied off-host like a credential.

  python3 scripts/backup_restore.py backup  --out keygate-backup-2026-12-27
  python3 scripts/backup_restore.py verify  --from keygate-backup-2026-12-27
  python3 scripts/backup_restore.py restore --from keygate-backup-2026-12-27 [--force]

State/audit paths default to KEYGATE_STATE / KEYGATE_AUDIT (state
beside audit, like the gateway); override with --state/--audit.
Restore with the gateway stopped; existing targets need --force and
are kept beside themselves as <path>.pre-restore-<timestamp>.
"""
import argparse, glob, hashlib, json, os, re, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from keygate import verify_audit  # noqa: E402

FORMAT = "keygate-backup/1"


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _state_counts(path):
    """Validate state shape the way the gateway loader does; return
    counts or raise ValueError with a plain reason."""
    try:
        data = json.load(open(path))
    except Exception as e:
        raise ValueError(f"state file is not valid JSON ({e})")
    if not isinstance(data, dict) or not isinstance(data.get("bindings"), dict):
        raise ValueError("state file is not {bindings: {...}}")
    return {"bindings": len(data["bindings"]),
            "revoked_identities": len(data.get("revoked_identities") or {}),
            "spend_identities": len(data.get("spend_micro_usd") or {})}


def _write0600(path, data_bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data_bytes)
        f.flush(); os.fsync(f.fileno())


def _check_bundle(bundle):
    """Return (manifest, errors). Verifies manifest shape, every file's
    sha256, the audit chain(s), and the state shape -- read-only."""
    errors = []
    try:
        man = json.load(open(os.path.join(bundle, "manifest.json")))
    except Exception as e:
        return None, [f"no readable manifest.json in {bundle} ({e})"]
    if not isinstance(man, dict) or man.get("format") != FORMAT \
            or not isinstance(man.get("files"), dict) or not man["files"]:
        return None, [f"manifest is not a {FORMAT} bundle"]
    roles = {}
    for name, meta in man["files"].items():
        if name != os.path.basename(name) or name in (".", "..", "manifest.json"):
            errors.append(f"manifest names an unsafe file: {name!r}")
            continue
        if not isinstance(meta, dict) \
                or meta.get("role") not in ("state", "audit", "audit_archive"):
            errors.append(f"{name}: unknown role {meta.get('role')!r}"
                          if isinstance(meta, dict) else f"{name}: bad entry")
            continue
        if meta["role"] in ("state", "audit") and meta["role"] in roles:
            errors.append(f"manifest has two {meta['role']} files")
        roles.setdefault(meta["role"], []).append(name)
        path = os.path.join(bundle, name)
        if not os.path.isfile(path):
            errors.append(f"{name}: missing from bundle")
            continue
        if _sha256(path) != meta.get("sha256"):
            errors.append(f"{name}: sha256 mismatch (tampered or truncated?)")
            continue
        if meta["role"] == "state":
            try:
                _state_counts(path)
            except ValueError as e:
                errors.append(str(e))
        else:
            ok, _n, err = verify_audit(path)
            if not ok:
                errors.append(f"{name}: audit chain broken ({err})")
    for role in ("state", "audit"):
        if role not in roles:
            errors.append(f"manifest has no {role} file")
    return man, errors


def backup(state, audit, out):
    if os.path.exists(out):
        print(f"backup destination already exists: {out} "
              "(refusing to overwrite a backup)", file=sys.stderr)
        return 2
    for label, path in (("state", state), ("audit", audit)):
        if not os.path.isfile(path):
            print(f"no {label} file at {path} (gateway never ran, or "
                  "wrong --state/--audit path)", file=sys.stderr)
            return 2
    try:
        counts = _state_counts(state)
    except ValueError as e:
        print(f"refusing to back up: {e}", file=sys.stderr)
        return 1
    archives = sorted(p for p in glob.glob(audit + ".*")
                      if os.path.isfile(p) and not p.endswith(".tmp"))
    files, audit_records = {}, 0
    sources = [("state", state), ("audit", audit)] + \
        [("audit_archive", p) for p in archives]
    for role, path in sources:
        if role != "state":
            ok, n, err = verify_audit(path)
            if not ok:
                print(f"refusing to back up: audit chain broken in "
                      f"{path} ({err}); fix or quarantine it first -- "
                      "a backup must not launder a broken chain",
                      file=sys.stderr)
                return 1
            audit_records += n
        name = os.path.basename(path)
        if name in files:  # state and audit share a basename: disambiguate
            name = role + "-" + name
        data = open(path, "rb").read()  # hash exactly the bytes written
        files[name] = {"role": role,
                       "sha256": hashlib.sha256(data).hexdigest(),
                       "bytes": len(data), "_data": data}
    tmp = f"{out}.tmp-{os.getpid()}"
    os.makedirs(tmp, mode=0o700)
    try:
        for name, meta in files.items():
            _write0600(os.path.join(tmp, name), meta.pop("_data"))
        man = {"format": FORMAT,
               "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                           time.gmtime()),
               "counts": dict(counts, audit_records=audit_records),
               "files": files,
               "note": "no real secret inside (secret store holds it); "
                       "dummy tokens only as hashes -- still treat as "
                       "credential material, copy off-host"}
        _write0600(os.path.join(tmp, "manifest.json"),
                   (json.dumps(man, indent=2, sort_keys=True) + "\n").encode())
        os.rename(tmp, out)
    except Exception:
        for name in os.listdir(tmp):
            os.unlink(os.path.join(tmp, name))
        os.rmdir(tmp)
        raise
    print(f"✓ backup -> {out}: {counts['bindings']} bindings, "
          f"{counts['revoked_identities']} revoked, "
          f"{counts['spend_identities']} spend records, "
          f"{audit_records} audit records, chain OK, no real secret inside")
    print("now copy that directory off this host; on this disk alone "
          "it does not survive losing the host")
    return 0


def verify(bundle):
    man, errors = _check_bundle(bundle)
    if errors:
        for e in errors:
            print(f"✗ {e}", file=sys.stderr)
        return 1
    c = man.get("counts") or {}
    print(f"✓ bundle OK: created {man.get('created_at', '?')}, "
          f"{c.get('bindings', '?')} bindings, "
          f"{c.get('audit_records', '?')} audit records, "
          "hashes + chain + state shape verified")
    return 0


def restore(bundle, state, audit, force):
    man, errors = _check_bundle(bundle)
    if errors:  # validate everything before touching live files
        for e in errors:
            print(f"✗ refusing to restore: {e}", file=sys.stderr)
        return 1
    targets = {}
    for name, meta in man["files"].items():
        if meta["role"] == "state":
            targets[name] = state
        elif meta["role"] == "audit":
            targets[name] = audit
        else:  # archive: restore beside the audit log, same suffix
            m = re.search(r"\.\d+(-\d+)?$", name)
            suffix = m.group(0) if m else "." + name
            targets[name] = audit + suffix
    existing = [p for p in targets.values() if os.path.exists(p)]
    if existing and not force:
        print("restore targets already exist: " + ", ".join(existing) +
              " (stop the gateway, then re-run with --force; current "
              "files are kept as .pre-restore-<timestamp>)",
              file=sys.stderr)
        return 2
    stamp = int(time.time())
    for name, target in targets.items():
        d = os.path.dirname(os.path.abspath(target))
        os.makedirs(d, exist_ok=True)
        if os.path.exists(target):
            os.replace(target, f"{target}.pre-restore-{stamp}")
        tmp = f"{target}.restore-tmp-{os.getpid()}"
        _write0600(tmp, open(os.path.join(bundle, name), "rb").read())
        os.replace(tmp, target)
    c = man.get("counts") or {}
    print(f"✓ restored from {bundle}: {c.get('bindings', '?')} bindings, "
          f"{c.get('revoked_identities', '?')} revoked, "
          f"{c.get('audit_records', '?')} audit records "
          f"(pre-restore copies kept beside the targets)")
    print("start the gateway and check its startup line: "
          "bindings_loaded and state_status=loaded, then "
          "--verify-audit on the audit log")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    for cmd in ("backup", "verify", "restore"):
        sp = sub.add_parser(cmd)
        if cmd == "backup":
            sp.add_argument("--out", required=True)
        else:
            sp.add_argument("--from", dest="bundle", required=True)
        if cmd != "verify":
            sp.add_argument("--state", default=None)
            sp.add_argument("--audit", default=None)
        if cmd == "restore":
            sp.add_argument("--force", action="store_true")
    args = p.parse_args(argv)
    if args.cmd == "verify":
        return verify(args.bundle)
    audit = args.audit or os.environ.get("KEYGATE_AUDIT", "audit.jsonl")
    state = args.state or os.environ.get("KEYGATE_STATE") or os.path.join(
        os.path.dirname(os.path.abspath(audit)), "keygate-state.json")
    if args.cmd == "backup":
        return backup(state, audit, args.out)
    return restore(args.bundle, state, audit, args.force)


if __name__ == "__main__":
    sys.exit(main())
