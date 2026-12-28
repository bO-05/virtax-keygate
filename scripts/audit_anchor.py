#!/usr/bin/env python3
"""External audit anchor: make a wholesale log rewrite detectable.

The hash chain catches edits, deletes, and reordering -- but a host
operator with file access could rewrite the whole audit file
consistently, and the chain alone would call the rewrite OK. An anchor
is the chain head hash + record count at one moment, copied somewhere
that operator cannot rewrite (another repo, object storage, an email).
Later, `verify` requires that exact head to still be the prefix of
today's log, however much it grew since: a rewrite or truncation
breaks the anchor even when the new chain is internally perfect.

An anchor kept only on the same disk proves nothing -- the copy has to
leave the host. Anchor again after audit rotation (the anchor names one
file's chain; a rotated file starts a new chain segment).

  python3 scripts/audit_anchor.py create audit.jsonl --out anchor.json
  python3 scripts/audit_anchor.py verify audit.jsonl anchor.json
  python3 scripts/audit_anchor.py watch audit.jsonl --dir anchors/
      (cron one-shot: verify the previous anchor, then anchor again
       only if the chain grew; sync anchors/ off-host after each run)
"""
import argparse, json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from keygate import verify_audit  # noqa: E402


def _records(path):
    out = []
    with open(path) as f:
        for line in f:
            if line.strip():
                out.append(json.loads(line))
    return out


def create(audit, out, label):
    if os.path.exists(out):
        print(f"anchor file already exists: {out} "
              "(refusing to clobber an anchor copy)", file=sys.stderr)
        return 2
    if not os.path.exists(audit):
        print(f"no audit file: {audit}", file=sys.stderr)
        return 2
    ok, n, err = verify_audit(audit)
    if not ok:
        print(f"audit chain broken ({err}); refusing to anchor it")
        return 1
    if n == 0:
        print("audit file is empty; an anchor of nothing proves nothing")
        return 1
    anchor = _anchor_dict(audit, n, label)
    _write_anchor(out, anchor)
    print(f"anchored {n} records, head {anchor['head_hash'][:16]}... "
          f"-> {out}")
    print("now copy that file somewhere this host's operator cannot "
          "rewrite; on this disk alone it proves nothing")
    return 0


def _anchor_dict(audit, n, label, prev=None):
    recs = _records(audit)
    anchor = {
        "kind": "keygate-audit-anchor",
        "version": 1,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "label": label,
        "records": n,
        "head_hash": recs[-1]["hash"],
        "last_record_ts": recs[-1].get("ts"),
    }
    if prev:
        anchor["prev_anchor_records"] = prev["records"]
        anchor["prev_anchor_head"] = prev["head_hash"]
    return anchor


def _write_anchor(out, anchor):
    with open(out, "x") as f:
        json.dump(anchor, f, indent=2, sort_keys=True)
        f.write("\n")


def watch(audit, directory, label):
    """Cron one-shot: anchor on change only, never over a rewrite."""
    if not os.path.exists(audit):
        print(f"no audit file: {audit}", file=sys.stderr)
        return 2
    os.makedirs(directory, exist_ok=True)
    prev, prev_path = None, None
    for name in sorted(os.listdir(directory)):
        if name.startswith("anchor-") and name.endswith(".json"):
            try:
                cand = json.load(open(os.path.join(directory, name)))
            except Exception:
                print(f"unreadable anchor in {directory}: {name}",
                      file=sys.stderr)
                return 2
            if isinstance(cand, dict) and cand.get("kind") == \
                    "keygate-audit-anchor" and isinstance(
                    cand.get("records"), int) and (
                    prev is None or cand["records"] >= prev["records"]):
                prev, prev_path = cand, os.path.join(directory, name)
    if prev is not None:
        rc = verify(audit, prev_path)
        if rc != 0:
            print("refusing to anchor over a broken previous anchor")
            return rc
    ok, n, err = verify_audit(audit)
    if not ok:
        print(f"audit chain broken ({err}); refusing to anchor it")
        return 1
    if n == 0:
        print("audit file is empty; an anchor of nothing proves nothing")
        return 1
    if prev is not None and prev["records"] == n:
        print(f"unchanged: {n} records, head already anchored in "
              f"{prev_path}")
        return 0
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = os.path.join(directory, f"anchor-{stamp}-{n}.json")
    if os.path.exists(out):
        print(f"anchor file already exists: {out}", file=sys.stderr)
        return 2
    anchor = _anchor_dict(audit, n, label, prev)
    _write_anchor(out, anchor)
    print(f"anchored {n} records, head {anchor['head_hash'][:16]}... "
          f"-> {out}")
    print("sync that directory somewhere this host's operator cannot "
          "rewrite; on this disk alone it proves nothing")
    return 0


def verify(audit, anchor_path):
    try:
        anchor = json.load(open(anchor_path))
    except FileNotFoundError:
        print(f"no anchor file: {anchor_path}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"anchor file is not json: {e}", file=sys.stderr)
        return 2
    if not isinstance(anchor, dict) \
            or anchor.get("kind") != "keygate-audit-anchor" \
            or not isinstance(anchor.get("records"), int) \
            or anchor["records"] < 1 \
            or not isinstance(anchor.get("head_hash"), str) \
            or len(anchor["head_hash"]) != 64:
        print("not a keygate audit anchor", file=sys.stderr)
        return 2
    if not os.path.exists(audit):
        print(f"no audit file: {audit}", file=sys.stderr)
        return 2
    ok, n, err = verify_audit(audit)
    if not ok:
        print(f"ANCHOR BROKEN: audit chain itself is broken ({err})")
        return 1
    if n < anchor["records"]:
        print(f"ANCHOR BROKEN: log has {n} records, anchor pinned "
              f"{anchor['records']} -- truncated or replaced")
        return 1
    recs = _records(audit)
    prefix_head = recs[anchor["records"] - 1]["hash"]
    if prefix_head != anchor["head_hash"]:
        print("ANCHOR BROKEN: the anchored head is not the prefix of "
              "this log -- history before the anchor was rewritten "
              "(the chain alone cannot see this)")
        return 1
    grew = n - anchor["records"]
    print(f"ANCHOR OK: first {anchor['records']} records unchanged "
          f"since {anchor.get('created_at')}, log grew by {grew} "
          f"record{'s' if grew != 1 else ''} after the anchor")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create", help="pin the current chain head")
    c.add_argument("audit")
    c.add_argument("--out", required=True)
    c.add_argument("--label", default=None,
                   help="which host/cluster this anchor is for")
    v = sub.add_parser("verify", help="check a log against an anchor")
    v.add_argument("audit")
    v.add_argument("anchor")
    w = sub.add_parser("watch", help="cron one-shot: anchor on change")
    w.add_argument("audit")
    w.add_argument("--dir", required=True)
    w.add_argument("--label", default=None)
    a = p.parse_args(argv)
    if a.cmd == "create":
        return create(a.audit, a.out, a.label)
    if a.cmd == "watch":
        return watch(a.audit, a.dir, a.label)
    return verify(a.audit, a.anchor)


if __name__ == "__main__":
    sys.exit(main())
