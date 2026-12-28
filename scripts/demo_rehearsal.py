#!/usr/bin/env python3
"""Demo rehearsal: the whole fork story in one local command.

Vault/Infisical/Doppler hand the real secret to the machine; copy the
machine, copy the real secret. Keygate never does: the machine holds a
dummy, the gateway outside checks who asks and injects the real key
into allowed calls only, and a fork gets a new dummy.

This runs that story end to end against the real gateway code
(src/keygate.py) with a fake upstream and fake local identities, so the
demo can be rehearsed and regression-checked without a cluster:

    python3 scripts/demo_rehearsal.py --out rehearsal-operator.html

LOCAL REHEARSAL only -- not live-cluster proof. Identities are faked
the same way the local suites fake them (worker_sock=None, so the
gateway binds dummies to the source address; on the real cluster the
virtax worker's WhoIs supplies the machine id on every call). The
secret and operator token below are clearly fake rehearsal values.
Each beat is asserted and timed in plain words; the first failed beat
is named and the exit code is nonzero. The operator page is rendered
from this rehearsal's own audit file, never from sample demo records.
"""
import argparse
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

FAKE_SECRET = "fake-rehearsal-secret-not-real-0123456789"
FAKE_OPERATOR_TOKEN = "fake-rehearsal-operator-token-not-real"
PARENT = "10.64.0.1"   # fake local identity: the parent machine
FORK = "10.64.0.2"     # fake local identity: its fork
HOST = "10.64.0.9"     # the operator, outside both machines


class BeatFailure(Exception):
    def __init__(self, beat, detail):
        super().__init__(f"beat {beat} failed: {detail}")
        self.beat = beat


RELEASE_STREAM = threading.Event()


class FakeUpstream(BaseHTTPRequestHandler):
    """Stands in for the real API: records what auth arrived, returns
    a plain answer that never contains the secret."""
    seen_auth = []

    def do_GET(self):
        FakeUpstream.seen_auth.append(self.headers.get("Authorization", ""))
        if self.path == "/v1/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"data: first-token\n\n")
            self.wfile.flush()
            RELEASE_STREAM.wait(5)
            self.wfile.write(b"data: second-token\n\n")
            self.wfile.flush()
            return
        body = json.dumps({"upstream": "fake-payments",
                           "path": self.path,
                           "charges": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="rehearsal-operator.html",
                    help="where to write the operator page rendered "
                         "from this rehearsal's audit file")
    a = ap.parse_args(argv)

    print("LOCAL REHEARSAL -- real gateway code, fake upstream, fake "
          "local identities; not live-cluster proof.")
    print("Story: fork the machine, not the key.")

    from keygate import Keygate, verify_audit
    import operator_page

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    os.environ["KEYGATE_OPERATOR_TOKEN"] = FAKE_OPERATOR_TOKEN
    tmp = tempfile.mkdtemp(prefix="keygate-rehearsal-")
    audit_path = os.path.join(tmp, "audit.jsonl")
    # Dollar bound for beat 7: $0.10 a call, $0.30 a machine, $0.40
    # gateway-wide. Parent's three allowed calls (beats 1, 5, 6) reach
    # its $0.30 exactly; the fork's one call brings the total to $0.40,
    # so forking cannot multiply the money bound either.
    cfg = {"upstream": f"http://127.0.0.1:{upstream.server_port}",
           "allow": [{"method": "GET", "prefix": "/v1/"}],
           "cost_per_call_usd": 0.10,
           "budget_usd_per_machine": 0.30,
           "budget_usd_total": 0.40,
           "state_path": os.path.join(tmp, "state.json")}

    def call(kg, method, path, headers, body, src):
        # The gateway prints AUDIT lines (hash material included) for
        # the host log; a rehearsal transcript must not carry them.
        with contextlib.redirect_stdout(io.StringIO()):
            return kg.handle(method, path, headers, body, src)

    def beat(n, words, fn):
        start = time.perf_counter()
        try:
            detail = fn()
        except BeatFailure:
            raise
        except Exception as e:  # named beat, never a bare traceback
            raise BeatFailure(n, f"{words}: {e}") from e
        ms = (time.perf_counter() - start) * 1000
        print(f"beat {n}/8 {words} -- {detail} ({ms:.0f} ms)")
        return detail

    def expect(n, cond, detail):
        if not cond:
            raise BeatFailure(n, detail)

    with contextlib.redirect_stdout(io.StringIO()):
        kg = Keygate(cfg, FAKE_SECRET, worker_sock=None,
                     audit_path=audit_path)
    state = {}

    def beat1():
        st, reg = call(kg, "POST", "/keygate/register", {}, b"", PARENT)
        expect(1, st == 200 and reg["dummy_token"].startswith("dmy_"),
               f"parent register got {st}")
        state["parent_dummy"] = reg["dummy_token"]
        state["parent_id"] = reg["identity"]
        st, out = call(kg, "GET", "/v1/charges",
                       {"authorization": "Bearer " + reg["dummy_token"]},
                       b"", PARENT)
        expect(1, st == 200, f"allowed call got {st}: {out}")
        expect(1, FakeUpstream.seen_auth[-1] == "Bearer " + FAKE_SECRET,
               "upstream did not receive the real (fake) secret")
        expect(1, FAKE_SECRET.encode() not in out,
               "real secret came back in the response")
        expect(1, reg["dummy_token"] != FAKE_SECRET
               and FAKE_SECRET not in json.dumps(reg),
               "parent holds more than a dummy")
        return ("parent holds only a dummy, allowed call 200, upstream "
                "saw the real key, answer carries no real key")

    def beat2():
        st, out = call(kg, "GET", "/v1/charges",
                       {"authorization": "Bearer " + state["parent_dummy"]},
                       b"", FORK)
        expect(2, st == 403
               and out.get("code") == "token_bound_to_other_machine",
               f"copied dummy got {st}: {out}")
        return ("fork presenting the parent's copied dummy denied 403 "
                "token_bound_to_other_machine")

    def beat3():
        st, reg = call(kg, "POST", "/keygate/register", {}, b"", FORK)
        expect(3, st == 200 and reg["dummy_token"].startswith("dmy_")
               and reg["dummy_token"] != state["parent_dummy"],
               f"fork register got {st}")
        state["fork_dummy"] = reg["dummy_token"]
        state["fork_id"] = reg["identity"]
        st, out = call(kg, "GET", "/v1/charges",
                       {"authorization": "Bearer " + reg["dummy_token"]},
                       b"", FORK)
        expect(3, st == 200, f"fork own-dummy call got {st}: {out}")
        expect(3, FAKE_SECRET.encode() not in out,
               "real secret came back to the fork")
        return "fork registers its own dummy and its call is allowed 200"

    def beat4():
        st, out = call(kg, "GET", "/admin/keys",
                       {"authorization": "Bearer " + state["fork_dummy"]},
                       b"", FORK)
        expect(4, st == 403
               and out.get("code") == "route_not_allowlisted",
               f"non-allowlisted route got {st}: {out}")
        return ("route not on the allowed list denied 403 "
                "route_not_allowlisted")

    def beat5():
        op = {"authorization": "Bearer " + FAKE_OPERATOR_TOKEN}
        st, out = call(kg, "POST", "/keygate/operator/revoke", op,
                       json.dumps({"identity": state["fork_id"]}).encode(),
                       HOST)
        expect(5, st == 200 and out.get("revoked") is True,
               f"operator revoke got {st}: {out}")
        st, out = call(kg, "POST", "/keygate/register", {}, b"", FORK)
        expect(5, st == 403 and out.get("code") == "identity_revoked",
               f"revoked fork re-register got {st}: {out}")
        st, out = call(kg, "GET", "/v1/charges",
                       {"authorization": "Bearer " + state["fork_dummy"]},
                       b"", FORK)
        expect(5, st == 403 and out.get("code") == "identity_revoked",
               f"revoked fork call got {st}: {out}")
        st, out = call(kg, "GET", "/v1/charges",
                       {"authorization": "Bearer " + state["parent_dummy"]},
                       b"", PARENT)
        expect(5, st == 200, f"parent after fork revoke got {st}: {out}")
        return ("operator revokes the fork: re-register and call denied "
                "403 identity_revoked, parent still allowed 200")

    def beat6():
        st, out = call(kg, "GET", "/v1/stream",
                       {"authorization": "Bearer " + state["parent_dummy"],
                        "accept": "text/event-stream"}, b"", PARENT)
        expect(6, st == 200 and hasattr(out, "__iter__")
               and not isinstance(out, (bytes, dict)),
               f"streaming call got {st}: {type(out)}")
        it = iter(out)
        # Consuming the stream audits the allow (hash material) for the
        # host log; keep it out of the rehearsal transcript, as call()
        # does for ordinary calls.
        with contextlib.redirect_stdout(io.StringIO()):
            first = next(it)
        expect(6, b"first-token" in first and not RELEASE_STREAM.is_set(),
               "first token did not arrive before the upstream finished")
        expect(6, FAKE_SECRET.encode() not in first,
               "real secret in first streamed chunk")
        RELEASE_STREAM.set()
        with contextlib.redirect_stdout(io.StringIO()):
            rest = b"".join(it)
        expect(6, b"second-token" in rest
               and FAKE_SECRET.encode() not in rest,
               "stream did not finish cleanly")
        return ("answer streams: first token arrived before the "
                "upstream finished, second token followed, no real "
                "key in either")

    def beat7():
        st, out = call(kg, "GET", "/v1/charges",
                       {"authorization": "Bearer " + state["parent_dummy"]},
                       b"", PARENT)
        expect(7, st == 429 and out.get("code") == "budget_exceeded",
               f"over-budget call got {st}: {out}")
        expect(7, out.get("spent_usd") == 0.30
               and out.get("budget_usd") == 0.30,
               f"budget amounts wrong: {out}")
        return ("spend stops at the money bound: parent spent its "
                "$0.30 dollar budget ($0.10 a call, fork's spend "
                "counted toward the $0.40 gateway-wide bound), next "
                "call denied 429 budget_exceeded before upstream")

    def beat8():
        ok, n, err = verify_audit(audit_path)
        expect(8, ok, f"audit chain broken: {err}")
        with open(audit_path) as f:
            records = [json.loads(line) for line in f if line.strip()]
        page = operator_page.render(records, chain_ok=ok,
                                    chain_records=n)
        expect(8, state["parent_id"] in page and state["fork_id"] in page,
               "operator page is missing a machine card")
        expect(8, "REVOKED" in page, "operator page shows no REVOKED fork")
        expect(8, "belongs to another machine" in page
               and "not on the allowed list" in page
               and "spent its dollar budget" in page,
               "operator page is missing a plain reason")
        expect(8, "DEMO DATA" not in page,
               "page came from sample demo records, not this rehearsal")
        hashes = [r[k] for r in records for k in ("hash", "prev")
                  if isinstance(r.get(k), str) and len(r[k]) >= 16]
        expect(8, FAKE_SECRET not in page
               and state["parent_dummy"] not in page
               and state["fork_dummy"] not in page
               and not any(h in page for h in hashes)
               and re.search(r"dmy_[A-Za-z0-9_-]{8,}", page) is None,
               "secret, dummy, or hash material reached the page")
        with open(a.out, "w") as f:
            f.write(page)
        return (f"audit chain verifies ({n} records); operator page "
                f"from this rehearsal's audit written to {a.out} -- "
                "both cards, fork REVOKED, plain reasons, no secret, "
                "dummy, or hash on it")

    beats = [
        (1, "parent registers and calls", beat1),
        (2, "fork copies the dummy", beat2),
        (3, "fork gets its own dummy", beat3),
        (4, "fork asks for a route off the list", beat4),
        (5, "operator kills the fork only", beat5),
        (6, "answer streams token by token", beat6),
        (7, "spend hits the dollar bound", beat7),
        (8, "audit and operator page", beat8),
    ]
    try:
        for n, words, fn in beats:
            beat(n, words, fn)
    except BeatFailure as e:
        print(f"REHEARSAL FAILED at beat {e.beat}/8: {e}",
              file=sys.stderr)
        return 1
    finally:
        upstream.shutdown()
    print("All 8 beats passed. LOCAL REHEARSAL only -- the live "
          "cluster still owes its own proof.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
