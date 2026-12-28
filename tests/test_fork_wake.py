#!/usr/bin/env python3
"""Fork/wake safety: concurrent rotations must not leave a revoked token
in the file, and token writes must be atomic + 0600 from creation.

Race before fix: two hook calls (wake + manual `vx machine call`, or two
hooks) run register() in parallel threads. Gateway rotation revokes the
earlier token; if the earlier thread writes its file last, the machine
holds a revoked dummy. Non-atomic open("w") also lets a concurrent reader
see an empty/partial token, and chmod-after-write leaves a window where
the bearer dummy is world-readable."""
import io, json, os, sys, tempfile, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import guest_agent

tmp = tempfile.mkdtemp()
guest_agent.TOKEN_FILE = os.path.join(tmp, "keygate-token")
guest_agent.log = lambda msg: None

issued = []
inflight = [0]
max_inflight = [0]
guard = threading.Lock()

class Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): return False

def fake_urlopen(req, timeout=None, context=None):
    with guard:
        inflight[0] += 1
        max_inflight[0] = max(max_inflight[0], inflight[0])
        n = len(issued) + 1
        tok = f"dmy_{n:064d}"
        issued.append(tok)
    time.sleep(0.2)  # widen the race window
    with guard:
        inflight[0] -= 1
    return Resp(json.dumps({"dummy_token": tok, "identity": "mch_test"}).encode())

guest_agent.urllib.request.urlopen = fake_urlopen
threads = [threading.Thread(target=guest_agent.register, args=(f"hook{i}",))
           for i in range(4)]
for t in threads: t.start()
for t in threads: t.join()

assert max_inflight[0] == 1, f"rotations overlapped: max_inflight={max_inflight[0]}"
final = open(guest_agent.TOKEN_FILE).read()
assert final == issued[-1], f"file holds {final!r}, last issued {issued[-1]!r} (earlier = revoked)"
assert os.stat(guest_agent.TOKEN_FILE).st_mode & 0o777 == 0o600

# Atomic write: a reader during repeated rewrites never sees empty/partial.
stop = []
bad = []
def reader():
    while not stop:
        try:
            data = open(guest_agent.TOKEN_FILE).read()
        except FileNotFoundError:
            continue
        if len(data) != 68:
            bad.append(data)
r = threading.Thread(target=reader); r.start()
for i in range(200):
    guest_agent.write_token(f"dmy_{i:064d}")
stop.append(True); r.join()
assert not bad, f"reader saw partial token: {bad[:3]!r}"
assert os.stat(guest_agent.TOKEN_FILE).st_mode & 0o777 == 0o600
assert not [f for f in os.listdir(tmp) if f.endswith(".tmp")], os.listdir(tmp)

# CLI save path: same atomic 0600 write.
import keygate_cli
keygate_cli.TOKEN_FILE = os.path.join(tmp, "cli-token")
keygate_cli.save_token("dmy_" + "a" * 64)
assert open(keygate_cli.TOKEN_FILE).read() == "dmy_" + "a" * 64
assert os.stat(keygate_cli.TOKEN_FILE).st_mode & 0o777 == 0o600
print("ALL FORK/WAKE TESTS PASS")
