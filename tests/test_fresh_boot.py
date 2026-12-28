#!/usr/bin/env python3
"""fresh_boot_rehearsal.py: a rendered cluster.toml's embedded gateway
actually boots and serves, before any host sees the file."""
import pathlib, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

with tempfile.TemporaryDirectory() as td:
    cluster = pathlib.Path(td) / "cluster.toml"
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "fresh_cluster.py"),
         "--ssh", "op@host.example", "--at", "10.0.0.5",
         "--upstream", "https://api.example.com",
         "--allow", "GET:/v1/", "--allow", "POST:/v1/charges",
         "--secret-store", "sto_0123456789abcdef0123",
         "--budget-per-machine-usd", "1", "--cost-per-call-usd", "0.01",
         "--out", str(cluster)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr

    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "fresh_boot_rehearsal.py"),
         "--cluster", str(cluster)], capture_output=True, text=True,
        timeout=60)
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    # plain beats, each proven against the booted embedded gateway
    for beat in ("gateway booted from embedded payload",
                 "register issued a dummy",
                 "allowlisted call 200, upstream saw the real secret",
                 "off-list route 403",
                 "operator revoke kills the machine",
                 "LOCAL REHEARSAL"):
        assert beat in out, (beat, out)
    # no fake secret / dummy / operator token values printed
    for leak in ("rehearsal-real-secret", "rehearsal-operator-token", "dmy_"):
        assert leak not in out, (leak, out)

    # a cluster file without the keygate host service refuses plainly
    bad = pathlib.Path(td) / "bad.toml"
    bad.write_text('[cluster]\nssh = "x"\n')
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "fresh_boot_rehearsal.py"),
         "--cluster", str(bad)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "no host service" in r.stderr, \
        r.stdout + r.stderr
print("fresh boot rehearsal OK")
