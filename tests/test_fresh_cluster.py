#!/usr/bin/env python3
"""fresh_cluster.py: one command renders a complete first cluster.toml."""
import base64, gzip, pathlib, re, subprocess, sys, tempfile, tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "fresh_cluster.py"


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args],
                          capture_output=True, text=True)


with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    out = td / "cluster.toml"
    r = run("--ssh", "op@host.example", "--at", "10.0.0.5",
            "--upstream", "https://api.example.com",
            "--allow", "GET:/v1/", "--allow", "POST:/v1/charges",
            "--secret-store", "sto_0123456789abcdef0123",
            "--out", str(out))
    assert r.returncode == 0, r.stdout + r.stderr
    text = out.read_text()
    parsed = tomllib.loads(text)
    assert parsed["cluster"]["ssh"] == "op@host.example"
    assert parsed["cluster"]["at"] == "10.0.0.5"
    assert parsed["ingress"][0]["addresses"] == ["10.0.0.5"]
    assert {x["use"] for x in parsed["cluster"]["ranges"]} == {"ports", "hosts"}
    host = parsed["cluster"]["host_services"][0]
    assert host["name"] == "keygate" and host["at"] == "169.254.169.254"
    assert host["image"] == "docker.io/library/python:3.12-slim-bookworm"
    m = re.search(r"(gzip\.decompress\()?base64\.b64decode\('([A-Za-z0-9+/=]+)'\)",
                  " ".join(host["command"]))
    raw = base64.b64decode(m.group(2))
    code = gzip.decompress(raw) if m.group(1) else raw
    assert code == (ROOT / "src" / "keygate.py").read_bytes()
    # the command argument must fit the 128 KiB single-arg limit
    assert max(len(c) for c in host["command"]) < 100_000
    assert host["config"]["upstream"] == "https://api.example.com"
    assert host["config"]["allow"] == [
        {"method": "GET", "prefix": "/v1/"},
        {"method": "POST", "prefix": "/v1/charges"}]
    # secret VALUES never in the file: only store references
    assert host["variables"]["REAL_SECRET"] == {
        "store": "sto_0123456789abcdef0123", "name": "REAL_SECRET"}
    assert host["variables"]["KEYGATE_OPERATOR_TOKEN"]["name"] == \
        "KEYGATE_OPERATOR_TOKEN"
    guest = parsed["cluster"]["guest_services"][0]
    assert guest["name"] == "keygate-agent1"
    assert guest["hooks"] == ["before-capture", "after-start-from-point",
                              "after-wake"]
    assert "virtax-install up" in r.stdout and "keygate doctor" in r.stdout

    # refuse to overwrite an existing cluster file
    r = run("--ssh", "op@host.example", "--at", "10.0.0.5",
            "--upstream", "https://api.example.com", "--out", str(out))
    assert r.returncode == 2 and "already exists" in r.stderr, r.stdout + r.stderr
    assert out.read_text() == text

    # bad inputs refuse, write nothing
    for args in (("--ssh", "x", "--at", "not-an-ip",
                  "--upstream", "https://api.example.com"),
                 ("--ssh", "x", "--at", "10.0.0.5",
                  "--upstream", "https://user:pw@api.example.com"),
                 ("--ssh", "x", "--at", "10.0.0.5",
                  "--upstream", "https://api.example.com",
                  "--allow", "FETCH:/v1/"),
                 ("--ssh", "x", "--at", "10.0.0.5",
                  "--upstream", "https://api.example.com",
                  "--secret-store", "not-a-store")):
        bad = td / "bad.toml"
        r = run(*args, "--out", str(bad))
        assert r.returncode == 2 and not bad.exists(), (args, r.stdout, r.stderr)

    # no secret store yet: still renders, says gateway stays fail-closed
    out2 = td / "cluster2.toml"
    r = run("--ssh", "op@host.example", "--at", "10.0.0.5",
            "--upstream", "https://api.example.com", "--out", str(out2))
    assert r.returncode == 0, r.stdout + r.stderr
    host2 = tomllib.loads(out2.read_text())["cluster"]["host_services"][0]
    assert "variables" not in host2
    assert "secret store" in r.stdout and "fail" in r.stdout.lower()

    # dollar caps render into variables beside the store references, so a
    # fresh cluster is money-bounded from minute one like the live demo
    out3 = td / "cluster3.toml"
    r = run("--ssh", "op@host.example", "--at", "10.0.0.5",
            "--upstream", "https://api.example.com",
            "--secret-store", "sto_0123456789abcdef0123",
            "--cost-per-call-usd", "0.01", "--budget-per-machine-usd", "1",
            "--budget-total-usd", "5", "--budget-window-seconds", "86400",
            "--out", str(out3))
    assert r.returncode == 0, r.stdout + r.stderr
    v = tomllib.loads(out3.read_text())["cluster"]["host_services"][0]["variables"]
    assert v["KEYGATE_COST_PER_CALL_USD"] == "0.01"
    assert v["KEYGATE_BUDGET_USD_PER_MACHINE"] == "1"
    assert v["KEYGATE_BUDGET_USD_TOTAL"] == "5"
    assert v["KEYGATE_BUDGET_WINDOW_SECONDS"] == "86400"
    assert v["REAL_SECRET"]["store"] == "sto_0123456789abcdef0123"
    assert "budget" in r.stdout.lower()

    # caps without a secret store still render (plain variables), and the
    # printed store block tells the operator to merge, not replace
    out4 = td / "cluster4.toml"
    r = run("--ssh", "op@host.example", "--at", "10.0.0.5",
            "--upstream", "https://api.example.com",
            "--budget-per-machine-usd", "2", "--out", str(out4))
    assert r.returncode == 0, r.stdout + r.stderr
    v4 = tomllib.loads(out4.read_text())["cluster"]["host_services"][0]["variables"]
    assert v4 == {"KEYGATE_BUDGET_USD_PER_MACHINE": "2"}
    assert "secret store" in r.stdout

    # nonsense caps refuse and write nothing: negative, zero, non-number,
    # and a window with no budget (gateway refuses that at start)
    for args in (("--budget-per-machine-usd", "-1"),
                 ("--budget-total-usd", "0"),
                 ("--cost-per-call-usd", "abc"),
                 ("--budget-window-seconds", "86400"),
                 ("--budget-window-seconds", "-5",
                  "--budget-total-usd", "5")):
        bad = td / "bad.toml"
        r = run("--ssh", "x", "--at", "10.0.0.5",
                "--upstream", "https://api.example.com",
                *args, "--out", str(bad))
        assert r.returncode == 2 and not bad.exists(), (args, r.stdout, r.stderr)

    # self-check before writing: embedded payloads unpack + compile and
    # every command argument fits the 128 KiB single-arg limit (the live
    # 2026-12-27 "Argument list too long" death), named in the output
    out5 = td / "cluster5.toml"
    r = run("--ssh", "op@host.example", "--at", "10.0.0.5",
            "--upstream", "https://api.example.com",
            "--secret-store", "sto_0123456789abcdef0123",
            "--out", str(out5))
    assert r.returncode == 0 and "self-check" in r.stdout, r.stdout + r.stderr
    good_text = out5.read_text()

# the checker itself refuses a corrupt payload and an oversized argument,
# so a future renderer regression dies here, not on the operator's host
import importlib.util
spec = importlib.util.spec_from_file_location("fresh_cluster", SCRIPT)
fc = importlib.util.module_from_spec(spec); spec.loader.exec_module(fc)
good = good_text
assert fc.self_check(good)  # returns plain summary lines
import re as _re
corrupt = _re.sub(r"base64\.b64decode\('([A-Za-z0-9+/=]{100,})'\)",
                  lambda m: "base64.b64decode('" + "A" * len(m.group(1)) + "')",
                  good, count=1)
try:
    fc.self_check(corrupt); raise AssertionError("corrupt payload accepted")
except SystemExit:
    pass
# oversized command arg: pad the guest command payload past the limit
big = _re.sub(r"(guest_agent\.py':')([A-Za-z0-9+/=]+)(')",
              lambda m: m.group(1) + m.group(2) + "A" * 120000 + m.group(3),
              good, count=1)
assert big != good
try:
    fc.self_check(big); raise AssertionError("oversized arg accepted")
except SystemExit:
    pass

print("test_fresh_cluster: PASS")
