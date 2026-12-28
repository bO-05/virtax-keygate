#!/usr/bin/env python3
"""deploy.py: status/upgrade/rollback on a synthetic cluster.toml."""
import base64, gzip, json, pathlib, subprocess, sys, tempfile, tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "scripts" / "deploy.py"
OLD = b"#!/usr/bin/env python3\n\"\"\"Keygate host-service gateway. old build.\"\"\"\n"


def cluster_text(code):
    cmd = ["/usr/local/bin/python3", "-c",
           f"import base64;exec(base64.b64decode('{base64.b64encode(code).decode()}'))"]
    return ("[cluster]\nname = \"test\"\n\n[[cluster.host_services]]\n"
            f"name = \"keygate\"\nimage = \"python:3.12-slim-bookworm\"\n"
            f"command = {json.dumps(cmd)}\n")


def run(cluster, *args):
    return subprocess.run([sys.executable, str(DEPLOY), "--cluster", str(cluster), *args],
                          capture_output=True, text=True)


def gateway_code(cluster):
    parsed = tomllib.loads(cluster.read_text())
    host = parsed["cluster"]["host_services"][0]
    import re
    m = re.search(r"(gzip\.decompress\()?base64\.b64decode\('([A-Za-z0-9+/=]+)'\)",
                  " ".join(host["command"]))
    raw = base64.b64decode(m.group(2))
    return gzip.decompress(raw) if m.group(1) else raw


with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    cluster = td / "cluster.toml"
    src = (ROOT / "src" / "keygate.py").read_bytes()

    # missing cluster: plain refusal, exit 2
    r = run(cluster, "status")
    assert r.returncode == 2 and "no cluster file" in r.stderr, r

    cluster.write_text(cluster_text(OLD))
    r = run(cluster, "status")
    assert r.returncode == 0 and "DRIFT" in r.stdout and "backups: 0" in r.stdout, r.stdout

    # dry-run writes nothing, makes no backup
    r = run(cluster, "upgrade", "--guest-name", "keygate-agent9", "--dry-run")
    assert r.returncode == 0 and "dry-run" in r.stdout, r.stdout
    assert gateway_code(cluster) == OLD and not list(td.glob("*.bak-*"))

    # real upgrade: byte-exact gateway, guest appended, backup = original
    original = cluster.read_text()
    r = run(cluster, "upgrade", "--guest-name", "keygate-agent9")
    assert r.returncode == 0 and "upgraded" in r.stdout, r.stdout + r.stderr
    assert gateway_code(cluster) == src
    baks = list(td.glob("cluster.toml.bak-*"))
    assert len(baks) == 1 and baks[0].read_text() == original
    parsed = tomllib.loads(cluster.read_text())
    assert [g["name"] for g in parsed["cluster"]["guest_services"]] == ["keygate-agent9"]

    # second upgrade is a no-op (in sync, guest present), no new backup
    r = run(cluster, "upgrade", "--guest-name", "keygate-agent9")
    assert r.returncode == 0 and "nothing to change" in r.stdout, r.stdout
    assert len(list(td.glob("cluster.toml.bak-*"))) == 1
    r = run(cluster, "status")
    assert "IN SYNC" in r.stdout and "keygate-agent9: agent+CLI in sync" in r.stdout, r.stdout

    # stale guest name refused, nothing written
    stale = cluster.read_text().replace("keygate-agent9", "keygate-agent8")
    # corrupt the embedded CLI payload so agent8 reads stale
    import re
    stale = re.sub(r"'keygate_cli\.py':'[A-Za-z0-9+/=]+'", "'keygate_cli.py':'AAAA'", stale)
    cluster.write_text(stale)
    r = run(cluster, "upgrade", "--guest-name", "keygate-agent8")
    assert r.returncode == 2 and "new versioned" in r.stderr, r.stderr
    assert cluster.read_text() == stale

    # rollback restores the backup and keeps a pre-rollback backup
    r = run(cluster, "rollback", "--to", str(baks[0]), "--dry-run")
    assert r.returncode == 0 and "dry-run" in r.stdout and cluster.read_text() == stale
    r = run(cluster, "rollback", "--to", str(baks[0]))
    assert r.returncode == 0 and "rolled back" in r.stdout, r.stdout + r.stderr
    assert cluster.read_text() == original and gateway_code(cluster) == OLD
    assert list(td.glob("cluster.toml.bak-pre-rollback-*"))

    # rollback to garbage refused
    junk = td / "junk.toml"
    junk.write_text("not [ toml")
    r = run(cluster, "rollback", "--to", str(junk))
    assert r.returncode == 2 and cluster.read_text() == original


    # upgrade FROM gzip form (found live 2026-12-27: payload regex left
    # the outer decompress paren behind -> SyntaxError crash loop)
    gz = base64.b64encode(gzip.compress(OLD, 9, mtime=0)).decode()
    cmd = ["/usr/local/bin/python3", "-c",
           f"import base64,gzip;exec(gzip.decompress(base64.b64decode('{gz}')))"]
    cluster.write_text("[cluster]\nname = \"test\"\n\n[[cluster.host_services]]\n"
                       "name = \"keygate\"\nimage = \"python:3.12-slim-bookworm\"\n"
                       f"command = {json.dumps(cmd)}\n")
    r = run(cluster, "upgrade")
    assert r.returncode == 0 and "upgraded" in r.stdout, r.stdout + r.stderr
    assert gateway_code(cluster) == src
    host = tomllib.loads(cluster.read_text())["cluster"]["host_services"][0]
    compile(host["command"][2], "<gateway-command>", "exec")  # no stray paren
    print("upgrade from gzip form OK")

print("test_deploy: PASS")
