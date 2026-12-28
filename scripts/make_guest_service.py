#!/usr/bin/env python3
"""Print the cluster.toml guest-service snippet for Keygate.

The snippet embeds BOTH the guest agent and the CLI (base64, stdlib only,
stock python image, no registry). On start the bootstrap writes them to
the first writable lib dir inside the machine and execs the agent; the
agent then installs a `keygate` wrapper on PATH using the service's own
Python, so a fresh machine image needs no python3 and nobody hand-places
files: `keygate doctor` just works.

Usage: python3 scripts/make_guest_service.py [--name keygate-agent3] [--ca ca.pem]
--ca embeds the gateway CA beside agent+CLI: agent rotation and the
keygate CLI then default to verified https://169.254.169.254 with no
in-machine env (without it, a TLS-on gateway breaks wake rotation).
Append the output to cluster.toml, then `virtax-install up`. Note (live
finding 2026-12-26): changing an existing guest service's command does
not update kept worker/machine files; ship a NEW versioned --name and
assign it, then stop/start the machine.
"""
import argparse, base64, gzip, json, os, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

BOOTSTRAP = (
    "import base64,gzip,os,sys;"
    "files={'guest_agent.py':%r,'keygate_cli.py':%r,'ca.pem':%r};"
    "dirs=['/usr/local/lib/keygate',os.path.expanduser('~/.local/lib/keygate'),'/tmp/keygate-lib'];"
    "lib=None\n"
    "for d in dirs:\n"
    " try:\n"
    "  os.makedirs(d,exist_ok=True);"
    "[open(os.path.join(d,n),'wb').write(gzip.decompress(base64.b64decode(b))) for n,b in files.items() if b];"
    "lib=d;break\n"
    " except Exception: pass\n"
    "p=os.path.join(lib,'guest_agent.py');"
    "exec(compile(open(p).read(),p,'exec'),{'__name__':'__main__','__file__':p})"
)

def snippet(name, ca_path=None):
    payloads = []
    for fn in ("guest_agent.py", "keygate_cli.py"):
        with open(os.path.join(ROOT, "src", fn), "rb") as f:
            payloads.append(base64.b64encode(gzip.compress(f.read(), 9, mtime=0)).decode())
    if ca_path:
        with open(ca_path, "rb") as f:
            payloads.append(base64.b64encode(gzip.compress(f.read(), 9, mtime=0)).decode())
    else:
        payloads.append("")  # bootstrap writes empty ca.pem; treat as absent
    # empty file must not trigger TLS defaults: bootstrap skips empties

    command = ["/usr/local/bin/python3", "-c", BOOTSTRAP % tuple(payloads)]
    return (
        "\n[[cluster.guest_services]]\n"
        f"name = {json.dumps(name)}\n"
        'image = "docker.io/library/python:3.12-slim-bookworm"\n'
        f"command = {json.dumps(command)}\n"
        'hooks = ["before-capture", "after-start-from-point", "after-wake"]\n'
    )

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="keygate-agent")
    ap.add_argument("--ca", default=None, help="gateway CA PEM to embed")
    a = ap.parse_args()
    print(snippet(a.name, a.ca))
