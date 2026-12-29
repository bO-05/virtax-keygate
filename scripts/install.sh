#!/bin/sh
# Install the keygate CLI as `keygate` plus the provider-proof harness as
# `keygate-provider-proof` (stdlib-only Python files, no
# pip, no venv). Usage: sh scripts/install.sh [--dry-run] [PREFIX]
# Default PREFIX is ~/.local, so the command lands in ~/.local/bin/keygate.
set -eu
DRY=0
PREFIX="${HOME}/.local"
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY=1 ;;
    -h|--help) echo "usage: sh scripts/install.sh [--dry-run] [PREFIX]"; exit 0 ;;
    *) PREFIX="$arg" ;;
  esac
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${ROOT}/src/keygate_cli.py"
PROOF="${ROOT}/scripts/provider_proof.py"
DST="${PREFIX}/bin/keygate"
PDST="${PREFIX}/bin/keygate-provider-proof"
[ -f "$SRC" ] || { echo "✗ cannot find $SRC — run this from a keygate checkout" >&2; exit 1; }
[ -f "$PROOF" ] || { echo "✗ cannot find $PROOF — run this from a keygate checkout" >&2; exit 1; }
command -v python3 >/dev/null || { echo "✗ python3 not found — keygate CLI needs Python 3.9+" >&2; exit 1; }
if [ "$DRY" = 1 ]; then
  echo "would install: $SRC -> $DST"
  echo "would install: $PROOF -> $PDST"
  exit 0
fi
mkdir -p "${PREFIX}/bin"
if [ -e "$DST" ]; then echo "keygate: upgrading existing $DST"; fi
cp "$SRC" "$DST"
chmod +x "$DST"
echo "✓ installed $DST"
cp "$PROOF" "$PDST"
chmod +x "$PDST"
echo "✓ installed $PDST"
case ":${PATH}:" in
  *":${PREFIX}/bin:"*) echo "next: keygate doctor" ;;
  *) echo "note: ${PREFIX}/bin is not on your PATH — add it, or run $DST doctor" ;;
esac
