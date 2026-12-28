#!/bin/sh
# Install the keygate CLI as `keygate` (single stdlib-only Python file, no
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
SRC="$(cd "$(dirname "$0")/.." && pwd)/src/keygate_cli.py"
DST="${PREFIX}/bin/keygate"
[ -f "$SRC" ] || { echo "✗ cannot find $SRC — run this from a keygate checkout" >&2; exit 1; }
command -v python3 >/dev/null || { echo "✗ python3 not found — keygate CLI needs Python 3.9+" >&2; exit 1; }
if [ "$DRY" = 1 ]; then
  echo "would install: $SRC -> $DST"
  exit 0
fi
mkdir -p "${PREFIX}/bin"
if [ -e "$DST" ]; then echo "keygate: upgrading existing $DST"; fi
cp "$SRC" "$DST"
chmod +x "$DST"
echo "✓ installed $DST"
case ":${PATH}:" in
  *":${PREFIX}/bin:"*) echo "next: keygate doctor" ;;
  *) echo "note: ${PREFIX}/bin is not on your PATH — add it, or run $DST doctor" ;;
esac
