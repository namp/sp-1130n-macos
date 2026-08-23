#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
TARGET_ARCH="${TARGET_ARCH:-universal2}"

if ! "$PYTHON" -m PyInstaller --version >/dev/null 2>&1; then
  echo "PyInstaller is required to build. Install requirements-build.txt." >&2
  exit 2
fi

cd "$ROOT"
"$PYTHON" -m PyInstaller \
  --clean \
  --noconfirm \
  --onefile \
  --name sp1130n-escl \
  --target-architecture "$TARGET_ARCH" \
  --paths "$ROOT/src" \
  --hidden-import discover \
  "$ROOT/src/escl_server.py"

file "$ROOT/dist/sp1130n-escl"
"$ROOT/dist/sp1130n-escl" --help >/dev/null
