#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

python3 -m unittest discover -s "$ROOT/tests" -p 'test_*.py'

if /usr/bin/grep -RInE \
  '(/Users/[A-Za-z0-9._-]+/|192\.168\.4\.|C9MJJ|pamaria|nikos)' \
  "$ROOT/src" "$ROOT/tests" "$ROOT/packaging" "$ROOT/docs" "$ROOT/README.md"; then
  echo "Machine-specific data found; refusing release." >&2
  exit 4
fi

if /usr/bin/grep -RInE \
  '(BEGIN (RSA|OPENSSH|EC) PRIVATE KEY|ghp_[A-Za-z0-9]+|github_pat_)' \
  "$ROOT/src" "$ROOT/tests" "$ROOT/packaging" \
  "$ROOT/docs" "$ROOT/.github" "$ROOT/README.md"; then
  echo "Possible credential found; refusing release." >&2
  exit 5
fi

echo "Release checks passed."
