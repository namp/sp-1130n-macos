#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${VERSION:-1.8.0}"
PKG_VERSION="${PKG_VERSION:-${VERSION%%-*}}"
BINARY="${BINARY:-$ROOT/dist/sp1130n-escl}"
OUTPUT="${OUTPUT:-$ROOT/dist/SP1130N-LAN-eSCL-${VERSION}.pkg}"

if [ ! -x "$BINARY" ]; then
  echo "Missing executable: $BINARY" >&2
  echo "Run scripts/build-binary.sh first." >&2
  exit 2
fi

ARCHS="$(lipo -archs "$BINARY" 2>/dev/null || true)"
case " $ARCHS " in *" arm64 "*) ;; *) echo "binary lacks arm64" >&2; exit 3;; esac
case " $ARCHS " in *" x86_64 "*) ;; *) echo "binary lacks x86_64" >&2; exit 3;; esac

STAGE="$(mktemp -d /tmp/sp1130n-pkg.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
PREFIX="$STAGE/Library/Application Support/sp1130n-escl"

mkdir -p "$PREFIX" "$STAGE/Library/LaunchDaemons" "$(dirname "$OUTPUT")"
install -m 0755 "$BINARY" "$PREFIX/sp1130n-escl"
install -m 0644 "$ROOT/packaging/scanner.conf" "$PREFIX/scanner.conf"
install -m 0644 "$ROOT/packaging/com.sp1130n.escl.plist" \
  "$STAGE/Library/LaunchDaemons/com.sp1130n.escl.plist"

pkgbuild \
  --root "$STAGE" \
  --scripts "$ROOT/packaging/scripts" \
  --identifier com.sp1130n.escl \
  --version "$PKG_VERSION" \
  --install-location / \
  "$OUTPUT"

pkgutil --check-signature "$OUTPUT" || true
pkgutil --payload-files "$OUTPUT"
