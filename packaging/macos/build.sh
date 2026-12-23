#!/bin/sh
# Сборка pkg. Только на Mac (pkgbuild).
# VERSION=1.2.3 ARCH=arm64 packaging/macos/build.sh
set -eu
cd "$(dirname "$0")/../.."
: "${VERSION:?}" "${ARCH:?}"
root=$(mktemp -d)
CGO_ENABLED=0 GOOS=darwin GOARCH=$ARCH go build -trimpath -ldflags="-s -w" -o "$root/expssh" ./cmd/expssh
mkdir -p dist/release
pkgbuild --root "$root" --install-location /usr/local/bin --identifier io.github.expssh --version "$VERSION" "dist/release/expssh_${VERSION}_darwin_$ARCH.pkg"
rm -rf "$root"
