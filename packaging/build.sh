#!/bin/sh
# Собирает бинарники и пакеты в dist/. VERSION=1.2.3 packaging/build.sh
# Нужны go, nfpm (или $NFPM) и wixl; без wixl MSI пропускается с сообщением.
set -eu
cd "$(dirname "$0")/.."
: "${VERSION:?задайте VERSION=x.y.z}"
NFPM=${NFPM:-nfpm}
OUT=dist/release
rm -rf "$OUT" && mkdir -p "$OUT"
for os in linux darwin windows; do
  for arch in amd64 arm64; do
    ext=; [ $os = windows ] && ext=.exe
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o dist/$os-$arch/expssh$ext ./cmd/expssh
  done
done
for arch in amd64 arm64; do
  for fmt in deb rpm; do
    dep=openssh-client; [ $fmt = rpm ] && dep=openssh-clients
    ARCH=$arch VERSION=$VERSION SSHDEP=$dep "$NFPM" package -f packaging/nfpm.yaml -p $fmt -t "$OUT/"
  done
  # macOS: архив здесь, pkg собирает packaging/macos/build.sh на Mac
  tar -C dist/darwin-$arch -czf "$OUT/expssh_${VERSION}_darwin_$arch.tar.gz" expssh
  cp dist/windows-$arch/expssh.exe "$OUT/expssh_${VERSION}_windows_$arch.exe"
done
if command -v wixl >/dev/null; then
  wixl -a x64 -D Version="$VERSION" -D Exe=dist/windows-amd64/expssh.exe -o "$OUT/expssh_${VERSION}_amd64.msi" packaging/windows/expssh.wxs
else
  echo "wixl нет: MSI не собран" >&2
fi
