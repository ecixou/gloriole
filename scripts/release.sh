#!/usr/bin/env bash
# Builds static binaries for Linux, macOS and Windows (amd64, arm64) into
# dist/, with checksums. Pure Go, no cgo: the result runs on a bare machine.
# Linux and macOS get a .tar.gz, Windows a .zip with gloriole.exe.
#   VERSION=0.1.0 scripts/release.sh
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
OUT=dist
rm -rf "$OUT" && mkdir -p "$OUT"

go vet ./...
go test ./...

# zip, or Python's zipfile where zip is not installed
zipdir() { if command -v zip >/dev/null; then zip -qr "$1" "$2"; else python3 -m zipfile -c "$1" "$2"; fi; }

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os="${target%/*}"; arch="${target#*/}"
  name="gloriole-${VERSION}-${os}-${arch}"
  dir="$OUT/$name"
  exe=gloriole; [ "$os" = windows ] && exe=gloriole.exe
  mkdir -p "$dir"
  echo "building $name"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "$dir/$exe" .
  cp README.md LICENSE NOTICE THIRD_PARTY.md "$dir/"
  if [ "$os" = windows ]; then
    ( cd "$OUT" && zipdir "$name.zip" "$name" )
  else
    tar -C "$OUT" -czf "$OUT/$name.tar.gz" "$name"
  fi
  rm -rf "$dir"
done

( cd "$OUT" && sha256sum ./*.tar.gz ./*.zip > SHA256SUMS )
echo "done:"; ls -1 "$OUT"
