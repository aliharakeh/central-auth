#!/usr/bin/env bash
# Builds the release binaries into bin/. Usage: ./build.sh [OS/ARCH ...]
set -euo pipefail
cd "$(dirname "$0")"

if [ $# -eq 0 ]; then set -- linux/amd64 windows/amd64; fi
for target; do
  os=${target%/*} arch=${target#*/} ext=
  if [ "$os" = windows ]; then ext=.exe; fi
  out=bin/central-auth-$os-$arch$ext
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$out" ./cmd/central-auth
  echo "Built $out"
done
