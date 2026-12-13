#!/bin/sh
# Build the fosite auth server against a pinned fosite version, inside a golang container.
# Usage (in container): sh build.sh <fosite-version> <output-binary-path>
set -e
VER="$1"
OUT="$2"
mkdir -p /build
cd /build
rm -f go.mod go.sum
cp /src/main.go /build/main.go
export GOFLAGS=-mod=mod
export CGO_ENABLED=0
export GOPROXY=https://proxy.golang.org,direct
go mod init msc-fosite-server
go get "github.com/ory/fosite@${VER}"
go build -o "$OUT" .
echo "built $OUT against fosite ${VER}"
