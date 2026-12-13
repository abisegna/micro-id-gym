#!/bin/sh
# Usage: build_go.sh <SRCDIR> <OUTBIN> <MODULE@VERSION> ... ; builds OUTBIN (static linux) with pinned libs.
# Caches live in the scratchpad (not the repo). Only the official golang image is used.
SRC="$1"; OUT="$2"; shift 2
S=/private/tmp/claude-501/s/326614501222/scratchpad/runDrec
docker run --rm -v "$SRC":/src -v "$S/gomod":/go/pkg/mod -v "$S/gocache":/root/.cache/go-build -w /src \
  -e CGO_ENABLED=0 golang:1.22-alpine sh -c \
  "rm -f go.mod go.sum; go mod init sp >/dev/null 2>&1; for m in $*; do go get \$m || exit 1; done; go build -o /src/$OUT . && go list -m all > /src/modules-$OUT.txt"
