#!/bin/sh
# Builds the OSBT lab image from the pinned sources (see RESULTS.md, "Version and hashes").
# Source archives are kept in the scratchpad, not in the repo.
set -e
SCR=/private/tmp/claude-501/s/326614501222/scratchpad/osbt/ctx
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$SCR"
curl -sSL -o osbt-v0.0.2-src.tar.gz https://github.com/oidc-scenario-based-tester/osbt/archive/refs/tags/v0.0.2.tar.gz
curl -sSL -o osbtlib-0cb8fbd.tar.gz https://github.com/oidc-scenario-based-tester/osbtlib/archive/0cb8fbd4adbeb714ae58bfd3fc613932baf5fc19.tar.gz
shasum -a 256 -c "$HERE/SHA256SUMS"
docker build --platform linux/arm64 -f "$HERE/Dockerfile.lab" -t osbt-lab:v0.0.2 "$SCR"
