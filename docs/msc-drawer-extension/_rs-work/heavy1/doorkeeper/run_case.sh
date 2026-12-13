#!/bin/bash
set -u
JAR="$1"; HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$2"; REF="$3"
shasum -a 256 "$JAR" | grep -q '^6ae59d5a414ac834' || { echo "wrong jar"; exit 1; }
mkdir -p "$OUT"
for pair in "aff 1.9.0" "fix 1.10.0"; do
  set -- $pair; L=$1; T=$2; C=msc-heavy1-dk-$L
  docker run -d --name $C -p 127.0.0.1:13050:3000 -e OIDC_ISSUER=http://localhost:13050 msc-heavy1-dk:$T >/dev/null || exit 1
  for i in $(seq 60); do curl -sf -o /dev/null http://localhost:13050/ && break; sleep 1; done
  for m in conforming attack; do for n in 1 2 3 4 5; do
    python3 "$HERE/run_dk.py" "$JAR" "$REF" $L 13050 $m $n "$OUT"
  done; done
  docker rm -f $C >/dev/null
done
