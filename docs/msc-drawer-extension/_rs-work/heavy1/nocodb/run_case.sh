#!/bin/bash
set -u
JAR="$1"; OUT="$2"; REF="$3"; HERE="$(cd "$(dirname "$0")" && pwd)"
shasum -a 256 "$JAR" | grep -q '^6ae59d5a414ac834' || { echo "wrong jar"; exit 1; }
mkdir -p "$OUT"
for pair in "aff 2026.05.0" "fix 2026.05.1"; do
  set -- $pair; L=$1; T=$2; C=msc-heavy1-noco
  docker run -d --name $C -p 127.0.0.1:13050:8080 -e NC_DISABLE_TELE=true nocodb/nocodb:$T >/dev/null || exit 1
  for i in $(seq 120); do curl -sf -o /dev/null http://localhost:13050/api/v1/health 2>/dev/null && break; sleep 1; done
  curl -s -X POST http://localhost:13050/api/v1/auth/user/signup -H 'Content-Type: application/json' -d '{"email":"admin@ex.com","password":"Password123!"}' >/dev/null
  sleep 2
  for m in conforming attack; do for n in 1 2 3 4 5; do
    python3 "$HERE/run_noco.py" "$JAR" "$REF" $L 13050 $m $n "$OUT"
  done; done
  docker rm -f $C >/dev/null
done
