#!/bin/bash
# usage: run_case.sh <jar> <worker_src_dir>
# worker_src_dir is a scratch copy of worker.js/wrangler.toml/package.json; node_modules stays there, never in the repo.
set -u
JAR="$1"; SRC="$2"; HERE="$(cd "$(dirname "$0")" && pwd)"
shasum -a 256 "$JAR" | grep -q '^6ae59d5a414ac834' || { echo "wrong jar"; exit 1; }
for pair in "affected 0.0.4" "fixed 0.0.5"; do
  set -- $pair; L=$1; V=$2; C=msc-lnot-woap-$L
  docker run -d --name $C -p 127.0.0.1:12912:8787 -v "$SRC":/w -w /w node:24-bookworm \
    bash -c "npm pkg set dependencies.@cloudflare/workers-oauth-provider=$V >/dev/null 2>&1; npm i >/tmp/npm.log 2>&1; npx wrangler dev --ip 0.0.0.0 --port 8787 --local 2>&1" >/dev/null
  i=0
  while [ $i -lt 90 ]; do curl -sf http://localhost:12912/setup >/dev/null 2>&1 && break; sleep 2; i=$((i+1)); done
  CID=$(curl -s http://localhost:12912/setup | python3 -c "import json,sys;print(json.load(sys.stdin)['clientId'])")
  echo "$L version=$V clientId=$CID"
  for m in conforming attack; do for n in 1 2 3 4 5; do
    python3 "$HERE/run_woap_authz.py" "$JAR" "$HERE/model.json" $L 12912 $m $n "$CID"
  done; done
  docker rm -f $C >/dev/null
done
