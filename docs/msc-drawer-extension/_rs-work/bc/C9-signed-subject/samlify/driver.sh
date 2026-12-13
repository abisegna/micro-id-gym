#!/bin/bash
# C9 re-run of the rerun3/samlify harness (same SP, same crafted messages, same fitted model) with the Logger of C9.
# The SP has no published port: the Logger runs in the network namespace of the SP container, so the SP is
# localhost:11870 and the proxy 127.0.0.1:11872 inside that namespace only.
# Usage: driver.sh <jar> <scratch of rerun3 (throw-away keys, node_modules)> <scratch dir for the crafted messages>
set -u
BASE="$(cd "$(dirname "$0")" && pwd)"
SRC="$BASE/../../../rerun3/samlify"
JAR="$1"; SCR="$2"
CERTPEM=$(cat "$SCR/keys/idp.crt")
OUT="$3"; mkdir -p "$OUT"   # crafted messages (valid 10 minutes: rebuilt before each release)
craft(){ docker run --rm -v "$SCR/keys:/keys:ro" -v "$OUT:/out" -v "$SCR/samlify/n291/node_modules:/app/node_modules:ro" \
    -v "$SRC/craft.js:/app/craft.js:ro" -e IDP_ISSUER=http://localhost:11871/idp -e ACS_URL=http://localhost:11870/acs \
    -e SP_ENTITY=http://localhost:11870/metadata -w /app node:24-bookworm node /app/craft.js
  CONF=$(cat "$OUT/conforming.b64"); ATK=$(cat "$OUT/attack.b64"); }
SP=msc-bc-samlify; LG=msc-bc-logger
run_one(){ v=$1; scen=$2; n=$3; b64=$4
  d="$BASE/runs/$v-$scen-$n"; mkdir -p "$d"
  sed "s/__SID__/samlify-$v-$scen-$n/" "$SRC/config.tmpl.json" > "$d/config.json"
  shasum -a 256 "$JAR" | cut -d' ' -f1 > "$d/jar.sha256"
  docker rm -f $LG >/dev/null 2>&1
  docker run -d --name $LG --network container:$SP -v "$d:/run" -v "$JAR:/jar/msc.jar:ro" -w /run eclipse-temurin:17-jre \
    java -cp /jar/msc.jar eu.fbk.msclogger.StandaloneProxy config.json >/dev/null
  for i in $(seq 1 40); do docker exec $SP bash -c 'echo > /dev/tcp/127.0.0.1/11872' 2>/dev/null && break; sleep 0.3; done
  docker exec $SP curl -s -o /dev/null -x 127.0.0.1:11872 -c /tmp/j "http://localhost:11870/login"
  docker exec $SP curl -s -o /dev/null -x 127.0.0.1:11872 -b /tmp/j -c /tmp/j -L "http://localhost:11870/acs" --data-urlencode "SAMLResponse=$b64" --data "RelayState=msc-rs-relay"
  docker exec $SP rm -f /tmp/j
  sleep 1; docker logs $LG > "$d/proxy.log" 2>&1; docker rm -f $LG >/dev/null 2>&1
  ( cd "$d" && java -cp "$JAR" eu.fbk.msclogger.conformance.Checker ../../../../../rerun3/samlify/models/model.json events.jsonl --json checker-report.json >/dev/null 2>&1 )   # relative paths: no absolute path in the report
}
for v in n291 n2100; do
  craft
  docker rm -f $SP >/dev/null 2>&1
  docker run -d --name $SP -v "$SCR/samlify/$v/node_modules:/app/node_modules:ro" -v "$SRC/sp.js:/app/sp.js:ro" \
    -e PORT=11870 -e SP_ENTITY=http://localhost:11870/metadata -e ACS=http://localhost:11870/acs \
    -e IDP_ISSUER=http://localhost:11871/idp -e IDP_SSO=http://localhost:11871/idp/sso -e IDP_CERT_PEM="$CERTPEM" \
    -w /app node:24-bookworm node /app/sp.js >/dev/null
  for i in $(seq 1 60); do docker exec $SP curl -s -o /dev/null http://localhost:11870/app && break; sleep 0.3; done
  for n in 1 2 3 4 5; do run_one $v attack $n "$ATK"; done
  for n in 1 2 3 4 5; do run_one $v conforming $n "$CONF"; done
  docker rm -f $SP >/dev/null 2>&1
done
echo DONE
