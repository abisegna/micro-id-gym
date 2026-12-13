#!/bin/bash
# Records 5 attack + 5 conforming runs per samlify release (2.9.1 affected, 2.10.0 fixed) through the reference MSC
# Logger proxy and runs the shipped Checker. The attack is the CVE-2025-47949 signature-wrapping vector (craft.js).
set -u
BASE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$BASE/../../../../.." && pwd)"          # .../micro-id-gym
SCR="${SCR:-/private/tmp/claude-501/s/326614501222/scratchpad/rerun3}"   # throwaway keys / node_modules (not committed)
JAR="$REPO/frontend/msc-logger-2/msc-logger-2.jar"
JAVA=$(/usr/libexec/java_home)/bin/java
MODEL=$BASE/models/model.json
CERTPEM=$(cat $SCR/keys/idp.crt)
CONF=$(cat $SCR/samlify/out/conforming.b64); ATK=$(cat $SCR/samlify/out/attack.b64)
PROXY=127.0.0.1:11872

start_sp(){ v=$1; NAME=msc-rs-rerun3-samlify-$v
  docker rm -f $NAME >/dev/null 2>&1
  docker run -d --name $NAME -p 127.0.0.1:11870:11870 \
    -v $SCR/samlify/$v/node_modules:/app/node_modules:ro -v $BASE/sp.js:/app/sp.js:ro \
    -e PORT=11870 -e SP_ENTITY=http://localhost:11870/metadata -e ACS=http://localhost:11870/acs \
    -e IDP_ISSUER=http://localhost:11871/idp -e IDP_SSO=http://localhost:11871/idp/sso -e IDP_CERT_PEM="$CERTPEM" \
    -w /app node:24-bookworm node /app/sp.js >/dev/null
  for i in $(seq 1 50); do curl -s -o /dev/null http://127.0.0.1:11870/app && return 0; sleep 0.3; done; echo "SP $v no start"; return 1
}
stop_sp(){ docker rm -f msc-rs-rerun3-samlify-$1 >/dev/null 2>&1; }

run_one(){ v=$1; scen=$2; n=$3; b64=$4
  d=$BASE/runs/$v-$scen-$n; mkdir -p $d
  sed "s/__SID__/samlify-$v-$scen-$n/" $BASE/config.tmpl.json > $d/config.json
  lsof -ti tcp:11872 | xargs kill 2>/dev/null; sleep 0.4
  ( cd $d && $JAVA -cp $JAR eu.fbk.msclogger.StandaloneProxy config.json >proxy.log 2>&1 & echo $! > proxy.pid )
  for i in $(seq 1 40); do (echo >/dev/tcp/127.0.0.1/11872) 2>/dev/null && break; sleep 0.3; done
  jar=$(mktemp)
  curl -s -o /dev/null -x $PROXY -c $jar "http://localhost:11870/login"
  curl -s -o /dev/null -x $PROXY -b $jar -c $jar -L "http://localhost:11870/acs" --data-urlencode "SAMLResponse=$b64" --data "RelayState=msc-rs-relay"
  sleep 1; kill $(cat $d/proxy.pid) 2>/dev/null; lsof -ti tcp:11872 | xargs kill 2>/dev/null; sleep 0.4
  $JAVA -cp $JAR eu.fbk.msclogger.conformance.Checker $MODEL $d/events.jsonl --json $d/checker-report.json >/dev/null 2>&1
}

for v in n291 n2100; do
  start_sp $v || exit 1
  for n in 1 2 3 4 5; do run_one $v attack $n "$ATK"; done
  for n in 1 2 3 4 5; do run_one $v conforming $n "$CONF"; done
  stop_sp $v
done
echo DONE
