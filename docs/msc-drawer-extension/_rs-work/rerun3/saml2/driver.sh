#!/bin/bash
# Records 5 attack + 5 conforming runs per release (3.1.2 affected, 3.1.3 fixed) through the reference MSC Logger
# proxy and runs the shipped Checker. Verdict is read from the raw checker-report.json of each run.
set -u
BASE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$BASE/../../../../.." && pwd)"          # .../micro-id-gym
SCR="${SCR:-/private/tmp/claude-501/s/326614501222/scratchpad/rerun3}"   # throwaway keys / vendor trees (not committed)
JAR="$REPO/frontend/msc-logger-2/msc-logger-2.jar"
JAVA=$(/usr/libexec/java_home)/bin/java
MODEL=$BASE/models/model.json
CERT=$(cat $SCR/saml2/out/idp_cert_b64.txt)
ATK=$(cat $SCR/saml2/out/attack.query); CONF=$(cat $SCR/saml2/out/conforming.query)
PROXY=127.0.0.1:11862

start_sp(){ ver=$1; NAME=msc-rs-rerun3-saml2-$ver
  docker rm -f $NAME >/dev/null 2>&1
  docker run -d --name $NAME -p 127.0.0.1:11860:11860 \
    -v $SCR/saml2/$ver/vendor:/sp/vendor:ro -v $BASE/sp.php:/sp/sp.php:ro \
    -e IDP_CERT="$CERT" -e IDP_SSO=http://localhost:11861/idp/sso -e ACS_URL=http://localhost:11860/acs -e SP_ENTITY=http://localhost:11860/metadata \
    php:7.4-cli php -S 0.0.0.0:11860 /sp/sp.php >/dev/null
  for i in $(seq 1 40); do curl -s -o /dev/null http://127.0.0.1:11860/x && return 0; sleep 0.3; done; echo "SP $ver did not start"; return 1
}
stop_sp(){ docker rm -f msc-rs-rerun3-saml2-$1 >/dev/null 2>&1; }

run_one(){ ver=$1; scen=$2; n=$3; query=$4
  d=$BASE/runs/$ver-$scen-$n; mkdir -p $d
  sed "s/__SID__/saml2-$ver-$scen-$n/" $BASE/config.tmpl.json > $d/config.json
  cp $SCR/keys/idp.crt $d/signer.crt
  lsof -ti tcp:11862 | xargs kill 2>/dev/null; sleep 0.5
  ( cd $d && $JAVA -cp $JAR eu.fbk.msclogger.StandaloneProxy config.json >proxy.log 2>&1 & echo $! > proxy.pid )
  for i in $(seq 1 40); do (echo >/dev/tcp/127.0.0.1/11862) 2>/dev/null && break; sleep 0.3; done
  jar=$(mktemp)
  curl -s -o /dev/null -x $PROXY -c $jar "http://localhost:11860/login"
  curl -s -o /dev/null -x $PROXY -b $jar -c $jar -L "http://localhost:11860/acs?$query"
  sleep 1; kill $(cat $d/proxy.pid) 2>/dev/null; lsof -ti tcp:11862 | xargs kill 2>/dev/null; sleep 0.5
  $JAVA -cp $JAR eu.fbk.msclogger.conformance.Checker $MODEL $d/events.jsonl --json $d/checker-report.json >/dev/null 2>&1
}

for ver in v312 v313; do
  start_sp $ver || exit 1
  for n in 1 2 3 4 5; do run_one $ver attack $n "$ATK"; done
  for n in 1 2 3 4 5; do run_one $ver conforming $n "$CONF"; done
  stop_sp $ver
done
echo "DONE"
