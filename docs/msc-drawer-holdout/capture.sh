#!/bin/bash
# Records one manual trace for the holdout: starts the logger proxy and the test Client, opens a clean Chrome profile
# that sends all traffic (localhost included) through the proxy, and waits. Do the login by hand, including any
# tampering, then press Enter here. The checker is NOT run: only the number of logged events is printed.
#
# Usage: ./capture.sh <trace-id> ["<Client settings>"]   (round: HOLDOUT_ROUND, default round-2)
#   Client settings (optional), as in run_scenario.sh: CHECK_STATE=0, CLIENT_ID=msc-rp-lax, CLIENT_AUTH=post,
#   REDIRECT_URI=http://attacker.localhost:6060/cb
# Needs Keycloak 26 running (docker compose up -d in ../msc-drawer-conformance-keycloak).
set -u
cd "$(dirname "$0")"
ID=$1; RPENV=${2:-}
KC=../msc-drawer-conformance-keycloak
JAVA="${JAVA_HOME:-$(/usr/libexec/java_home)}/bin/java"
ROUND=${HOLDOUT_ROUND:-round-2}
JAR=$(ls $ROUND/checker/*.jar | head -1)
OUT=$ROUND/traces/$ID
if [ -e "$OUT/events.jsonl" ]; then echo "trace $ID already exists"; exit 1; fi
mkdir -p "$OUT"
sed -e "s#\"sessionId\": \"keycloak-study\"#\"sessionId\": \"holdout-$ID\"#" \
    -e "s#\"eventLog\": \"events.jsonl\"#\"eventLog\": \"$OUT/events.jsonl\"#" \
    "$KC/config/oidc-keycloak.json" > "$OUT/config.json"
echo "client_settings=$RPENV" > "$OUT/capture.txt"
date -u +"captured_at=%Y-%m-%dT%H:%M:%SZ" >> "$OUT/capture.txt"
shasum -a 256 "$JAR" | sed 's/^/logger_jar_sha256=/' >> "$OUT/capture.txt"
pkill -f 'eu.fbk.msclogger.StandaloneProxy'; pkill -f 'rp/rp.py'; sleep 1
nohup "$JAVA" -cp "$JAR" eu.fbk.msclogger.StandaloneProxy "$OUT/config.json" > "$OUT/proxy.log" 2>&1 &
env $RPENV ISSUER=http://localhost:8080/realms/msc-study HTTP_PROXY=http://127.0.0.1:8082 \
    nohup python3 -I "$KC/rp/rp.py" > "$OUT/rp.log" 2>&1 &
sleep 2
PROFILE=$(mktemp -d)
open -na "Google Chrome" --args --user-data-dir="$PROFILE" --no-first-run --proxy-server=127.0.0.1:8081 \
    --proxy-bypass-list="<-loopback>" "http://localhost:5050/"
echo "== trace $ID (Client: ${RPENV:-defaults})"
echo "Start the login at http://localhost:5050/login in the Chrome window that just opened (test user in $KC/.env)."
read -r -p "Press Enter when the trace is complete... " _
pkill -f "user-data-dir=$PROFILE"; pkill -f 'eu.fbk.msclogger.StandaloneProxy'; pkill -f 'rp/rp.py'
rm -rf "$PROFILE"
echo "$(grep -c . "$OUT/events.jsonl" 2>/dev/null || echo 0) events saved in $OUT/events.jsonl"
echo "Now write what you did and the findings you expect with ./annotate.sh (before running evaluate.py)."
