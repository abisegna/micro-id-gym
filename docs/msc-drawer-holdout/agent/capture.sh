#!/bin/bash
# Records traces driven in the browser pane of the desktop app (no proxy setting), through shim.py.
#   ./capture.sh setup                      Keycloak on 8090, shim on 5050/8080 (once)
#   ./capture.sh start <id> ["<Client settings>"]   logger + Client for one trace, capture on
#   ./capture.sh stop                       capture off, logger and Client stopped; prints the number of events
#   ./capture.sh teardown                   shim stopped, Keycloak back on 8080
# MSC Checker is not run. Same logger, configuration and frozen jar as ../capture.sh.
set -u
cd "$(dirname "$0")"
HOLD=..; KC=../../msc-drawer-conformance-keycloak
ROUND=${HOLDOUT_ROUND:-round-2}
JAVA="${JAVA_HOME:-$(/usr/libexec/java_home)}/bin/java"
JAR=$(ls $HOLD/$ROUND/checker/*.jar | head -1)
case "$1" in
setup)
  (cd $KC && docker compose -f docker-compose.yml -f "$OLDPWD/compose-override.yml" up -d)
  for i in $(seq 1 60); do curl -sf http://localhost:8090/realms/msc-study/.well-known/openid-configuration >/dev/null && break; sleep 3; done
  rm -f capturing; pkill -f 'agent/shim.py|python3 -I shim.py'
  nohup python3 -I shim.py > shim.log 2>&1 &
  sleep 1; cat shim.log ;;
start)
  ID=$2; RPENV=${3:-}; OUT=$HOLD/$ROUND/traces/$ID
  if [ -e "$OUT/events.jsonl" ]; then echo "trace $ID already exists"; exit 1; fi
  mkdir -p "$OUT"
  sed -e "s#\"sessionId\": \"keycloak-study\"#\"sessionId\": \"holdout-$ID\"#" \
      -e "s#\"eventLog\": \"events.jsonl\"#\"eventLog\": \"$(cd $OUT && pwd)/events.jsonl\"#" \
      "$KC/config/oidc-keycloak.json" > "$OUT/config.json"
  { echo "client_settings=$RPENV"; date -u +"captured_at=%Y-%m-%dT%H:%M:%SZ"; echo "browser=desktop app browser pane, driven by the agent, via agent/shim.py";
    shasum -a 256 "$JAR" | sed 's/^/logger_jar_sha256=/'; } > "$OUT/capture.txt"
  pkill -f 'eu.fbk.msclogger.StandaloneProxy'; pkill -f 'rp/rp.py'; sleep 1
  nohup "$JAVA" -cp "$JAR" eu.fbk.msclogger.StandaloneProxy "$OUT/config.json" > "$OUT/proxy.log" 2>&1 &
  env $RPENV PORT=5051 ISSUER=http://localhost:8080/realms/msc-study HTTP_PROXY=http://127.0.0.1:8082 \
      nohup python3 -I "$KC/rp/rp.py" > "$OUT/rp.log" 2>&1 &
  sleep 2; echo "$ID" > capturing; echo "capturing $ID (Client: ${RPENV:-defaults})" ;;
stop)
  ID=$(cat capturing 2>/dev/null); rm -f capturing
  sleep 1; pkill -f 'eu.fbk.msclogger.StandaloneProxy'
  # the Client stays up (no capture) so that the browser can log out of Keycloak between traces
  pkill -f 'rp/rp.py'; nohup env PORT=5051 python3 -I "$KC/rp/rp.py" > /dev/null 2>&1 &
  echo "$(grep -c . $HOLD/$ROUND/traces/$ID/events.jsonl 2>/dev/null || echo 0) events in $ID" ;;
teardown)
  rm -f capturing; kill $(lsof -tiTCP:5050 -sTCP:LISTEN) $(lsof -tiTCP:8080 -sTCP:LISTEN -c Python) 2>/dev/null; pkill -f 'eu.fbk.msclogger.StandaloneProxy'; pkill -f 'rp/rp.py'
  (cd $KC && docker compose up -d) ;;
esac
