#!/bin/bash
# Runs one scenario with a third-party Client: restarts the logger proxy and the Client, replays the login through the
# proxy with the browser driver of ../msc-drawer-conformance-keycloak, and leaves the events in runs/<name>/events.jsonl.
# Usage: ./run_client_scenario.sh <name> <client file in clients/> "<Client environment>" "<verify_flow.py options>"
set -u
cd "$(dirname "$0")"
NAME=$1; CLIENT=$2; CENV=${3:-}; VOPTS=${4:-}
# IDP=dex runs the scenario on the Dex of ../msc-drawer-conformance-dex, into runs-dex/
IDP=${IDP:-keycloak}
if [ "$IDP" = dex ]; then KC=../msc-drawer-conformance-dex; CONFIG=config/oidc-dex-clients.json; RUNS=runs-dex
else KC=../msc-drawer-conformance-keycloak; CONFIG=config/oidc-keycloak-clients.json; RUNS=runs; fi
JAVA="${JAVA_HOME:-$(/usr/libexec/java_home)}/bin/java"
JAR=../../frontend/msc-logger-2/msc-logger-2.jar
RUN=$RUNS/$NAME; mkdir -p "$RUN"; rm -f "$RUN/events.jsonl" "$RUN/client.log" "$RUN/client.db"
sed -e 's#"webapp": "http://localhost:5000"#"webapp": ""#' \
    -e "s#\"eventLog\": \"events.jsonl\"#\"eventLog\": \"$RUN/events.jsonl\"#" \
    "$CONFIG" > "$RUN/config.json"
pkill -f 'eu.fbk.msclogger.StandaloneProxy' ; pkill -f 'rp/rp.py' ; pkill -f 'clients/.*_client.py' ; sleep 1
nohup "$JAVA" -cp "$JAR" eu.fbk.msclogger.StandaloneProxy "$RUN/config.json" > "$RUN/proxy.log" 2>&1 &
env $CENV IDP=$IDP CLIENT_LOG=$RUN/client.log CLIENT_DB=$RUN/client.db HTTP_PROXY=http://127.0.0.1:8082 \
    nohup .venv/bin/python "clients/$CLIENT" > "$RUN/client.out" 2>&1 &
sleep 2
for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null http://localhost:5050/ && break; sleep 1; done
echo "== scenario $NAME (Client: $CLIENT ${CENV:-defaults}; browser: ${VOPTS:-plain})"
python3 -I "$KC/verify_flow.py" --proxy http://127.0.0.1:8081 $VOPTS
sleep 1
pkill -f 'clients/.*_client.py' ; pkill -f 'eu.fbk.msclogger.StandaloneProxy'
echo '-- client log'; cat "$RUN/client.log" 2>/dev/null
