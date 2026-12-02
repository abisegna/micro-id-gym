#!/bin/bash
# Runs one SAML scenario: restarts the logger proxy and the test SP with the given settings, replays the login
# through the proxy, and leaves the enriched events in runs/<name>/events.jsonl (also shown in MSC Drawer,
# session "saml-<name>", at http://localhost:5001).
# Usage: ./run_scenario.sh <name> "<SP environment>" "<saml_flow.py options>"
set -u
cd "$(dirname "$0")"
NAME=$1; SPENV=${2:-}; VOPTS=${3:-}
JAVA="${JAVA_HOME:-$(/usr/libexec/java_home)}/bin/java"
JAR=../../frontend/msc-logger-2/msc-logger-2.jar
RUN=runs/$NAME; mkdir -p "$RUN"; rm -f "$RUN/events.jsonl" "$RUN/outcome.log"
sed -e "s#\"sessionId\": \"saml-study\"#\"sessionId\": \"saml-$NAME\"#" \
    -e "s#\"eventLog\": \"events.jsonl\"#\"eventLog\": \"$RUN/events.jsonl\"#" \
    config/saml-keycloak.json > "$RUN/config.json"
SPENV="$SPENV OUTCOME_LOG=$RUN/outcome.log"
curl -s -X DELETE "http://localhost:5001/api/message/saml-$NAME" > /dev/null
# stop the previous proxy and SP by port (a pattern match could also hit unrelated processes)
for p in 8081 8082 5060; do lsof -ti tcp:$p -sTCP:LISTEN | xargs kill 2>/dev/null; done; sleep 1
nohup "$JAVA" -cp "$JAR" eu.fbk.msclogger.StandaloneProxy "$RUN/config.json" > "$RUN/proxy.log" 2>&1 &
env $SPENV nohup python3 -I sp/sp.py > "$RUN/sp.log" 2>&1 &
sleep 2
for i in 1 2 3 4 5 6 7 8; do curl -s -o /dev/null http://localhost:5060/ && break; sleep 1; done   # wait for the SP
echo "== scenario $NAME (SP: ${SPENV:-defaults}; browser: ${VOPTS:-plain})"
python3 -I saml_flow.py --proxy http://127.0.0.1:8081 $VOPTS
sleep 1
python3 -I - "$RUN/events.jsonl" <<'PY'
import json, sys
for i, l in enumerate(open(sys.argv[1]), 1):
    e = json.loads(l)
    md = {k: v['value'][:22] for k, v in e['metadata'].items() if k in ('ID', 'InResponseTo', 'RelayState', 'AssertionConsumerServiceURL', 'ResponseSignature', 'StatusCode')}
    print(f"{i:2}. {e['src']:>10} -> {e['dst']:<10} {e['label']:<13} {e['http'][:50]:<50} {md}" + (f"  ANOMALOUS: {e['anomalies']}" if e['anomalous'] else ''))
PY
