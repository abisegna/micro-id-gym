#!/bin/bash
# Runs one authentik SAML scenario through the MSC Logger proxy and leaves the enriched events in
# runs/<name>/events.jsonl (also shown in MSC Drawer, session "saml-authentik-<name>", at http://localhost:5001).
# The Service Provider is the running authentik (AK_URL); the IdP is the Keycloak 26 of ../msc-drawer-conformance-keycloak.
# Usage: ./run_scenario.sh <name> <AK_URL> "<authentik_saml_flow.py options>"
set -u
cd "$(dirname "$0")"
NAME=$1; AK_URL=${2:-http://localhost:9100}; VOPTS=${3:-}
JAVA="${JAVA_HOME:-$(/usr/libexec/java_home)}/bin/java"
JAR=../../frontend/msc-logger-2/msc-logger-2.jar
RUN=runs/$NAME; mkdir -p "$RUN"; rm -f "$RUN/events.jsonl"
sed -e "s#\"sessionId\": \"saml-authentik\"#\"sessionId\": \"saml-authentik-$NAME\"#" \
    -e "s#\"eventLog\": \"events.jsonl\"#\"eventLog\": \"$RUN/events.jsonl\"#" \
    config/saml-authentik.json > "$RUN/config.json"
curl -s -X DELETE "http://localhost:5001/api/message/saml-authentik-$NAME" > /dev/null 2>&1
# stop a previous proxy by port (a pattern match could also hit unrelated processes)
for p in 8081 8082; do lsof -ti tcp:$p -sTCP:LISTEN | xargs kill 2>/dev/null; done; sleep 1
nohup "$JAVA" -cp "$JAR" eu.fbk.msclogger.StandaloneProxy "$RUN/config.json" > "$RUN/proxy.log" 2>&1 &
# wait for the proxy to accept and forward a request (JVM cold start can exceed a few seconds under load);
# probe a non-model endpoint (health) so the readiness check leaves no event in the capture
for i in $(seq 1 20); do
  curl -s -o /dev/null -x http://127.0.0.1:8081 "$AK_URL/-/health/live/" && break; sleep 1
done
echo "== scenario $NAME (SP: $AK_URL; browser: ${VOPTS:-plain})"
AK_URL=$AK_URL python3 -I authentik_saml_flow.py --proxy http://127.0.0.1:8081 $VOPTS
sleep 1
# drop the readiness-probe (health) events: they are not model traffic
if [ -f "$RUN/events.jsonl" ]; then
  python3 -I -c "import sys; open('$RUN/e','w').writelines(l for l in open('$RUN/events.jsonl') if '/-/health/' not in l)"
  mv "$RUN/e" "$RUN/events.jsonl"
fi
python3 -I - "$RUN/events.jsonl" <<'PY'
import json, sys
for i, l in enumerate(open(sys.argv[1]), 1):
    e = json.loads(l)
    md = {k: v['value'][:26] for k, v in e['metadata'].items() if k in ('ID', 'InResponseTo', 'Recipient', 'Audience', 'Destination')}
    print(f"{i:2}. {e['src']:>10} -> {e['dst']:<10} {e['label']:<13} {e['http'][:46]:<46} {md}" + (f"  ANOMALOUS: {e['anomalies']}" if e.get('anomalous') else ''))
PY
