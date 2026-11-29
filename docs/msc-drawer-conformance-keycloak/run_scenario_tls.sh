#!/bin/bash
# Runs one scenario over HTTPS: Keycloak 26 on https://localhost:8443 (docker-compose-tls.yml), the test Client on
# https://localhost:5050, and the MSC Logger standalone proxy intercepting TLS with the test certificates of
# tls/make_certs.sh. Leaves the enriched events in runs/<name>/events.jsonl and the browser log on stdout.
# Usage: ./run_scenario_tls.sh <name> "<RP environment>" "<verify_flow.py options>"
set -u
cd "$(dirname "$0")"
NAME=$1; RPENV=${2:-}; VOPTS=${3:-}
JAVA="${JAVA_HOME:-$(/usr/libexec/java_home)}/bin/java"
JAR=../../frontend/msc-logger-2/msc-logger-2.jar
CERTS=$(pwd)/tls/certs
RUN=runs/$NAME; mkdir -p "$RUN"; rm -f "$RUN/events.jsonl" "$RUN/token.log"
python3 -I - "$RUN" "$CERTS" <<'PY'
import json, sys
run, certs = sys.argv[1], sys.argv[2]
c = json.load(open('config/oidc-keycloak.json'))
s = json.dumps(c).replace('localhost:8080', 'localhost:8443')
c = json.loads(s)
c.update(sessionId='kc-' + run.split('/')[-1], eventLog=run + '/events.jsonl', webapp='http://localhost:5001',
         tls={'keystore': certs + '/leaf.p12', 'trust': certs + '/ca.pem'})
json.dump(c, open(run + '/config.json', 'w'), indent=1)
PY
export MSC_LOGGER_TLS_PASSWORD=$(grep '^MSC_LOGGER_TLS_PASSWORD=' .env | cut -d= -f2)
TLSENV="TOKEN_LOG=$RUN/token.log RP_BASE=https://localhost:5050 TLS_CERT=$CERTS/leaf.pem TLS_KEY=$CERTS/leaf.key CA_FILE=$CERTS/ca.pem ISSUER=https://localhost:8443/realms/msc-study"
pkill -f 'eu.fbk.msclogger.StandaloneProxy' ; pkill -f 'rp/rp.py' ; sleep 1
nohup "$JAVA" -cp "$JAR" eu.fbk.msclogger.StandaloneProxy "$RUN/config.json" > "$RUN/proxy.log" 2>&1 &
env $TLSENV $RPENV HTTP_PROXY=http://127.0.0.1:8082 nohup python3 -I rp/rp.py > "$RUN/rp.log" 2>&1 &
unset MSC_LOGGER_TLS_PASSWORD
sleep 2
echo "== scenario $NAME over TLS (RP: ${RPENV:-defaults}; browser: ${VOPTS:-plain})"
env RP_BASE=https://localhost:5050 CA_FILE=$CERTS/ca.pem python3 -I verify_flow.py --proxy http://127.0.0.1:8081 $VOPTS
sleep 1
python3 -I - "$RUN/events.jsonl" <<'PY'
import json, sys
for i, l in enumerate(open(sys.argv[1]), 1):
    e = json.loads(l)
    md = {k: v['value'][:24] for k, v in e['metadata'].items() if k in ('state', 'redirect_uri', 'code', 'error')}
    print(f"{i:2}. {e['src']:>10} -> {e['dst']:<10} {e['label']:<13} {e['http'][:58]:<58} {md}" + (f"  ANOMALOUS: {e['anomalies']}" if e['anomalous'] else ''))
PY
