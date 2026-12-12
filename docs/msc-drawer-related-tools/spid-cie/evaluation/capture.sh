#!/bin/bash
set -u
BASE="${MSC_SPIDCIE_BASE:?set MSC_SPIDCIE_BASE to the working directory with the SP sources and the test IdP configuration}"
JAR="$(cd "$(dirname "$0")/../../../.." && pwd)/frontend/msc-logger-2/msc-logger-2.jar"
JAVA=$(/usr/libexec/java_home 2>/dev/null)/bin/java
PY="$(cd "$(dirname "$0")/../../.." && pwd)/msc-drawer-conformance-clients/.venv/bin/python"
NAME=$1; T=$2
CONFIG=${3:-$BASE/cap/proxy-config.json}
LOGIN=${4:-/home/login?idpname=SpidSpTest}
ACS=${5:-/signin-spid}
D=$BASE/cap/runs/$NAME; mkdir -p "$D"
sed "s#EVENTLOG#$D/events.jsonl#" "$CONFIG" > "$D/config.json"
rm -f "$D/events.jsonl"
export MSC_LOGGER_TLS_PASSWORD="${MSC_LOGGER_TLS_PASSWORD:?set MSC_LOGGER_TLS_PASSWORD to the password of the test keystore of the proxy}"
for p in $(lsof -ti tcp:8081 -sTCP:LISTEN 2>/dev/null); do kill "$p" 2>/dev/null; done
sleep 1
"$JAVA" -cp "$JAR" eu.fbk.msclogger.StandaloneProxy "$D/config.json" > "$D/proxy.log" 2>&1 &
PROXY=$!
sleep 2
"$PY" "$BASE/spid_browser.py" --proxy http://127.0.0.1:8081 --idp http://localhost:8088 --sso /sso \
  --sp https://localhost:5001 --login "$LOGIN" --acs "$ACS" --app /home/loggedin --transform "$T" > "$D/browser.log" 2>&1
tail -1 "$D/browser.log"
sleep 1
kill $PROXY 2>/dev/null
for p in $(lsof -ti tcp:8081 -sTCP:LISTEN 2>/dev/null); do kill "$p" 2>/dev/null; done
echo "events: $(wc -l < "$D/events.jsonl" 2>/dev/null || echo 0)"
