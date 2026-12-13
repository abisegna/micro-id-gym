#!/bin/bash
# Records and checks the 10 runs of one release (5 conforming, 5 attack) against a resource server that already
# listens on localhost:$RS_PORT. usage: run_cells.sh <case-dir> <release> <scratch-dir>
#   scratch-dir (outside the repository): jar/msc-logger-2.jar (git show HEAD:frontend/msc-logger-2/msc-logger-2.jar),
#   keys/ (mint.py keygen), trash/.
# conforming = an access token for the API (aud = API identifier); attack = the ID Token that the same tenant issues
# to the application at login (aud = client id, nonce), presented as bearer access token: the advisory's condition.
set -u
CASE=$(cd "$1" && pwd); REL=$2; SC=$(cd "$3" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
JAVA=${JAVA17:-/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home/bin/java}
JAR=$SC/jar/msc-logger-2.jar
RS_PORT=13110; PROXY_PORT=13101; KID=nr6g1-key-1
ISS=https://nr6g1.auth0.test/; API=https://api.nr6g1.test; CLIENT=nr6g1-client-id
wait_port() { i=0; while [ $i -lt 120 ]; do lsof -ti tcp:$1 -sTCP:LISTEN >/dev/null 2>&1 && return 0; sleep 0.25; i=$((i+1)); done; return 1; }
for cell in conforming attack; do
  for n in 1 2 3 4 5; do
    RUN="$CASE/runs/$REL/$cell/$n"; mkdir -p "$RUN"
    lsof -ti tcp:$PROXY_PORT -sTCP:LISTEN >/dev/null 2>&1 && { echo "proxy port busy"; exit 1; }
    cp "$SC/keys/jwks.json" "$RUN/jwks.json"
    cat > "$RUN/config.json" <<CFG
{
 "protocol": "OIDC",
 "sessionId": "nr6g1-$(basename "$CASE")-$REL-$cell-$n",
 "webapp": "",
 "eventLog": "events.jsonl",
 "keepAnomalous": true,
 "defaultSource": "User-Agent",
 "listeners": {"$PROXY_PORT": "User-Agent"},
 "endpoints": [{"actor": "RS", "host": "localhost:$RS_PORT", "path": "/api/*"}],
 "labels": [{"label": "ResourceRequest", "generic": "Request", "path": "/api/*"}],
 "metadata": ["error", "error_description", "WWW-Authenticate"],
 "presentedTokens": {"bearer": true, "cookies": [], "headers": [], "params": [], "actors": ["RS"], "jwks": ["jwks.json"]}
}
CFG
    CL="$SC/claims-$$.json"
    if [ "$cell" = conforming ]; then
      printf '{"iss":"%s","sub":"auth0|nr6g1alice","aud":"%s","azp":"%s","scope":"read:messages"}' "$ISS" "$API" "$CLIENT" > "$CL"
      TOKEN=$(python3 "$HERE/mint.py" sign "$SC/keys" $KID at+jwt "$CL")
    else
      printf '{"iss":"%s","sub":"auth0|nr6g1alice","aud":"%s","nonce":"%s","sid":"%s","name":"Alice","email":"alice@nr6g1.test"}' \
        "$ISS" "$CLIENT" "$(openssl rand -hex 12)" "$(openssl rand -hex 8)" > "$CL"
      TOKEN=$(python3 "$HERE/mint.py" sign "$SC/keys" $KID JWT "$CL")
    fi
    mv -f "$CL" "$SC/trash/claims-$REL-$cell-$n-$$.json"
    (
      cd "$RUN" || exit 1
      "$JAVA" -cp "$JAR" eu.fbk.msclogger.StandaloneProxy config.json > proxy.log 2>&1 &
      P=$!
      wait_port $PROXY_PORT || echo "proxy not listening" >&2
      curl -s -o /dev/null -w '%{http_code}' -x "http://127.0.0.1:$PROXY_PORT" -H 'Accept: application/json' \
        -H "Authorization: Bearer $TOKEN" "http://localhost:$RS_PORT/api/private" > http-status.txt
      sleep 1
      kill $P 2>/dev/null; wait $P 2>/dev/null
      "$JAVA" -cp "$JAR" eu.fbk.msclogger.conformance.Checker "$CASE/model.json" events.jsonl --json checker-report.json > checker.log 2>&1
    )
    unset TOKEN
    echo "$REL $cell $n http=$(cat "$RUN/http-status.txt" 2>/dev/null) leak=$(grep -c 'eyJhbGci' "$RUN/events.jsonl" 2>/dev/null)"
  done
done
