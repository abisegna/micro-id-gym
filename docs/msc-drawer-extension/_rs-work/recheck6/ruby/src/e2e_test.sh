#!/bin/bash
set -u
cd "$(dirname "$0")"
CERTB64=$(openssl x509 -in idp/idp.crt -outform DER | base64 | tr -d '\n')
CID="msc-recheck6-sp"
ISSUER="http://msc-idp-recheck6/metadata"
PORT=12170
ACS="http://localhost:$PORT/acs"

urlenc() { python3 -c 'import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))' "$1"; }

run_one() {
  rel="$1"; mode="$2"; nm="$3"
  R=$(docker run --rm -e MODE="$mode" -e NAMEID="$nm" -e ISSUER="$ISSUER" -e ACS="$ACS" -e AUD="$CID" \
      -v "$PWD/builder.rb:/b.rb:ro" -v "$PWD/idp:/idp:ro" "msc-recheck6-rs:$rel" ruby /b.rb)
  E=$(urlenc "$R")
  code=$(curl -s -o /tmp/rc6_acs.txt -w '%{http_code}' -c /tmp/rc6.jar "http://localhost:$PORT/acs" --data "SAMLResponse=$E")
  app=$(curl -s -b /tmp/rc6.jar "http://localhost:$PORT/app")
  echo "[$rel/$mode] acs_http=$code app=$app err=$(head -c 140 /tmp/rc6_acs.txt)"
  rm -f /tmp/rc6.jar
}

test_rel() {
  rel="$1"
  docker rm -f rc6-sp >/dev/null 2>&1
  docker run -d --name rc6-sp -p "127.0.0.1:$PORT:$PORT" \
    -e CID="$CID" -e IDP_SSO="$ISSUER" -e ACS="$ACS" -e IDP_CERT="$CERTB64" -e PORT="$PORT" \
    "msc-recheck6-rs:$rel" bundle exec ruby /app/app.rb >/dev/null
  sleep 3
  run_one "$rel" genuine tester
  run_one "$rel" void victim-impersonated
  docker rm -f rc6-sp >/dev/null 2>&1
}

test_rel 1.17.0
test_rel 1.18.0
