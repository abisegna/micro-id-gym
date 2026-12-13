#!/bin/bash
set -u
cd "$(dirname "$0")"
CERTB64=$(openssl x509 -in ../../ruby/src/idp/idp.crt -outform DER | base64 | tr -d '\n')
IDPDIR="$(cd ../../ruby/src/idp && pwd)"
SP_ENTITY="http://localhost:12182/metadata"
ISSUER="http://msc-idp-recheck6/metadata"
IDP_SSO="http://msc-idp-recheck6/sso"
PORT=12182
ACS="http://localhost:$PORT/acs"

urlenc() { python3 -c 'import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))' "$1"; }

run_one() {
  tag="$1"; mode="$2"; nm="$3"
  R=$(docker run --rm -e MODE="$mode" -e NAMEID="$nm" -e ISSUER="$ISSUER" -e ACS="$ACS" -e AUD="$SP_ENTITY" -e REQID="" \
      -v "$PWD/builder.php:/b.php:ro" -v "$IDPDIR:/idp:ro" "msc-recheck6-php:$tag" php /b.php)
  code=$(curl -s -o /tmp/pacs.txt -w '%{http_code}' -c /tmp/p.jar "http://localhost:$PORT/acs" --data "SAMLResponse=$(urlenc "$R")")
  app=$(curl -s -b /tmp/p.jar "http://localhost:$PORT/app")
  echo "[$tag/$mode] acs_http=$code app=$app err=$(head -c 170 /tmp/pacs.txt)"
  rm -f /tmp/p.jar
}

test_tag() {
  tag="$1"
  docker rm -f rc6-php >/dev/null 2>&1
  docker run -d --name rc6-php -p "127.0.0.1:$PORT:12182" \
    -e IDP_ENTITY="$ISSUER" -e IDP_SSO="$IDP_SSO" -e IDP_CERT="$CERTB64" -e SP_ENTITY="$SP_ENTITY" -e ACS_URL="$ACS" \
    "msc-recheck6-php:$tag" >/dev/null
  sleep 3
  run_one "$tag" genuine tester
  run_one "$tag" void victim-impersonated
  docker rm -f rc6-php >/dev/null 2>&1
}

test_tag aff
test_tag fix
