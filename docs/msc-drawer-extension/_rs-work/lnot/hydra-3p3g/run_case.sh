#!/bin/bash
# usage: run_case.sh <jar> <scratch dir for the throw-away key>
# Runs 5 conforming + 5 attack on oryd/hydra v1.3.2 (affected) and v1.4.1 (first fixed image published).
set -u
JAR="$1"; KD="$2"; HERE="$(cd "$(dirname "$0")" && pwd)"
shasum -a 256 "$JAR" | grep -q '^6ae59d5a414ac834' || { echo "wrong jar"; exit 1; }
mkdir -p "$KD"; [ -f "$KD/priv.pem" ] || openssl genrsa -out "$KD/priv.pem" 2048 2>/dev/null
N=$(openssl rsa -in "$KD/priv.pem" -noout -modulus | cut -d= -f2 | xxd -r -p | base64 | tr '+/' '-_' | tr -d '=\n')
for pair in "affected v1.3.2" "fixed v1.4.1"; do
  set -- $pair; L=$1; T=$2; C=msc-lnot-hydra-$L
  docker run -d --name $C -p 127.0.0.1:12901:4444 -p 127.0.0.1:12902:4445 \
    -e DSN=memory -e SECRETS_SYSTEM=$(openssl rand -hex 16) -e URLS_SELF_ISSUER=http://localhost:12901/ \
    -e URLS_LOGIN=http://localhost:12919/login -e URLS_CONSENT=http://localhost:12919/consent \
    oryd/hydra:$T serve all --dangerous-force-http >/dev/null || exit 1
  for i in $(seq 60); do curl -sf http://localhost:12902/health/ready >/dev/null && break; sleep 1; done
  curl -s -o /dev/null -w "client %{http_code}\n" -X POST http://localhost:12902/clients -H 'Content-Type: application/json' -d "{\"client_id\":\"msc-pkjwt-client\",\"grant_types\":[\"authorization_code\"],\"response_types\":[\"code\"],\"scope\":\"openid\",\"redirect_uris\":[\"http://localhost:12919/cb\"],\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"msc-key-1\",\"use\":\"sig\",\"alg\":\"RS256\",\"e\":\"AQAB\",\"n\":\"$N\"}]}}"
  for m in conforming attack; do for n in 1 2 3 4 5; do
    python3 "$HERE/run_hydra.py" "$JAR" "$HERE/model.json" $L 12901 12902 $m $n "$KD/priv.pem"
  done; done
  docker logs $C > "$KD/$L-container.log" 2>&1
  docker rm -f $C >/dev/null
done
