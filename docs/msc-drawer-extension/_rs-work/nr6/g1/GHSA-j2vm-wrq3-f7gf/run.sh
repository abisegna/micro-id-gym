#!/bin/bash
# GHSA-j2vm-wrq3-f7gf (CVE-2025-68129), auth0/auth0-php 8.17.0 (affected) and 8.18.0 (fixed), from Packagist.
# usage: run.sh <scratch-dir>   scratch-dir/c1/<release>/ = composer project (auth0/auth0-php:<release>, guzzlehttp/guzzle)
#                               with app/index.php copied to public/index.php. Needs container nr6g1-jwks on network nr6g1-net.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); SC=$(cd "$1" && pwd)
for v in 8.17.0 8.18.0; do
  docker run -d --name nr6g1-rs --network nr6g1-net -p 127.0.0.1:13110:8000 -v "$SC/c1/$v:/app:ro" \
    -e AUTH0_DOMAIN=nr6g1.auth0.test -e AUTH0_CLIENT_ID=nr6g1-client-id -e AUTH0_AUDIENCE=https://api.nr6g1.test \
    -e AUTH0_TOKEN_JWKS_URI=http://nr6g1-jwks/.well-known/jwks.json \
    php:8.3-cli php -S 0.0.0.0:8000 /app/public/index.php >/dev/null
  i=0; while [ $i -lt 60 ]; do curl -s -o /dev/null http://localhost:13110/api/private && break; sleep 1; i=$((i+1)); done
  "$HERE/../common/run_cells.sh" "$HERE" $v "$SC"
  docker logs nr6g1-rs > "$SC/trash/c1-$v-rs.log" 2>&1
  docker rm -f nr6g1-rs >/dev/null
done
