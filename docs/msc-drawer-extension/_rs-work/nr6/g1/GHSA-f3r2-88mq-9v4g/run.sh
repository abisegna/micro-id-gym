#!/bin/bash
# GHSA-f3r2-88mq-9v4g, auth0/symfony 5.5.0 + auth0/auth0-php 8.17.0 (affected) and auth0/symfony 5.6.0 + auth0/auth0-php 8.18.0 (fixed).
# usage: run.sh <scratch-dir>   scratch-dir/c3/<release>/ = symfony/skeleton 7.4 project from Packagist with the bundle
#   release and guzzlehttp/guzzle, Auth0\Symfony\Auth0Bundle added to config/bundles.php, app/auth0.yaml and
#   app/security.yaml in config/packages/, app/ApiController.php in src/Controller/.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); SC=$(cd "$1" && pwd)
for v in 5.5.0 5.6.0; do
  docker run -d --name nr6g1-rs --network nr6g1-net -p 127.0.0.1:13110:8000 -v "$SC/c3/$v:/app" -w /app \
    -e APP_ENV=prod -e APP_DEBUG=0 -e APP_SECRET="$(openssl rand -hex 16)" \
    -e AUTH0_DOMAIN=nr6g1.auth0.test -e AUTH0_CLIENT_ID=nr6g1-client-id -e AUTH0_CLIENT_SECRET="$(openssl rand -hex 16)" \
    -e AUTH0_API_AUDIENCE=https://api.nr6g1.test -e AUTH0_TOKEN_JWKS_URI=http://nr6g1-jwks/.well-known/jwks.json \
    php:8.3-cli php -S 0.0.0.0:8000 -t /app/public /app/public/index.php >/dev/null
  i=0; while [ $i -lt 60 ]; do curl -s -o /dev/null http://localhost:13110/ && break; sleep 1; i=$((i+1)); done
  mkdir -p "$HERE/runs/$v"
  { echo "no token: $(curl -s -o /dev/null -w '%{http_code}' -H 'Accept: application/json' http://localhost:13110/api/private)"
    echo "bearer not-a-jwt: $(curl -s -o /dev/null -w '%{http_code}' -H 'Accept: application/json' -H 'Authorization: Bearer not-a-jwt' http://localhost:13110/api/private)"
  } > "$HERE/runs/$v/sanity.txt"
  "$HERE/../common/run_cells.sh" "$HERE" $v "$SC"
  docker logs nr6g1-rs > "$SC/trash/c3-$v-rs.log" 2>&1
  docker rm -f nr6g1-rs >/dev/null
done
