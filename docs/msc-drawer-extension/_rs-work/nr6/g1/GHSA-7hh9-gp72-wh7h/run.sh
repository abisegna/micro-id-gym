#!/bin/bash
# GHSA-7hh9-gp72-wh7h, auth0/login 7.19.0 + auth0/auth0-php 8.17.0 (affected) and auth0/login 7.20.0 + auth0/auth0-php 8.18.0 (fixed).
# usage: run.sh <scratch-dir>   scratch-dir/c2/<release>/ = laravel/laravel 12 project from Packagist with the wrapper
#   release, "php artisan vendor:publish --tag auth0" (publishes the package config/auth0.php unchanged),
#   app/api.php as routes/api.php (registered in bootstrap/app.php), .env from app/env.example.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); SC=$(cd "$1" && pwd)
for v in 7.19.0 7.20.0; do
  docker run -d --name nr6g1-rs --network nr6g1-net -p 127.0.0.1:13110:8000 -v "$SC/c2/$v:/app" -w /app \
    php:8.3-cli php artisan serve --host 0.0.0.0 --port 8000 >/dev/null
  i=0; while [ $i -lt 60 ]; do curl -s -o /dev/null http://localhost:13110/up && break; sleep 1; i=$((i+1)); done
  mkdir -p "$HERE/runs/$v"
  { echo "no token: $(curl -s -o /dev/null -w '%{http_code}' -H 'Accept: application/json' http://localhost:13110/api/private)"
    echo "bearer not-a-jwt: $(curl -s -o /dev/null -w '%{http_code}' -H 'Accept: application/json' -H 'Authorization: Bearer not-a-jwt' http://localhost:13110/api/private)"
  } > "$HERE/runs/$v/sanity.txt"
  "$HERE/../common/run_cells.sh" "$HERE" $v "$SC"
  docker logs nr6g1-rs > "$SC/trash/c2-$v-rs.log" 2>&1
  docker rm -f nr6g1-rs >/dev/null
done
