#!/bin/bash
# Generate the throwaway IdP key/cert used by builder.rb / builder.php (never committed).
set -e
d="$(dirname "$0")/idp"; mkdir -p "$d"
openssl req -x509 -newkey rsa:2048 -keyout "$d/idp.key" -out "$d/idp.crt" -days 400 -nodes \
  -subj "/C=US/O=MSC-Recheck6/CN=msc-idp-recheck6"
echo "wrote $d/idp.{key,crt}"
