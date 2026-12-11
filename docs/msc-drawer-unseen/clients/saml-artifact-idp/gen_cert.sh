#!/bin/sh
# Test key and self-signed certificate of IdP B (CN and SAN localhost): its TLS certificate on 8704 and its signing
# certificate in the SP metadata. The Logger presents the same certificate when it terminates TLS (logger.p12).
# Generated per machine; not committed.
cd "$(dirname "$0")"
: "${MSC_TEST_SECRET:?set MSC_TEST_SECRET}"   # keystore password of logger.p12 (docs/msc_test_env.py)
export MSC_TEST_SECRET
[ -f cert.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -keyout key.pem -out cert.pem
[ -f logger.p12 ] || openssl pkcs12 -export -inkey key.pem -in cert.pem -name localhost -passout env:MSC_TEST_SECRET -out logger.p12
