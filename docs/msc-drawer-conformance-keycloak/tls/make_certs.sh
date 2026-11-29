#!/bin/bash
# Generates a local test CA and a certificate for localhost and attacker.localhost, used by Keycloak, the test Client,
# and the TLS interception of the MSC Logger standalone proxy. Test-only material, written to tls/certs/ (not committed).
# The keystore password is MSC_LOGGER_TLS_PASSWORD in ../.env (generated here if missing).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p certs && cd certs
ENVF=../../.env
grep -q '^MSC_LOGGER_TLS_PASSWORD=' "$ENVF" 2>/dev/null || echo "MSC_LOGGER_TLS_PASSWORD=$(openssl rand -hex 16)" >> "$ENVF"
PW=$(grep '^MSC_LOGGER_TLS_PASSWORD=' "$ENVF" | cut -d= -f2)
cat > leaf.cnf <<CNF
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[ext]
subjectAltName = DNS:localhost, DNS:attacker.localhost, IP:127.0.0.1
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
CNF
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=MSC Drawer test CA" -config leaf.cnf -extensions ca -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout leaf.key -out leaf.csr 2>/dev/null
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile leaf.cnf -extensions ext -out leaf.pem 2>/dev/null
cat leaf.pem ca.pem > leaf-chain.pem
openssl pkcs12 -export -inkey leaf.key -in leaf-chain.pem -name localhost -passout "pass:$PW" -out leaf.p12
chmod 644 leaf.key leaf.pem   # readable by the Keycloak container
echo "test certificates written to tls/certs/"
