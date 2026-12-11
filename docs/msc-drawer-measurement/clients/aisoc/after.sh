#!/bin/sh
# One-shot set-up for AiSOC v24.4.0, run on the host after the API is ready.
# The OIDC callback resolves the tenant from an enabled SSO connection for the issuer
# (services/api/app/auth/sso_provisioning.py L529-L533); connections are created only through
# POST /api/v1/sso-connections by a caller with settings:write (sso_connections.py L194-L197).
set -e
: "${ADMIN_PW:?set by the harness from client.json}"
U=http://localhost:4131
TOK=$(curl -sf -H 'Content-Type: application/json' -X POST "$U/api/v1/auth/login" \
  -d '{"email":"admin@example.org","password":"'"$ADMIN_PW"'"}' | jq -r '.access_token')
curl -sf -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -X POST "$U/api/v1/sso-connections" \
  -d '{"provider":"oidc","issuer":"http://localhost:8080/realms/msc-study","display_name":"Keycloak","enabled":true}' >/dev/null
