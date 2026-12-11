#!/bin/sh
# One-shot set-up for BookOrbit v3.12.0, run on the host after the app is ready.
# 1) first administrator through the setup endpoint (needs the bootstrap token, auth.controller.ts L76-L82);
# 2) the OIDC provider through the admin API the settings UI uses (app-settings.controller.ts L197-L209).
set -e
: "${ADMIN_PW:?set by the harness from client.json}"
U=http://localhost:4137
TOK=$(curl -sf -H 'Content-Type: application/json' -H "x-setup-token: $SETUP_BOOTSTRAP_TOKEN" -X POST "$U/api/v1/auth/setup" \
  -d '{"username":"admin","name":"admin","email":"admin@example.org","password":"'"$ADMIN_PW"'"}' | jq -r '.accessToken')
curl -sf -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -X POST "$U/api/v1/app-settings/oidc/providers" \
  -d "{\"slug\":\"msc\",\"displayName\":\"Keycloak\",\"enabled\":true,\"issuerUri\":\"http://localhost:8080/realms/msc-study\",\"clientId\":\"msc-m-bookorbit\",\"clientSecret\":\"$SECRET\",\"scopes\":\"openid email profile\",\"autoProvision\":{\"enabled\":true,\"allowLocalLinking\":false,\"defaultPermissionNames\":[]}}" >/dev/null
