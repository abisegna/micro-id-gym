#!/bin/sh
# One-shot set-up for zerobyte v0.46.0, run on the host after the app is ready.
# 1) first local account (becomes instance admin and owner of its default organization);
# 2) the OIDC provider, registered as the UI does (create-sso-provider.tsx L61-L73);
# 3) an invitation for the test user's email, required for a first SSO login (docs/guides/oidc-sso.mdx L8-L10).
set -e
: "${ADMIN_PW:?set by the harness from client.json}"
U=http://localhost:4135
H='Origin: http://localhost:4135'
J=$(mktemp)
curl -sf -c "$J" -b "$J" -H "$H" -H 'Content-Type: application/json' -X POST "$U/api/auth/sign-up/email" \
  -d '{"email":"admin@example.org","password":"'"$ADMIN_PW"'","name":"admin","username":"admin"}' >/dev/null
ORG=$(curl -sf -c "$J" -b "$J" -H "$H" "$U/api/auth/get-session" | jq -r '.session.activeOrganizationId')
curl -sf -c "$J" -b "$J" -H "$H" -H 'Content-Type: application/json' -X POST "$U/api/auth/sso/register" \
  -d "{\"providerId\":\"msc\",\"issuer\":\"http://localhost:8080/realms/msc-study\",\"domain\":\"example.org\",\"organizationId\":\"$ORG\",\"oidcConfig\":{\"clientId\":\"msc-m-zerobyte\",\"clientSecret\":\"$SECRET\",\"discoveryEndpoint\":\"http://localhost:8080/realms/msc-study/.well-known/openid-configuration\",\"scopes\":[\"openid\",\"email\",\"profile\"]}}" >/dev/null
curl -sf -c "$J" -b "$J" -H "$H" -H 'Content-Type: application/json' -X POST "$U/api/auth/organization/invite-member" \
  -d "{\"email\":\"tester@example.org\",\"role\":\"member\",\"organizationId\":\"$ORG\"}" >/dev/null
rm -f "$J"
