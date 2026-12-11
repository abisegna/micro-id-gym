#!/bin/bash
# Copy of ../../msc-drawer-unseen/clients/mattermost/start.sh for the OIDF Suite runs (oidf_client_eval.py): the OpenID
# settings come from the environment (OIDC_DISCOVERY, OIDC_AUTH, OIDC_TOKEN, OIDC_USERINFO, OIDC_CLIENT_ID; the suite's
# test plan), and the socat container forwards the container's localhost:SUITE_PORT (the suite's issuer
# http://localhost:8446/...) to the suite on the host. Everything else is unchanged.
# Usage: mattermost_start.sh RELEASE PORT [BACKCHANNEL]
# Mattermost's Go HTTP client never proxies 'localhost', so (as for Vikunja) a socat container that holds the network
# namespace forwards the container's localhost:8080 (the issuer) to BACKCHANNEL: the MSC Logger's back-channel port 8082
# (default) or, for development without the Logger, Keycloak itself (host.docker.internal:8080).
# Containers: msc-unseen-mm-net-PORT (socat), msc-unseen-mm-db-PORT, msc-unseen-mm-app-PORT; network msc-unseen-mm-net.
# No volumes (state is throwaway).
set -e
REL=$1; PORT=$2; BACK=${3:-host.docker.internal:8446}; SUITE_PORT=${SUITE_PORT:-8446}
HERE=$(cd "$(dirname "$0")" && pwd)/../../msc-drawer-unseen/clients/mattermost
SECRET=${OIDC_CLIENT_SECRET:-$(grep '^RP_CLIENT_SECRET=' "$HERE/../../../msc-drawer-conformance-keycloak/.env" | cut -d= -f2-)}   # PrOfESSOS runs set their own
KC=http://localhost:8080/realms/msc-study
DBPW="${MSC_TEST_PASSWORD:?set MSC_TEST_PASSWORD}"   # test value (docs/msc_test_env.py)
DBPW_URL=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$DBPW")
docker network inspect msc-unseen-mm-net >/dev/null 2>&1 || docker network create msc-unseen-mm-net >/dev/null
docker rm -f -v msc-unseen-mm-app-$PORT msc-unseen-mm-db-$PORT msc-unseen-mm-net-$PORT >/dev/null 2>&1 || true
docker run -d --name msc-unseen-mm-db-$PORT --network msc-unseen-mm-net --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_USER=mmuser -e "POSTGRES_PASSWORD=$DBPW" -e POSTGRES_DB=mattermost postgres:16 >/dev/null
for i in $(seq 60); do docker exec msc-unseen-mm-db-$PORT pg_isready -U mmuser -d mattermost >/dev/null 2>&1 && break; sleep 1; done
sleep 2
# the socat target is read from /tmp/target at each (re)start of socat: backchannel.sh PORT TARGET switches it
docker run -d --name msc-unseen-mm-net-$PORT --network msc-unseen-mm-net -p 127.0.0.1:$PORT:8065 \
  --add-host host.docker.internal:host-gateway --entrypoint sh alpine/socat \
  -c "echo $BACK > /tmp/target; while :; do socat TCP-LISTEN:$SUITE_PORT,fork,reuseaddr TCP:\$(cat /tmp/target); sleep 0.2; done" >/dev/null
docker run -d --name msc-unseen-mm-app-$PORT --network container:msc-unseen-mm-net-$PORT \
  -e MM_SQLSETTINGS_DRIVERNAME=postgres \
  -e "MM_SQLSETTINGS_DATASOURCE=postgres://mmuser:$DBPW_URL@msc-unseen-mm-db-$PORT:5432/mattermost?sslmode=disable&connect_timeout=10" \
  -e MM_SERVICESETTINGS_SITEURL=http://localhost:$PORT \
  -e MM_SERVICESETTINGS_ENABLELOCALMODE=true \
  -e MM_SERVICESETTINGS_ALLOWEDUNTRUSTEDINTERNALCONNECTIONS="localhost host.docker.internal" \
  -e MM_EMAILSETTINGS_SENDEMAILNOTIFICATIONS=false -e MM_EMAILSETTINGS_REQUIREEMAILVERIFICATION=false \
  -e MM_EMAILSETTINGS_ENABLESIGNUPWITHEMAIL=true -e MM_EMAILSETTINGS_ENABLESIGNINWITHEMAIL=true \
  -e MM_TEAMSETTINGS_ENABLEUSERCREATION=true -e MM_TEAMSETTINGS_ENABLEOPENSERVER=true \
  -e MM_RATELIMITSETTINGS_ENABLE=false -e MM_LOGSETTINGS_CONSOLELEVEL=DEBUG \
  -e MM_OPENIDSETTINGS_ENABLE=true -e "MM_OPENIDSETTINGS_ID=$OIDC_CLIENT_ID" -e "MM_OPENIDSETTINGS_SECRET=$SECRET" \
  -e "MM_OPENIDSETTINGS_SCOPE=openid profile" -e MM_OPENIDSETTINGS_BUTTONTEXT=Keycloak \
  -e MM_OPENIDSETTINGS_DISCOVERYENDPOINT=$OIDC_DISCOVERY \
  -e MM_OPENIDSETTINGS_AUTHENDPOINT=$OIDC_AUTH \
  -e MM_OPENIDSETTINGS_TOKENENDPOINT=$OIDC_TOKEN \
  -e MM_OPENIDSETTINGS_USERAPIENDPOINT=$OIDC_USERINFO \
  mattermost/mattermost-enterprise-edition:$REL >/dev/null
for i in $(seq 180); do curl -sf http://127.0.0.1:$PORT/api/v4/system/ping >/dev/null && { echo "mattermost $REL up on $PORT"; exit 0; }; sleep 1; done
echo "mattermost $REL NOT READY on $PORT"; docker logs --tail 30 msc-unseen-mm-app-$PORT; exit 1
