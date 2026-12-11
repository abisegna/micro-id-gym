#!/bin/sh
# Switches the back channel of a running Mattermost (start.sh) to TARGET (host:port), e.g. host.docker.internal:8080
# (Keycloak directly, for steps outside the capture) or host.docker.internal:8082 (MSC Logger). Usage: backchannel.sh PORT TARGET
docker exec msc-unseen-mm-net-$1 sh -c "echo $2 > /tmp/target; pkill -x socat; true"
sleep 0.5
