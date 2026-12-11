#!/bin/bash
# Runs the 15 IdP-side cases with the frozen profile v3 (FROZEN-v3.json), 5 runs per release and scenario, in two lanes
# with separate proxy ports. Logs in runs/_lane{A,B}.log.
cd "$(dirname "$0")/.."
PY=../msc-drawer-conformance-clients/.venv/bin/python
# each case runs on the proxy ports it was developed with
one() { echo "=== $1 $(date -u +%H:%M:%S)"; UA_PORT=$2 CLIENT_PORT=$3 $PY evaluation/$1_eval.py 2>&1 | tail -4; }
laneA() { one authlib_as 8091 8092; one spring_as 8103 8104; one node_oauth2_server 8101 8102; one better_auth_oauth_provider 8101 8102; one backstage_as 8105 8106; }
laneB() { one pocketid 8093 8094; one tinyauth 8095 8096; one authorizer 8095 8096; one admidio 8097 8098; one medplum_as 8107 8108; }
laneA > runs/_laneA.log 2>&1 &
laneB > runs/_laneB.log 2>&1 &
wait
echo done
