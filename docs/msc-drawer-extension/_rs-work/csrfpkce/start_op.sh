#!/bin/sh
# usage: start_op.sh <release 2.1|2.2>  (container msc-rs-csrfpkce-op<rel>, port 11152 -> 4180)
S=${CSRFPKCE_SCRATCH:?set CSRFPKCE_SCRATCH}
. $S/secrets.env
CS=$(cat $S/cookie-secret.txt)
R=$1
N=msc-rs-csrfpkce-op$(echo $R | tr -d .)
docker rm -f $N >/dev/null 2>&1
docker run -d --name $N --add-host host.docker.internal:host-gateway -e HTTP_PROXY=http://host.docker.internal:11151 -e http_proxy=http://host.docker.internal:11151 -p 127.0.0.1:11152:4180 -v $S/rel/bin$R:/opt/op:ro python:3.12-slim sh -c "mkdir -p /www && echo upstream-ok > /www/index.html && (cd /www && python3 -m http.server 8081 --bind 127.0.0.1 >/dev/null 2>&1 &) && exec /opt/op/oauth2_proxy -http-address=0.0.0.0:4180 -provider=google -client-id=op-client -client-secret=$OP_CLIENT_SECRET -cookie-secret=$CS -cookie-secure=false -email-domain=example.test -login-url=http://localhost:11153/realms/msc-rs-csrfpkce/protocol/openid-connect/auth -redeem-url=http://localhost.:11153/realms/msc-rs-csrfpkce/protocol/openid-connect/token -validate-url=http://localhost.:11153/realms/msc-rs-csrfpkce/protocol/openid-connect/userinfo -redirect-url=http://localhost:11152/oauth2/callback -upstream=http://127.0.0.1:8081/ -scope='openid email profile' -skip-provider-button" >/dev/null
sleep 4
docker logs $N 2>&1 | tail -1
