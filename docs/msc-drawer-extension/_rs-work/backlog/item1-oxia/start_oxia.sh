#!/bin/sh
# usage: start_oxia.sh <scratch dir> <version> ; data server on 11301 (public), 11302 (internal), 11303 (metrics),
# coordinator on 11304-11306. The cluster configuration gives the clients the Logger listener (127.0.0.1:11307) as
# the public address of the data server, so that every client connection passes through the Logger.
S=$1; V=$2; D=$S/oxia/run-$V; mkdir -p $D/coord; cd $D || exit 1
cat > cluster.yaml <<EOC
namespaces:
  - name: default
    replicationFactor: 1
    initialShardCount: 1
servers:
  - public: 127.0.0.1:11307
    internal: 127.0.0.1:11302
EOC
$S/oxia/$V/bin/oxia server -p 127.0.0.1:11301 -i 127.0.0.1:11302 -m 127.0.0.1:11303 --wal-dir $D/wal --data-dir $D/db \
  --auth-provider-name oidc --auth-provider-params '{"issuers":{"http://localhost:11300/realms/msc-rs-backlog":{"allowedAudiences":"oxia-app"}}}' > server.log 2>&1 &
echo $! > server.pid
cd coord || exit 1
$S/oxia/$V/bin/oxia coordinator -a 127.0.0.1:11304 -i 127.0.0.1:11305 -m 127.0.0.1:11306 --metadata memory --cconfig ../cluster.yaml > coord.log 2>&1 &
echo $! > $D/coord.pid
