#!/bin/bash
# 40-run matrix: release (affected 1.6.10, fixed 1.6.11) x proxy mode (default, nonserialized)
# x (conforming 1 request, attack N=20), 5 runs each.
# usage: matrix.sh <workdir>
#   workdir (scratch, not committed) holds env.json, app-aff/ and app-fix/ (the files
#   auth.mjs, server.mjs, migrate.mjs and package-*.json of race7w/scripts, after npm ci) and
#   candidate.jar (the Logger built from the source with the --no-serialize option).
# Containers: msc-bans-pg (postgres:16) on network msc-bans-net is started beforehand, with the
# schema created by migrate.mjs; this script starts and replaces msc-bans-app (node:24-bookworm,
# published on 127.0.0.1:13975) and removes it at the end.
set -e
WORK="$(cd "$1" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
RUNS="$HERE/../runs"
JAR="$WORK/candidate.jar"
ENVS=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(' '.join('-e %s=%s'%(k,v) for k,v in d.items() if k not in ('USER_PW','PG_PASSWORD')))" "$WORK/env.json")
CID=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['CLIENT_ID'])" "$WORK/env.json")
CSEC=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['CLIENT_SECRET'])" "$WORK/env.json")
echo "candidate_jar_sha256: $(shasum -a 256 "$JAR" | cut -d' ' -f1)"
reset_db() {
  docker exec msc-bans-pg psql -U postgres -d ba -c "TRUNCATE \"user\",session,account,verification,\"oauthApplication\",\"oauthAccessToken\",\"oauthConsent\" CASCADE;" >/dev/null
  docker exec msc-bans-pg psql -U postgres -d ba -c "INSERT INTO \"oauthApplication\" (id,name,\"clientId\",\"clientSecret\",\"redirectUrls\",type,disabled,\"createdAt\",\"updatedAt\") VALUES ('app-bans','msc-bans-client','$CID','$CSEC','http://localhost:13979/cb','web',false,now(),now());" >/dev/null
}
start_app() {
  docker rm -f msc-bans-app >/dev/null 2>&1 || true
  docker run -d --name msc-bans-app --network msc-bans-net -p 127.0.0.1:13975:3000 -v "$WORK/app-$1:/app" -w /app $ENVS node:24-bookworm node server.mjs >/dev/null
  for i in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:13975/sign-in && break; sleep 0.5; done
}
for rel in affected fixed; do
  echo "##### RELEASE $rel #####"
  if [ "$rel" = affected ]; then app=aff; else app=fix; fi
  reset_db; start_app $app; sleep 2
  for pm in default nonserialized; do
    for n in 1 2 3 4 5; do python3 "$HERE/run_ns.py" "$WORK/env.json" "$JAR" "$HERE/model.json" ${rel}-r${n} conforming 1 $pm "$RUNS" 2>&1 | tail -1; done
    for n in 1 2 3 4 5; do python3 "$HERE/run_ns.py" "$WORK/env.json" "$JAR" "$HERE/model.json" ${rel}-r${n} attack 20 $pm "$RUNS" 2>&1 | tail -1; done
  done
done
docker rm -f msc-bans-app >/dev/null
