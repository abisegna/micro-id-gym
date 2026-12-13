#!/bin/bash
set -e
cd /private/tmp/claude-501/s/326614501222/scratchpad/race7w
ENV=$(python3 -c "import json;d=json.load(open('env.json'));print(' '.join(['-e %s=%s'%(k,v) for k,v in d.items() if k!='USER_PW'] ))")
CID=$(python3 -c "import json;print(json.load(open('env.json'))['CLIENT_ID'])")
CSEC=$(python3 -c "import json;print(json.load(open('env.json'))['CLIENT_SECRET'])")
# verify jar sha before batch
echo "jar_sha256: $(shasum -a 256 msc-logger-2.jar | cut -c1-16)"
reset_db() {
  docker exec msc-race7w-pg psql -U postgres -d ba -c "TRUNCATE \"user\",session,account,verification,\"oauthApplication\",\"oauthAccessToken\",\"oauthConsent\" CASCADE;" >/dev/null
  docker exec msc-race7w-pg psql -U postgres -d ba -c "INSERT INTO \"oauthApplication\" (id,name,\"clientId\",\"clientSecret\",\"redirectUrls\",type,disabled,\"createdAt\",\"updatedAt\") VALUES ('app-race7w','msc-race7w-client','$CID','$CSEC','http://localhost:13219/cb','web',false,now(),now());" >/dev/null
}
start_app() {
  docker rm -f msc-race7w-app >/dev/null 2>&1 || true
  docker run -d --name msc-race7w-app --network msc-race7w-net -p 127.0.0.1:13200:3000 -v "$PWD/app-$1:/app" -w /app $ENV node:24-bookworm node server.mjs >/dev/null
  for i in $(seq 1 40); do curl -s -o /dev/null http://127.0.0.1:13200/sign-in && break; sleep 0.5; done
}
for rel in aff fix; do
  echo "##### RELEASE $rel #####"
  reset_db; start_app $rel; sleep 2
  for n in 1 2 3 4 5; do python3 run_full.py env.json msc-logger-2.jar model.json ${rel}r${n} conforming 1 2>&1 | tail -1; done
  for n in 1 2 3 4 5; do python3 run_full.py env.json msc-logger-2.jar model.json ${rel}r${n} attack 20 2>&1 | tail -1; done
done
