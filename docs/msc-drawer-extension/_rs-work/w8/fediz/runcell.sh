#!/bin/bash
set -e; S=<SCRATCH>/w8; F=$S/fediz; v=$1
docker rm -f msc-w8-rp >/dev/null 2>&1 || true
docker run -d --name msc-w8-rp -p 127.0.0.1:11200:8080 \
  -v $F/rp/fedizhelloworld-$v.war:/usr/local/tomcat/webapps/fedizhelloworld.war:ro \
  -v $F/ststrust.jks:/usr/local/tomcat/ststrust.jks:ro \
  tomcat:8.5-jdk8-temurin >/dev/null
for i in $(seq 1 60); do [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:11200/fedizhelloworld/)" = "200" ] && break; sleep 1; done
$F/venv/bin/python $F/eval.py $S/jars/w8.jar $F/model-template.json $F $F/idp-cert.pem $v
