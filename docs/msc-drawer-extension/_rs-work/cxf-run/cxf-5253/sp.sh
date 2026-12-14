#!/bin/bash
# start|stop affected|fixed  -- CXF JAX-RS SAML SSO SP on 127.0.0.1:13976 (CXF_SCRATCH = scratch dir of this run)
set -eu
PORT=13976; REL=$2; NAME=msc-cxfrun-sp
case "$REL" in affected) V=3.1.2 ;; fixed) V=3.1.3 ;; esac
BUILD="$CXF_SCRATCH/sp/build-$V"
case "$1" in
  start)
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker run -d --name "$NAME" -p 127.0.0.1:$PORT:$PORT \
      -e PORT=$PORT -e IDP_SSO=http://localhost:13980/realms/msc-rs-runa78/protocol/saml \
      -e ISSUER=urn:runa78:cxf-sso-sp -e ACS=http://localhost:$PORT/racs/sso \
      -v "$BUILD/lib:/work/lib:ro" -v "$BUILD/classes:/work/classes:ro" \
      maven:3.8-eclipse-temurin-8 java -cp "/work/lib/*:/work/classes" sp.Main >/dev/null
    echo "started $NAME ($V)" ;;
  stop) docker rm -f "$NAME" >/dev/null 2>&1 || true; echo "removed $NAME" ;;
esac
