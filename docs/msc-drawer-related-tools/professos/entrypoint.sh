#!/bin/bash
# WildFly listens on 8790 (the controller); Apache on 8701-8704 proxies to WildFly's /dispatch with the Host header
# preserved (localhost:870x), as the upstream Apache does for the endpoint hostnames. The Clients' ports
# (CLIENT_PORTS) are forwarded to the host, so that the container's browser reaches http://localhost:<port> as on the host.
apache2ctl start
for p in ${CLIENT_PORTS:-5050}; do socat TCP-LISTEN:$p,fork,reuseaddr TCP:host.docker.internal:$p & done
# bash stays PID 1 and reaps the socat children (with su as PID 1, an exiting socat child ends the container)
su -s /bin/bash jboss -c "/opt/jboss/wildfly/bin/standalone.sh -b 0.0.0.0 -Djboss.http.port=8790" &
wait $!
