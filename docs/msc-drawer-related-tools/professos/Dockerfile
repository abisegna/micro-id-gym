# PrOfESSOS as in its docker/professos/Dockerfile (ubuntu 18.04, OpenJDK 11, chromium, WildFly 17.0.0.Final), with
# the MSC study's professos.conf, Apache with the upstream rewrite rule (docker/apache/config/templates/*_op-ssl.conf)
# on http ports 8701-8704, and socat for the Clients' ports (see entrypoint.sh)
FROM ubuntu:18.04
RUN apt-get update && apt-get install -y curl openjdk-11-jdk chromium-browser chromium-chromedriver socat apache2 && apt-get clean
RUN groupadd -r jboss -g 1000 && useradd -u 1000 -r -g jboss -m -d /opt/jboss -s /sbin/nologin jboss && chmod 755 /opt/jboss
WORKDIR /opt/jboss
ENV WILDFLY_VERSION=17.0.0.Final JBOSS_HOME=/opt/jboss/wildfly LAUNCH_JBOSS_IN_BACKGROUND=true
RUN cd $HOME && curl -sO https://download.jboss.org/wildfly/$WILDFLY_VERSION/wildfly-$WILDFLY_VERSION.tar.gz \
    && tar xf wildfly-$WILDFLY_VERSION.tar.gz && mv $HOME/wildfly-$WILDFLY_VERSION $JBOSS_HOME && rm wildfly-$WILDFLY_VERSION.tar.gz \
    && chown -R jboss:0 ${JBOSS_HOME} && chmod -R g+rw ${JBOSS_HOME}
COPY standalone.xml /opt/jboss/wildfly/standalone/configuration/standalone.xml
COPY professos.conf /opt/jboss/professos.conf
COPY professos.war /opt/jboss/wildfly/standalone/deployments/professos.war
COPY apache-endpoints.conf /etc/apache2/sites-enabled/professos.conf
RUN a2enmod proxy proxy_http rewrite headers && rm -f /etc/apache2/sites-enabled/000-default.conf && echo "Listen 8701\nListen 8702\nListen 8703\nListen 8704" > /etc/apache2/ports.conf
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/bash", "/entrypoint.sh"]
