#!/bin/bash
# Builds msc-logger-2.jar (Burp extension + standalone proxy) and runs the tests.
# The legacy Burp Extender API interfaces are taken, at compile time only, from the original msc-logger.jar.
set -euo pipefail
cd "$(dirname "$0")"
JAVA_HOME="${JAVA_HOME:-$(/usr/libexec/java_home 2>/dev/null)}"
OLD_JAR="${OLD_JAR:-../pentesting-tools/msc-logger.jar}"
rm -rf build && mkdir -p build/api build/classes build/test
(cd build/api && unzip -q "../../$OLD_JAR" 'burp/I*.class')
"$JAVA_HOME/bin/javac" --release 11 -d build/classes -cp build/api $(find src -name '*.java')
"$JAVA_HOME/bin/jar" --create --file msc-logger-2.jar -C build/classes .
"$JAVA_HOME/bin/javac" --release 11 -d build/test -cp build/classes $(find test -name '*.java')
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.PipelineTest config/oidc-example.json
"$JAVA_HOME/bin/keytool" -genkeypair -alias idp -keyalg RSA -keysize 2048 -dname CN=test-idp -validity 2 \
    -storetype PKCS12 -keystore build/test-idp.p12 -storepass changeit -keypass changeit >/dev/null 2>&1
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.SamlTest build/test-idp.p12
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.RedirectTest build/test-idp.p12
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.HarImportTest config/oidc-example.json
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.conformance.CheckerTest config/reference-oidc-code-confidential.json \
    config/reference-oidc-code-confidential-nonce-appaccess.json config/reference-saml-sso.json \
    config/reference-saml1-post.json
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.PresentationTest config/oidc-example.json \
    config/reference-token-presentation.json build
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.WsFedWctxTest config/reference-wsfed-sso.json build
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.conformance.StatePkceTest \
    config/reference-oidc-code-confidential-extended.json config/reference-oidc-code-confidential-nonce-appaccess.json
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.Http2Test config/oidc-example.json \
    config/reference-token-presentation.json build
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.conformance.GrantRuleTest config/reference-oidc-idp-code.json \
    config/reference-oauth-device-grant.json config/reference-oauth-introspection.json
# non-serialized proxy mode (--no-serialize); loopback ports 13990-13992
"$JAVA_HOME/bin/java" -cp build/classes:build/test eu.fbk.msclogger.NoSerializeTest config/oidc-example.json 13990
