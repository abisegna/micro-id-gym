#!/bin/bash
# Builds (if needed) and runs MigtOffline with the unmodified MIG-T jar.
#   ./migt.sh build
#   ./migt.sh msg_def.json oidc-profile-suite.json messages.json [messages2.json ...]
# Environment: MIGT_JAR (default: tools/mig-t/tool/target/mig-t-beta-jar-with-dependencies.jar),
#              JAVA_HOME (default: /usr/libexec/java_home), MIGT_LOG (file for MIG-T's console output).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
JAVA_HOME="${JAVA_HOME:-$(/usr/libexec/java_home)}"
MIGT_JAR="${MIGT_JAR:-$HERE/../../../../../mig-t/tool/target/mig-t-beta-jar-with-dependencies.jar}"
BUILD="$HERE/build"
if [ ! -f "$MIGT_JAR" ]; then echo "MIG-T jar not found: $MIGT_JAR" >&2; exit 1; fi
if [ "$1" = build ] || [ ! -f "$BUILD/migt/MigtOffline.class" ] || [ "$HERE/MigtOffline.java" -nt "$BUILD/migt/MigtOffline.class" ]; then
  mkdir -p "$BUILD"
  "$JAVA_HOME/bin/javac" -nowarn -cp "$MIGT_JAR" -d "$BUILD" "$HERE/MigtOffline.java"
  [ "$1" = build ] && exit 0
fi
exec "$JAVA_HOME/bin/java" -cp "$MIGT_JAR:$BUILD" migt.MigtOffline "$@"
