#!/bin/sh
# usage: check.sh <run dir under the case folder> <model file name in models/>
# runs the shipped Checker (HEAD copy of the jar) from inside the run directory, so that the report holds relative paths
S=${CSRFPKCE_SCRATCH:?set CSRFPKCE_SCRATCH}
cd "$1" || exit 1
/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home/bin/java -cp $S/jar/msc-logger-2-head.jar eu.fbk.msclogger.conformance.Checker "../../models/$2" events.jsonl --json checker-report.json > checker.txt 2>&1
