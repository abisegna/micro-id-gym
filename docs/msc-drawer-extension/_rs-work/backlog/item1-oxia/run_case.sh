#!/bin/sh
# usage: run_case.sh <scratch dir with 0.16.1/, 0.16.2/, drv, gettok.py> <logger jar> <version> <scenario: conf|attackA|attackB> <n>
# Starts nothing but the Logger: the oxia server and coordinator of <version> must be running (start_oxia.sh).
S=$1; JAR=$2; V=$3; K=$4; N=$5
HERE=$(cd "$(dirname "$0")" && pwd)
D=$HERE/runs/$V-$K-$N; mkdir -p $D; cd $D || exit 1
cp $HERE/logger-config.json config.json
java -cp $JAR eu.fbk.msclogger.StandaloneProxy config.json > proxy.log 2>&1 &
PP=$!
for i in 1 2 3 4 5 6 7 8 9 10; do nc -z 127.0.0.1 11307 2>/dev/null && break; perl -e 'select(undef,undef,undef,0.3)'; done
case $K in conf) C=oxia-app;; *) C=other-app;; esac
TF=$(mktemp $S/tok.XXXXXX); python3 $S/gettok.py $C > $TF
perl -e 'alarm 30; exec @ARGV' $S/oxia/drv 127.0.0.1:11307 $TF "msc-probe-$V-$K-$N" > driver.out 2>&1
mv $TF $S/used-token.last
perl -e 'select(undef,undef,undef,1.0)'
kill $PP; wait $PP 2>/dev/null
java -cp $JAR eu.fbk.msclogger.conformance.Checker $HERE/model.json events.jsonl --json checker-report.json > checker.out 2>&1
echo "$V $K $N: $(tail -1 driver.out | cut -c1-120)"
