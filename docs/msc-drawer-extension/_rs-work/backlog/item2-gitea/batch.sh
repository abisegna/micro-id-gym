#!/bin/sh
# usage: batch.sh <scratch dir> <logger jar> ; 10 conforming runs one after the other, then 20 attack runs at the same
# time (each with its own Logger on its own two ports, 11320-11359), because every attack run waits 720 s.
S=$1; JAR=$2; HERE=$(cd "$(dirname "$0")" && pwd); cd $HERE
for n in 1 2 3 4 5; do
  python3 run_one.py $S $JAR $HERE/model.json affected 11310 conforming $n 11360 11361 0
  python3 run_one.py $S $JAR $HERE/model.json fixed 11311 conforming $n 11360 11361 0
done
k=0
for mode in attack-expiry attack-reuse-late; do
  for n in 1 2 3 4 5; do
    for rel in "affected 11310" "fixed 11311"; do
      set -- $rel
      python3 run_one.py $S $JAR $HERE/model.json $1 $2 $mode $n $((11320 + 2 * k)) $((11321 + 2 * k)) 720 &
      k=$((k + 1))
      perl -e 'select(undef,undef,undef,1.5)'
    done
  done
done
wait
echo BATCH-DONE
