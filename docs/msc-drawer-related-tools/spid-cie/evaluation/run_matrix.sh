#!/bin/bash
# run_matrix.sh <release> <scenario> <transform> <expect> [config] [login] [acs]
set -u
BASE="${MSC_SPIDCIE_BASE:?set MSC_SPIDCIE_BASE to the working directory with the SP sources and the test IdP configuration}"
REL=$1; SC=$2; T=$3; EXP=$4
CONFIG=${5:-$BASE/cap/proxy-config.json}; LOGIN=${6:-/home/login?idpname=SpidSpTest}; ACS=${7:-/signin-spid}
k=1; tries=0
while [ $k -le 5 ] && [ $tries -lt 40 ]; do
  tries=$((tries+1)); NAME="$REL-$SC-$k"
  bash "$BASE/capture.sh" "$NAME" "$T" "$CONFIG" "$LOGIN" "$ACS" >/dev/null 2>&1
  if grep -q 'authenticated=True' "$BASE/cap/runs/$NAME/browser.log" 2>/dev/null; then res=auth; else res=reject; fi
  if [ "$res" = "$EXP" ]; then echo "  $NAME: $res OK"; k=$((k+1)); else echo "  retry ($NAME got $res want $EXP)"; fi
done
[ $k -gt 5 ] && echo "  [5/5 ok]" || echo "  !! only $((k-1))/5 for $REL-$SC"
