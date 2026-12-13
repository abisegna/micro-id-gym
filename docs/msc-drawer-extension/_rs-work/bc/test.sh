#!/bin/bash
# Runs build.sh (compile + all tests) on a copy of frontend/msc-logger-2 in a scratch directory, so that a group
# that changes only a model or a test does not rebuild the tracked jar. Usage: test.sh <scratch dir> ; prints the counts.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
FE="$HERE/../../../../frontend"
T="$1/testcopy"
mkdir -p "$T/frontend/pentesting-tools"
rsync -a --delete "$FE/msc-logger-2/" "$T/frontend/msc-logger-2/"
cp "$FE/pentesting-tools/msc-logger.jar" "$T/frontend/pentesting-tools/"
set +e
(cd "$T/frontend/msc-logger-2" && ./build.sh) > "$1/test.log" 2>&1
rc=$?
echo "build.sh exit $rc; PASS $(grep -c '^PASS' "$1/test.log"); FAIL $(grep -c '^FAIL' "$1/test.log")"
grep '^FAIL' "$1/test.log" | cut -c1-300 || true
exit $rc
