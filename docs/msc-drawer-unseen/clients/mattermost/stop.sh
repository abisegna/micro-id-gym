#!/bin/sh
# Removes the containers (and their anonymous volumes) of start.sh PORT. Usage: stop.sh PORT
docker rm -f -v msc-unseen-mm-app-$1 msc-unseen-mm-db-$1 msc-unseen-mm-net-$1 >/dev/null 2>&1; true
