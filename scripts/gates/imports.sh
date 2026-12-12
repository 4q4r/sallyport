#!/bin/sh
# G1 import direction: the reviewed internal package graph, cmd boundaries and
# the self-contained grdp protocol tree.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"

"$GO" test -count=1 ./tests/imports

gate_log "imports PASS"
