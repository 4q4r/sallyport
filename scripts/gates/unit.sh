#!/bin/sh
# G2 unit/contracts: the complete ordinary test suite.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"

"$GO" test -count=1 ./...

gate_log "unit PASS"
