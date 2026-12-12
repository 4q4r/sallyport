#!/bin/sh
# G3 race/lifecycle: the full ordinary suite under the race detector, and the
# fixture-controlled agent route under the race detector.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"
command -v cc >/dev/null 2>&1 || gate_fail "the race detector needs a C toolchain and none is installed"
export CGO_ENABLED=1

"$GO" test -race -count=1 ./...
./scripts/gates/fixture-agent.sh --race

gate_log "race PASS"
