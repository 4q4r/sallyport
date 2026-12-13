#!/bin/sh
# Fail-closed gate runner. Every gate runs in order; the first failure stops the
# run with a non-zero exit status. No step is warn-only and no exit code is
# swallowed.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

gate=${1:-}
if [ -n "$gate" ]; then
	case "$gate" in
	format|vet|lint|whitespace|imports|unit|integration|race|fuzz|security|crossplatform|provenance|sshlive)
		exec "./scripts/gates/$gate.sh"
		;;
	*)
		gate_fail "unknown gate '$gate'"
		;;
	esac
fi

for gate in format whitespace vet lint imports unit integration race fuzz security crossplatform provenance sshlive; do
	gate_log "=== $gate ==="
	"./scripts/gates/$gate.sh"
done

gate_log "all gates PASS"
