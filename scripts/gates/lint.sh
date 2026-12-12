#!/bin/sh
# G1 whole-tree lint: one checked-in contract, reporting caps disabled, tests
# included, zero issues and zero warnings required. No exclusion, no new-only
# filter, no warn-only severity.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GOLANGCI_LINT"

"$GOLANGCI_LINT" config verify -c .golangci.yml
report=$(gate_cache_dir lint)
set +e
"$GOLANGCI_LINT" run -c .golangci.yml --output.json.path="$report/lint.json" ./... >"$report/lint.log" 2>&1
status=$?
set -e
if [ "$status" -ne 0 ]; then
	cat "$report/lint.log" >&2
	gate_fail "golangci-lint reported issues or warnings (full report retained in $report/lint.json)"
fi

gate_log "lint PASS"
