#!/bin/sh
# G1 whole-tree lint: one checked-in contract, reporting caps disabled, tests
# included, zero issues and zero warnings required. No exclusion, no new-only
# filter, no warn-only severity.
#
# Version policy: the checked-in row ledger and the wave report are calibrated
# to golangci-lint 2.15.0. 2.14.0 reports one row fewer (it misses the errcheck
# finding in internal/mcpserver/stdio_test.go:331), so an older binary would
# disagree with the recorded ledger without saying so. The gate therefore
# requires the known-good floor, refuses anything older before linting, and
# records the exact version and binary path it ran with next to the JSON report.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GOLANGCI_LINT"

lint_min_version=2.15.0

version_line=$("$GOLANGCI_LINT" version 2>&1) || gate_fail "golangci-lint version check failed: $version_line"
lint_version=$(printf '%s\n' "$version_line" | sed -n 's/^golangci-lint has version v\{0,1\}\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -n 1)
[ -n "$lint_version" ] || gate_fail "cannot parse the golangci-lint version from: $version_line"

version_ge() {
	awk -v have="$1" -v want="$2" 'BEGIN {
		n = split(have, h, "."); m = split(want, w, ".")
		for (i = 1; i <= 3; i++) {
			hv = (i <= n) ? h[i] + 0 : 0
			wv = (i <= m) ? w[i] + 0 : 0
			if (hv > wv) exit 0
			if (hv < wv) exit 1
		}
		exit 0
	}'
}

version_ge "$lint_version" "$lint_min_version" || gate_fail "golangci-lint $lint_version is older than the known-good $lint_min_version the ledger was produced with; install $lint_min_version or newer"
lint_binary=$(command -v "$GOLANGCI_LINT")

report=$(gate_cache_dir lint)
{
	printf 'binary: %s\n' "$lint_binary"
	printf 'version: %s\n' "$lint_version"
	printf 'required-minimum: %s\n' "$lint_min_version"
	printf 'raw: %s\n' "$version_line"
} >"$report/version.txt"
gate_log "golangci-lint $lint_version at $lint_binary (required >= $lint_min_version)"

"$GOLANGCI_LINT" config verify -c .golangci.yml
set +e
"$GOLANGCI_LINT" run -c .golangci.yml --output.json.path="$report/lint.json" ./... >"$report/lint.log" 2>&1
status=$?
set -e
if [ "$status" -ne 0 ]; then
	cat "$report/lint.log" >&2
	gate_fail "golangci-lint $lint_version reported issues or warnings (full report retained in $report/lint.json)"
fi

gate_log "lint PASS (golangci-lint $lint_version)"
