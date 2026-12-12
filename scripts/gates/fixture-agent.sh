#!/bin/sh
# Fixture build gate for the real agent/rdpvc production route.
#
# `go test -overlay` replaces the non-Windows agent-channel adapter with a
# test-only controlled opener, injects the fixture tests into package app and
# deletes the two production-only tests that assert the permanent unsupported
# platform. No build tag, runtime test flag or exported production factory is
# involved: ordinary `go test ./...` and every shipped binary keep the
# production adapter, and the exclusion is proven below before the fixture run.
#
# Usage: fixture-agent.sh [--race]
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

race=""
if [ "${1:-}" = "--race" ]; then
	race="-race"
	export CGO_ENABLED=1
fi

require_tool "$GO"

scratch=$(gate_cache_dir fixture-agent)
overlay=$scratch/overlay.json
cat >"$overlay" <<EOF
{
  "Replace": {
    "$GATE_ROOT/internal/rdp/agent_channel_other.go": "$GATE_ROOT/internal/app/testdata/fixture/agent_channel_other.go",
    "$GATE_ROOT/internal/app/fixture_agent_test.go": "$GATE_ROOT/internal/app/testdata/fixture_agent_test.go",
    "$GATE_ROOT/internal/app/platform_test.go": ""
  }
}
EOF

# Production exclusion, proven before the fixture build runs.
"$GO" build ./...
if "$GO" list -f '{{join .GoFiles " "}} {{join .TestGoFiles " "}} {{join .XTestGoFiles " "}}' ./internal/app | grep -q 'fixture_agent_test.go'; then
	gate_fail "the fixture test file leaked into the ordinary package file list"
fi
binary=$scratch/sallyport-production
"$GO" build -o "$binary" ./cmd/sallyport
if grep -aq 'FixtureAgentSetOpener' "$binary"; then
	gate_fail "the production binary contains the fixture opener symbol"
fi

log=$scratch/fixture.log
set +e
# shellcheck disable=SC2086 # race is an optional single flag
"$GO" test -count=1 $race -v -overlay="$overlay" ./internal/app >"$log" 2>&1
status=$?
set -e
if [ "$status" -ne 0 ]; then
	cat "$log" >&2
	gate_fail "the fixture agent build failed (log retained in $log)"
fi

for required in \
	TestFixtureAgentRejectsModeAndBuildBeforeOpening \
	TestFixtureAgentCancellationUnblocksClosesAndJoins \
	TestFixtureAgentCloseErrorPropagates \
	TestFixtureAgentExhaustsTheConfiguredPolicy \
	TestFixtureAgentReconnectOpensAFreshSession \
	TestFixtureAgentCoveredSessionIsNotReplayed \
	TestFixtureAgentFailingSessionIsNotRetried \
	TestReviewRuntimeCloseIsBoundedWhenAnAgentOpenHangs \
	TestReviewMainExitsTruthfullyWhenAnAgentOpenHangs; do
	grep -q -- "--- PASS: $required" "$log" || gate_fail "the fixture build did not run $required"
done
if grep -q 'TestRTDPVCUnsupportedPlatformIsImmediate\|TestMainAgentRDPVCReachesTheProductionOpener' "$log"; then
	gate_fail "a production-only platform test ran inside the fixture build"
fi

gate_log "fixture agent PASS (controlled production route, production adapter excluded)"
