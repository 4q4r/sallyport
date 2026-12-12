#!/bin/sh
# Shared fail-closed environment for the standalone gates. Source it; never run
# it directly. Every gate exits non-zero on the first failed check, and no gate
# downgrades a failure to a warning.
#
# Caches and scratch stay inside the repository-owned gate cache (or the cache
# directory the caller already exported), never in /tmp or a project checkout.
set -eu

gates_root() {
	cd "$(dirname "$0")/../.." >/dev/null 2>&1 && pwd
}

GATE_ROOT=$(gates_root)
: "${SALLYPORT_GATE_CACHE:=$GATE_ROOT/.cache/gates}"
export SALLYPORT_GATE_CACHE
mkdir -p "$SALLYPORT_GATE_CACHE"

: "${TMPDIR:=$SALLYPORT_GATE_CACHE/tmp}"
export TMPDIR
mkdir -p "$TMPDIR"

: "${GOENV:=off}"
: "${GOWORK:=off}"
: "${GOTOOLCHAIN:=local}"
: "${GOCACHE:=$SALLYPORT_GATE_CACHE/go-build}"
: "${GOMODCACHE:=$SALLYPORT_GATE_CACHE/go-mod}"
: "${GOLANGCI_LINT_CACHE:=$SALLYPORT_GATE_CACHE/golangci-lint}"
export GOENV GOWORK GOTOOLCHAIN GOCACHE GOMODCACHE GOLANGCI_LINT_CACHE

GO=${GO:-go}
GOLANGCI_LINT=${GOLANGCI_LINT:-golangci-lint}
GOIMPORTS=${GOIMPORTS:-goimports}
GOVULNCHECK=${GOVULNCHECK:-govulncheck}

gate_log() {
	printf 'gate: %s\n' "$*"
}

gate_fail() {
	printf 'gate FAILED: %s\n' "$*" >&2
	exit 1
}

require_tool() {
	command -v "$1" >/dev/null 2>&1 || gate_fail "required tool '$1' is unavailable; an unavailable scanner is never a pass"
}

gate_cache_dir() {
	mkdir -p "$SALLYPORT_GATE_CACHE/$1"
	printf '%s' "$SALLYPORT_GATE_CACHE/$1"
}
