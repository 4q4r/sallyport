#!/bin/sh
# G1 formatting: gofmt, goimports with the module-local prefix group, and both
# working-tree and index whitespace checks. Any difference fails the gate.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"
require_tool "$GOIMPORTS"

files=$(git ls-files --cached --others --exclude-standard '*.go')
[ -n "$files" ] || gate_fail "no Go files found"

# shellcheck disable=SC2086 # the file list is intentionally word-split
unformatted=$(gofmt -l $files)
[ -z "$unformatted" ] || gate_fail "gofmt differences:
$unformatted"

# shellcheck disable=SC2086
unimported=$("$GOIMPORTS" -local github.com/4q4r/sallyport -l $files)
[ -z "$unimported" ] || gate_fail "goimports differences:
$unimported"

git diff --check || gate_fail "whitespace errors in the working tree"
git diff --cached --check || gate_fail "whitespace errors in the index"

base=${SALLYPORT_BASE_REF:-}
if [ -n "$base" ]; then
	git diff --check "$base" || gate_fail "whitespace errors between $base and the working tree"
fi

gate_log "format PASS ($(printf '%s\n' "$files" | wc -l) Go files)"
