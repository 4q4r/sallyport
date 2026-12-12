#!/bin/sh
# G5 fuzz: every fuzz target runs separately with a finite, recorded budget.
# A crash or a corpus write makes the gate fail and retains the evidence.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"
: "${SALLYPORT_FUZZ_TIME:=10s}"

scratch=$(gate_cache_dir fuzz)
: >"$scratch/targets.txt"

for dir in $(git grep -l '^func Fuzz' -- '*_test.go' | xargs -r -n1 dirname | sort -u); do
	targets=$("$GO" test -list 'Fuzz' "./$dir" 2>/dev/null | grep '^Fuzz' || true)
	if [ -z "$targets" ]; then
		gate_fail "$dir declares fuzz targets, but go test -list found none"
	fi
	for target in $targets; do
		printf '%s %s\n' "$dir" "$target" >>"$scratch/targets.txt"
		gate_log "fuzz $dir $target for $SALLYPORT_FUZZ_TIME"
		"$GO" test -run '^$' -fuzz="^$target\$" -fuzztime="$SALLYPORT_FUZZ_TIME" "./$dir"
	done
done

count=$(wc -l <"$scratch/targets.txt")
[ "$count" -gt 0 ] || gate_fail "no fuzz target was discovered"
gate_log "fuzz PASS ($count targets)"
