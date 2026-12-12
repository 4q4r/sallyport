#!/bin/sh
# G5 fuzz: every fuzz target runs separately with a finite, recorded budget.
# A crash or a newly written corpus entry makes the gate fail and retains the
# evidence.
#
# Go writes a failing input into <package>/testdata/fuzz/<Target>. Backend
# packages are read-only leases here, so the gate moves every newly written
# entry into its own cache before failing; the source tree is left untouched
# and the reproducer stays available for the owning lease.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"
: "${SALLYPORT_FUZZ_TIME:=10s}"

scratch=$(gate_cache_dir fuzz)
: >"$scratch/targets.txt"
corpus_root=$scratch/corpus

capture_new_corpus() {
	dir=$1
	target=$2
	before=$3
	fuzz_root=$GATE_ROOT/$dir/testdata/fuzz
	after=$scratch/after.txt
	if [ -d "$fuzz_root" ]; then
		find "$fuzz_root" -type f | sort >"$after" || :
	else
		: >"$after"
	fi
	new=$(comm -13 "$before" "$after" || true)
	[ -n "$new" ] || return 0
	mkdir -p "$corpus_root/$dir/$target"
	moved=""
	for file in $new; do
		name=$(basename "$file")
		mv "$file" "$corpus_root/$dir/$target/$name"
		moved="$moved $corpus_root/$dir/$target/$name"
		# Leave no empty directories behind in a read-only package.
		rmdir "$(dirname "$file")" 2>/dev/null || true
		rmdir "$fuzz_root" 2>/dev/null || true
	done
	gate_fail "fuzz target $dir $target wrote a failing corpus entry; retained:$moved"
}

for dir in $(git grep -l '^func Fuzz' -- '*_test.go' | xargs -r -n1 dirname | sort -u); do
	targets=$("$GO" test -list 'Fuzz' "./$dir" 2>/dev/null | grep '^Fuzz' || true)
	if [ -z "$targets" ]; then
		gate_fail "$dir declares fuzz targets, but go test -list found none"
	fi
	for target in $targets; do
		printf '%s %s\n' "$dir" "$target" >>"$scratch/targets.txt"
		gate_log "fuzz $dir $target for $SALLYPORT_FUZZ_TIME"
		before=$scratch/before.txt
		if [ -d "$GATE_ROOT/$dir/testdata/fuzz" ]; then
			find "$GATE_ROOT/$dir/testdata/fuzz" -type f | sort >"$before" || :
		else
			: >"$before"
		fi
		set +e
		"$GO" test -run '^$' -fuzz="^$target\$" -fuzztime="$SALLYPORT_FUZZ_TIME" "./$dir"
		status=$?
		set -e
		capture_new_corpus "$dir" "$target" "$before"
		[ "$status" -eq 0 ] || gate_fail "fuzz target $dir $target failed"
	done
done

count=$(wc -l <"$scratch/targets.txt")
[ "$count" -gt 0 ] || gate_fail "no fuzz target was discovered"
gate_log "fuzz PASS ($count targets)"
