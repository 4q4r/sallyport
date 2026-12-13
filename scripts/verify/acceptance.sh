#!/bin/sh
# W12 acceptance runner. Builds the exact artifact, executes every CP checkbox
# row over the real stdio/loopback HTTP boundary or the owning package test,
# runs each strict gate as a standalone command, and writes the acceptance
# ledger. A missing scanner, an unavailable platform or a red check is recorded
# as its real result; nothing is downgraded to a warning.
#
# Usage:
#   scripts/verify/acceptance.sh                # full acceptance
#   scripts/verify/acceptance.sh --no-build     # reuse the existing artifact
#   scripts/verify/acceptance.sh --match CP-P2  # selected rows only
#   scripts/verify/acceptance.sh --gates-only   # strict gates only
#
# --match compares one selector against the row section and the row id with
# exact string equality; it is not a substring or prefix search. A selector
# that matches nothing fails the run instead of producing an empty green
# ledger, and an inventory with no data row is a failure too.
#
# SALLYPORT_ACCEPTANCE_ROWS points the runner at a different row inventory
# (used by the runner's own guard checks); the default is
# testdata/acceptance/rows.tsv. The inventory actually used is recorded in the
# ledger and the summary.
#
# Outputs: testdata/acceptance/ledger.tsv and testdata/acceptance/summary.md.
# Logs stay in $SALLYPORT_ACCEPTANCE_CACHE/logs (never in the source tree).
set -eu

: "${SALLYPORT_ACCEPTANCE_CACHE:=$HOME/.cache/sallyport-w12-go}"
export SALLYPORT_ACCEPTANCE_CACHE
: "${GOCACHE:=$SALLYPORT_ACCEPTANCE_CACHE/go-build}"
: "${GOTMPDIR:=$SALLYPORT_ACCEPTANCE_CACHE/go-tmp}"
: "${TMPDIR:=$SALLYPORT_ACCEPTANCE_CACHE/test-tmp}"
: "${SALLYPORT_GATE_CACHE:=$SALLYPORT_ACCEPTANCE_CACHE/gates}"
export GOCACHE GOTMPDIR TMPDIR SALLYPORT_GATE_CACHE
export GOWORK=off GOTOOLCHAIN=local GOENV=off
mkdir -p "$GOCACHE" "$GOTMPDIR" "$TMPDIR" "$SALLYPORT_GATE_CACHE"

. "$(dirname "$0")/../gates/lib.sh"
cd "$GATE_ROOT"

# Acceptance-only tooling (golangci-lint at the gate's known-good floor,
# goimports, govulncheck) lives in the acceptance cache, never in the
# repository or a system prefix. An absent tool is still a failed gate.
if [ -d "$SALLYPORT_ACCEPTANCE_CACHE/bin" ]; then
	PATH=$SALLYPORT_ACCEPTANCE_CACHE/bin:$PATH
	export PATH
fi

out=$GATE_ROOT/testdata/acceptance
rows=${SALLYPORT_ACCEPTANCE_ROWS:-$out/rows.tsv}
logs=$SALLYPORT_ACCEPTANCE_CACHE/logs
artifact=${SALLYPORT_ACCEPTANCE_ARTIFACT:-$SALLYPORT_ACCEPTANCE_CACHE/artifacts/sallyport-$(go env GOOS)-$(go env GOARCH)}
build=1
run_rows=1
run_gates=1
match=""
for arg in "$@"; do
	case $arg in
	--no-build) build=0 ;;
	--rows-only) run_gates=0 ;;
	--gates-only) run_rows=0 ;;
	--match) ;;
	--match=*) match=${arg#--match=} ;;
	*)
		if [ "${prev:-}" = "--match" ]; then
			match=$arg
		else
			gate_fail "unknown argument '$arg'"
		fi
		;;
	esac
	prev=$arg
done

[ -f "$rows" ] || gate_fail "the acceptance row inventory $rows is missing"
mkdir -p "$logs" "$(dirname "$artifact")"
rm -rf "$logs"
mkdir -p "$logs"

if [ "$build" -eq 1 ]; then
	gate_log "building the acceptance artifact"
	"$GO" build -trimpath -o "$artifact" ./cmd/sallyport
fi
[ -x "$artifact" ] || gate_fail "the acceptance artifact $artifact is missing"
artifact_sha=$(sha256sum "$artifact" | awk '{print $1}')
artifact_bytes=$(wc -c <"$artifact" | tr -d ' ')
export SALLYPORT_ACCEPTANCE_ARTIFACT=$artifact
export SALLYPORT_ACCEPTANCE_ARTIFACT_SHA256=$artifact_sha
if ! base=$(git merge-base HEAD origin/main 2>/dev/null) || [ -z "$base" ]; then
	base=unresolved
fi
head=$(git rev-parse HEAD)
tree_changes=$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')
if [ "$tree_changes" -eq 0 ]; then
	tree_state=clean
else
	tree_state="dirty ($tree_changes changed path(s))"
fi
if [ "$build" -eq 1 ]; then
	build_mode="built now"
else
	build_mode="reused (--no-build, not rebuilt for this run)"
fi
toolchain=$("$GO" version | awk '{print $3}')
env_note="tree=$tree_state; build=$build_mode; toolchain=$toolchain; inventory=$rows"

# Health is itself evidence: the artifact under test identifies its version,
# platform and readiness before any row runs.
health_log=$logs/ENV-ARTIFACT.log
set +e
"$artifact" health >"$health_log" 2>&1
health_status=$?
set -e

ledger=$out/ledger.tsv
printf 'section\trow\trequirement\tkind\tcommand\tresult\tnote\tartifact\tsha256\tbase\thead\n' >"$ledger"
pass=0
fail=0
blocked=0
nonpass=""

record() {
	section=$1 row=$2 requirement=$3 kind=$4 command=$5 result=$6 note=$7
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$section" "$row" "$requirement" "$kind" "$command" "$result" "$note" \
		"$artifact" "$artifact_sha" "$base" "$head" >>"$ledger"
	case $result in
	PASS) pass=$((pass + 1)) ;;
	FAIL) fail=$((fail + 1)) ;;
	BLOCKED) blocked=$((blocked + 1)) ;;
	esac
}

row_log_name() {
	printf '%s' "$1" | tr -c 'A-Za-z0-9_.-' '_'
}

if [ "$health_status" -eq 0 ]; then
	record ENV ARTIFACT-HEALTH "artifact health identifies version, platform and ready state" cli "$artifact health" PASS "$env_note"
else
	record ENV ARTIFACT-HEALTH "artifact health identifies version, platform and ready state" cli "$artifact health" FAIL "see $health_log; $env_note"
	nonpass="$nonpass ARTIFACT-HEALTH"
fi

if [ "$run_rows" -eq 1 ]; then
	malformed=$(awk -F '\t' '
		/^[[:space:]]*$/ { next }
		/^#/ { next }
		NF < 6 {
			printf "line %d has %d field(s), need 6", NR, NF
			if ($2 != "") printf " (row %s)", $2
			printf "\n"
			next
		}
		$1 == "" || $2 == "" || $3 == "" || $4 == "" || $5 == "" {
			empty = ""
			if ($1 == "") empty = empty " section"
			if ($2 == "") empty = empty " row"
			if ($3 == "") empty = empty " requirement"
			if ($4 == "") empty = empty " kind"
			if ($5 == "") empty = empty " command"
			where = ($2 == "") ? "" : " (row " $2 ")"
			printf "line %d has an empty required field%s:%s\n", NR, where, empty
		}
	' "$rows")
	selected=0
	if [ -n "$malformed" ]; then
		printf 'gate FAILED: malformed row inventory %s:\n%s\n' "$rows" "$malformed" >&2
		record SEL MALFORMED "every inventory row declares six tab-separated fields and a non-empty command" select "$rows" FAIL "malformed inventory, no row executed: $(printf '%s\n' "$malformed" | sed -n '1p')"
		nonpass="$nonpass MALFORMED"
	else
		saved_ifs=$IFS
		IFS=$(printf '\t')
		while read -r section row requirement kind command note; do
			[ -n "$section" ] || continue
			case $section in
			'#'*) continue ;;
			esac
			if [ -n "$match" ] && [ "$section" != "$match" ] && [ "$row" != "$match" ]; then
				continue
			fi
			selected=$((selected + 1))
			log=$logs/$(row_log_name "$row").log
			if [ "$kind" = "blocked" ]; then
				: >"$log"
				record "$section" "$row" "$requirement" "$kind" "$command" BLOCKED "$note"
				nonpass="$nonpass $row"
				continue
			fi
			set +e
			GOFLAGS="${GOFLAGS:+$GOFLAGS }-v" sh -c "$command" >"$log" 2>&1
			status=$?
			set -e
			if [ "$status" -eq 0 ]; then
				case $kind in
				test | product)
					skip_marker=""
					if grep -q -- '--- SKIP:' "$log" 2>/dev/null; then
						skip_marker='--- SKIP:'
					elif grep -q 'no tests to run' "$log" 2>/dev/null; then
						skip_marker='no tests to run'
					fi
					if [ -n "$skip_marker" ]; then
						record "$section" "$row" "$requirement" "$kind" "$command" FAIL "the log contains '$skip_marker'; the check did not run, and an unavailable check is never a pass"
						nonpass="$nonpass $row"
						continue
					fi
					;;
				esac
				record "$section" "$row" "$requirement" "$kind" "$command" PASS "$note"
			else
				record "$section" "$row" "$requirement" "$kind" "$command" FAIL "$note"
				nonpass="$nonpass $row"
			fi
		done <"$rows"
		IFS=$saved_ifs
		if [ "$selected" -eq 0 ]; then
			if [ -n "$match" ]; then
				selection_note="--match '$match' equals no section and no row id; the selector is exact, not a substring or prefix"
			else
				selection_note="the inventory $rows holds no data row"
			fi
			printf 'gate FAILED: %s\n' "$selection_note" >&2
			record SEL NO-ROWS "the selection executes at least one inventory row" select "$rows" FAIL "$selection_note"
			nonpass="$nonpass NO-ROWS"
		fi
	fi
fi

if [ "$run_gates" -eq 1 ]; then
	for gate in format whitespace vet lint imports unit integration race fuzz security crossplatform provenance sshlive; do
		log=$logs/gate-$gate.log
		set +e
		./scripts/gates/$gate.sh >"$log" 2>&1
		status=$?
		set -e
		if [ "$status" -eq 0 ]; then
			record GATES "GATE-$gate" "strict $gate gate" gate "./scripts/gates/$gate.sh" PASS ""
		else
			record GATES "GATE-$gate" "strict $gate gate" gate "./scripts/gates/$gate.sh" FAIL "see $log"
			nonpass="$nonpass GATE-$gate"
		fi
	done
fi

verdict=FAIL
if [ "$fail" -eq 0 ] && [ "$blocked" -eq 0 ]; then
	verdict=PASS
fi

summary=$out/summary.md
{
	printf '# W12 acceptance ledger summary\n\n'
	printf '**Verdict:** %s\n\n' "$verdict"
	printf -- '- Artifact: `%s`\n' "$artifact"
	printf -- '- SHA-256: `%s`\n' "$artifact_sha"
	printf -- '- Bytes: %s\n' "$artifact_bytes"
	printf -- '- Base commit: `%s`\n' "$base"
	printf -- '- Head commit: `%s`\n' "$head"
	printf -- '- Working tree: %s\n' "$tree_state"
	printf -- '- Build mode: %s\n' "$build_mode"
	printf -- '- Toolchain: `%s`\n' "$toolchain"
	printf -- '- Inventory: `%s`\n' "$rows"
	printf -- '- Health probe exit: %s\n' "$health_status"
	printf -- '- Rows: %s PASS, %s FAIL, %s BLOCKED\n\n' "$pass" "$fail" "$blocked"
	printf '## Sections\n\n'
	printf '| Section | Rows | PASS | FAIL | BLOCKED |\n| :-- | --: | --: | --: | --: |\n'
	awk -F '\t' 'NR > 1 {
		sections[$1] = 1
		rows[$1]++
		if ($6 == "PASS") pass[$1]++
		else if ($6 == "FAIL") fail[$1]++
		else if ($6 == "BLOCKED") blocked[$1]++
	}
	END {
		for (section in sections) {
			printf "| %s | %d | %d | %d | %d |\n", section, rows[section], pass[section] + 0, fail[section] + 0, blocked[section] + 0
		}
	}' "$ledger"
	printf '\n## Non-pass rows\n\n'
	if [ -z "$nonpass" ]; then
		printf 'None.\n'
	else
		for failed in $nonpass; do
			printf -- '- `%s`\n' "$failed"
		done
	fi
	printf '\nThe per-row command, result, note, artifact hash and commit pair are in `ledger.tsv`; raw logs stay under `%s/logs`.\n' "$SALLYPORT_ACCEPTANCE_CACHE"
} >"$summary"

gate_log "acceptance $verdict: $pass PASS, $fail FAIL, $blocked BLOCKED"
gate_log "ledger $ledger"
gate_log "summary $summary"
if [ "$verdict" = "PASS" ]; then
	exit 0
fi
exit 1
