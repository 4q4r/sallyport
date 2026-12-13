#!/bin/sh
# Real-artifact probe for the agent/rdpvc launch surface. It proves, with the
# exact binary under acceptance, that the rdpvc transport is agent-only, that
# the internal build identity is mandatory and well formed, and that a
# well-formed agent launch reaches the production non-Windows opener and fails
# immediately with the permanent platform rejection - never a retry or a
# partially served session.
set -eu

artifact=${SALLYPORT_ACCEPTANCE_ARTIFACT:?SALLYPORT_ACCEPTANCE_ARTIFACT must point at the artifact under test}
[ -x "$artifact" ] || {
	printf 'the acceptance artifact is not executable: %s\n' "$artifact" >&2
	exit 1
}

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/state/output" "$dir/state/input" "$dir/state/logs"
chmod 700 "$dir/state" "$dir/state/output" "$dir/state/input" "$dir/state/logs"
cat >"$dir/sallyport.toml" <<EOF
[output]
spool_directory = "$dir/state/output"

[input]
staging_directory = "$dir/state/input"

[logging]
destination = "stderr"
level = "error"
EOF

run_expect() {
	want=$1
	needle=$2
	shift 2
	set +e
	"$artifact" "$@" >"$dir/stdout" 2>"$dir/stderr"
	code=$?
	set -e
	if [ "$code" -ne "$want" ]; then
		printf 'exit %s, want %s: %s\n' "$code" "$want" "$*" >&2
		cat "$dir/stdout" "$dir/stderr" >&2
		exit 1
	fi
	if ! grep -q -- "$needle" "$dir/stderr"; then
		printf 'stderr does not contain %s: %s\n' "$needle" "$*" >&2
		cat "$dir/stderr" >&2
		exit 1
	fi
}

run_expect 2 'serve does not support transport' serve -transport rdpvc -config "$dir/sallyport.toml" -build 0123456789abcdef
run_expect 2 'requires -build' agent -transport rdpvc -config "$dir/sallyport.toml"
run_expect 2 '16 hex characters' agent -transport rdpvc -config "$dir/sallyport.toml" -build zz
run_expect 1 'needs a Windows RDP session' agent -transport rdpvc -config "$dir/sallyport.toml" -build 0123456789abcdef

if grep -q 'attempt(s) failed' "$dir/stderr"; then
	printf 'the permanent platform rejection was retried:\n' >&2
	cat "$dir/stderr" >&2
	exit 1
fi

printf 'agent/rdpvc CLI launch probe PASS\n'
