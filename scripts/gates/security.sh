#!/bin/sh
# G6 security/dependencies: reachable vulnerability scan, high-confidence
# secret pattern scan, module graph verification and license inventory.
#
# An unavailable scanner is a failure, never a pass. The secret pattern scan is
# deliberately narrow and its limits are recorded; the repository's PR-side
# GitGuardian check remains the broader external scanner, and reviewed fixture
# values carry the documented same-line ggignore annotation.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"
require_tool "$GOVULNCHECK"

scratch=$(gate_cache_dir security)

gate_log "govulncheck"
"$GOVULNCHECK" ./...

gate_log "module graph verification"
"$GO" mod verify
"$GO" list -m all >"$scratch/modules.txt"
# go mod tidy is deliberately not a gate here. The reviewed graph is verified
# byte-for-byte by `go mod verify` and enumerated by `go list -m all`; a full
# tidy would add dependency-test sums to go.sum, whose W0 record is
# imported-verbatim and which the provenance tool forbids reclassifying.
# The residual tidy delta (that record plus the removed unused pflag
# requirement) is reported to the provenance owner instead of being forced
# through a verbatim record.

gate_log "license inventory"
[ -s LICENSE ] || gate_fail "LICENSE is missing or empty"
[ -d LICENSES ] || gate_fail "the LICENSES directory is missing"
[ -s NOTICE ] || gate_fail "NOTICE is missing or empty"

gate_log "secret pattern scan"
patterns=$scratch/patterns.txt
cat >"$patterns" <<'EOF'
-----BEGIN [A-Z ]*PRIVATE KEY-----
AKIA[0-9A-Z]{16}
github_pat_[A-Za-z0-9_]{20,}
ghp_[A-Za-z0-9]{30,}
xox[baprs]-[A-Za-z0-9-]{10,}
sk-[A-Za-z0-9]{20,}
EOF
found=0
while IFS= read -r pattern; do
	set +e
	hits=$(git grep -nI -E -e "$pattern" -- . ':!*.sum' | grep -v 'ggignore' || true)
	set -e
	if [ -n "$hits" ]; then
		printf '%s\n' "$hits" >&2
		found=1
	fi
done <"$patterns"
[ "$found" -eq 0 ] || gate_fail "high-confidence secret patterns matched tracked files"

gate_log "security PASS (govulncheck clean, module graph verified, no pattern hits)"
