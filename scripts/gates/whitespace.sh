#!/bin/sh
# Whitespace gate: no whitespace errors in the working tree, the index or the
# complete base-to-candidate source diff, and both inherited findings stay
# repaired in their exact files.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

git diff --check || gate_fail "whitespace errors in the working tree"
git diff --cached --check || gate_fail "whitespace errors in the index"

base=${SALLYPORT_BASE_REF:-}
if [ -n "$base" ] && git rev-parse --verify --quiet "$base" >/dev/null; then
	git diff --check "$base" || gate_fail "whitespace errors between $base and the working tree"
	gate_log "base diff checked against $base"
else
	gate_log "no usable base ref supplied; working tree and index checks only"
fi

for inherited in internal/grdp/protocol/lic/lic.go internal/rdp/tools.json; do
	if grep -nE '[[:blank:]]+$' "$inherited" >/dev/null 2>&1; then
		gate_fail "$inherited still carries trailing whitespace"
	fi
done

gate_log "whitespace PASS"
