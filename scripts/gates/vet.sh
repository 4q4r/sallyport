#!/bin/sh
# G1 static analysis: raw vet on the native host and raw Windows cross-vet with
# all default analyzers on amd64, 386 and arm64. The former Windows
# unsafe-pointer exception is retired; a raw diagnostic now fails this gate.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"

gate_log "native vet"
"$GO" vet ./...

for arch in amd64 386 arm64; do
	gate_log "windows/$arch vet"
	GOOS=windows GOARCH="$arch" CGO_ENABLED=0 "$GO" vet ./...
done

gate_log "vet PASS"
