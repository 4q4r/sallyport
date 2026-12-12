#!/bin/sh
# G7 platforms: CGO-free product builds for linux amd64/arm64/arm-v7,
# darwin amd64/arm64 and windows amd64/arm64/386, compiled test binaries for
# Windows amd64/386/arm64 plus the native host, exact artifact hashes, and the
# native 32-bit frame test where the host can execute it.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"
export CGO_ENABLED=0

dist=$(gate_cache_dir dist)
rm -rf "$dist"
mkdir -p "$dist"
: >"$dist/meta.txt"
{
	printf 'commit %s\n' "$(git rev-parse HEAD)"
	printf 'tree %s\n' "$(git rev-parse 'HEAD^{tree}')"
	printf 'worktree %s\n' "$GATE_ROOT"
	"$GO" version
	"$GO" env GOTOOLCHAIN GOFLAGS GOEXPERIMENT
} >>"$dist/meta.txt"

build() {
	os=$1
	arch=$2
	arm=${3:-}
	suffix=""
	if [ "$os" = "windows" ]; then
		suffix=".exe"
	fi
	name="$os-$arch"
	if [ -n "$arm" ]; then
		name="$name-v$arm"
	fi
	out="$dist/$name/sallyport$suffix"
	mkdir -p "$dist/$name"
	if [ -n "$arm" ]; then
		GOOS="$os" GOARCH="$arch" GOARM="$arm" "$GO" build -trimpath -o "$out" ./cmd/sallyport
	else
		GOOS="$os" GOARCH="$arch" "$GO" build -trimpath -o "$out" ./cmd/sallyport
	fi
	gate_log "built $name"
}

build linux amd64
build linux arm64
build linux arm 7
build darwin amd64
build darwin arm64
build windows amd64
build windows arm64
build windows 386

# Compiled test binaries: Windows variants and the native host.
packages=$("$GO" list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./...)
[ -n "$packages" ] || gate_fail "no test packages were found"
# shellcheck disable=SC2086
for target in windows/amd64 windows/386 windows/arm64 native; do
	case "$target" in
	native)
		dir="$dist/tests-native"
		mkdir -p "$dir"
		"$GO" test -c -o "$dir/" $packages
		;;
	*)
		os=${target%/*}
		arch=${target#*/}
		dir="$dist/tests-$os-$arch"
		mkdir -p "$dir"
		GOOS="$os" GOARCH="$arch" "$GO" test -c -o "$dir/" $packages
		;;
	esac
	gate_log "compiled tests $target"
done

# Native 32-bit frame test. It must run where the host supports 32-bit
# execution; when the host cannot execute it, that is recorded as an explicit
# environment gap instead of a pass.
set +e
GOARCH=386 "$GO" test -count=1 -run '^TestFrameLengthPortable32$' ./internal/rdp >"$dist/frame32.log" 2>&1
frame32=$?
set -e
if [ "$frame32" -eq 0 ]; then
	gate_log "linux/386 frame test PASS"
else
	if grep -q 'exec format error\|cannot execute binary file' "$dist/frame32.log"; then
		gate_log "linux/386 frame test unavailable: the host cannot execute 32-bit binaries (log retained)"
	else
		cat "$dist/frame32.log" >&2
		gate_fail "the linux/386 frame test failed"
	fi
fi

(
	cd "$dist"
	find . -type f -name 'sallyport*' -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS
)
gate_log "crossplatform PASS (artifacts in $dist)"
