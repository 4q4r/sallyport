#!/bin/sh
# G11 sshlive: the real-local-sshd tests. The plain suite already covers the
# marker protocol, completion ordering and login semantics through its own
# fixtures and real-bash tests. The live suite is uniquely needed for what only
# a real OpenSSH server produces: the terminal driver's ONLCR rewriting of the
# marker line, the real merge of file descriptor 2 into the PTY stream, and the
# real history file on disk. The stage needs an OpenSSH server binary and a
# non-root account; either absence is a loud skip with the reason, never a silent
# pass and never a failure on a machine without sshd.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"

if [ "$(id -u)" -eq 0 ]; then
	gate_log "sshlive SKIP (loud): the local sshd harness runs sshd as the current user and refuses to run as root"
	exit 0
fi
if [ -z "${USER:-}" ]; then
	gate_log "sshlive SKIP (loud): USER is empty, so the local sshd harness cannot choose an account"
	exit 0
fi

sshd_bin=${SALLYPORT_TEST_SSHD:-}
if [ -n "$sshd_bin" ]; then
	[ -x "$sshd_bin" ] || {
		gate_log "sshlive SKIP (loud): SALLYPORT_TEST_SSHD=$sshd_bin is not executable"
		exit 0
	}
fi
if [ -z "$sshd_bin" ]; then
	for candidate in /usr/sbin/sshd /usr/bin/sshd; do
		if [ -x "$candidate" ]; then
			sshd_bin=$candidate
			break
		fi
	done
fi
if [ -z "$sshd_bin" ]; then
	sshd_bin=$(command -v sshd 2>/dev/null || true)
fi
if [ -z "$sshd_bin" ]; then
	gate_log "sshlive SKIP (loud): no local sshd binary found; install OpenSSH server or set SALLYPORT_TEST_SSHD to run the real-sshd tests"
	exit 0
fi

gate_log "sshlive sshd=$sshd_bin user=$(id -un)"
SALLYPORT_TEST_SSHD=$sshd_bin "$GO" test -race -tags sshlive -count=1 ./internal/ssh
gate_log "sshlive PASS"
