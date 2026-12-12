#!/bin/sh
# G4 integration: the real built artifact over stdio and loopback Streamable
# HTTP, plus the fixture-controlled agent/rdpvc production route. Every process
# this gate starts is owned by its exact PID and joined before exit.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"
require_tool curl
require_tool python3

scratch=$(gate_cache_dir integration)
bin=$scratch/sallyport
"$GO" build -trimpath -o "$bin" ./cmd/sallyport

# Health through the real artifact.
health=$("$bin" health) || gate_fail "the built artifact failed health"
printf '%s\n' "$health" | grep -q '^state: ready$' || gate_fail "health output: $health"

# Usage exit codes are part of the executable contract.
expect_exit() {
	want=$1
	shift
	set +e
	"$@" >/dev/null 2>&1
	got=$?
	set -e
	[ "$got" -eq "$want" ] || gate_fail "'$*' exited $got, want $want"
}
expect_exit 2 "$bin"
expect_exit 2 "$bin" daemon
expect_exit 2 "$bin" serve -transport rdpvc -config "$scratch/absent.toml" -build 0123456789abcdef
expect_exit 0 "$bin" help

# Real stdio process: clean stdout, one start/stop pair in the diagnostics sink.
cfg=$scratch/stdio.toml
cat >"$cfg" <<EOF
[output]
spool_directory = "$scratch/stdio-out"

[input]
staging_directory = "$scratch/stdio-in"

[logging]
destination = "file"
file_path = "$scratch/stdio-diagnostics.log"
EOF
"$bin" agent -transport stdio -config "$cfg" </dev/null >"$scratch/stdio.stdout" 2>"$scratch/stdio.stderr" ||
	gate_fail "the stdio process exited non-zero"
if [ -s "$scratch/stdio.stdout" ]; then
	gate_fail "the stdio process wrote to stdout"
fi
grep -q 'info.server_started' "$scratch/stdio-diagnostics.log" || gate_fail "missing start event"
grep -q 'info.server_stopped' "$scratch/stdio-diagnostics.log" || gate_fail "missing stop event"

# Real loopback HTTP process: probe the live listener, then a clean SIGTERM.
port=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)
httpcfg=$scratch/http.toml
cat >"$httpcfg" <<EOF
[server.http]
address = "127.0.0.1:$port"
allowed_hosts = ["127.0.0.1:$port"]
allowed_origins = ["http://127.0.0.1:$port"]

[output]
spool_directory = "$scratch/http-out"

[input]
staging_directory = "$scratch/http-in"

[logging]
destination = "file"
file_path = "$scratch/http-diagnostics.log"
EOF
"$bin" serve -transport streamable-http -config "$httpcfg" >"$scratch/http.stdout" 2>"$scratch/http.stderr" &
pid=$!
# Exact-owned PID only; KILL is the last-resort cleanup for our own child.
trap 'kill -KILL "$pid" 2>/dev/null || true' EXIT

body=$scratch/http-body.json
probe=$scratch/http-probe.sh
cat >"$probe" <<EOF
curl --noproxy '*' -sS --max-time 2 -o "$body" -X POST \
	-H 'Content-Type: application/json' \
	-H 'Accept: application/json, text/event-stream' \
	-H 'Mcp-Protocol-Version: 2026-07-28' \
	-H 'Mcp-Method: tools/list' \
	--data '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' \
	"http://127.0.0.1:$port/mcp"
EOF
chmod +x "$probe"
ready=0
i=0
while [ "$i" -lt 200 ]; do
	if "$probe" >/dev/null 2>&1; then
		ready=1
		break
	fi
	i=$((i + 1))
	sleep 0.05
done
[ "$ready" -eq 1 ] || {
	cat "$scratch/http.stderr" >&2
	gate_fail "the loopback HTTP listener never answered"
}
grep -q '"result"' "$body" || gate_fail "the tools/list probe returned no result"

kill -TERM "$pid"
set +e
wait "$pid"
status=$?
set -e
trap - EXIT
[ "$status" -eq 0 ] || {
	cat "$scratch/http.stderr" >&2
	gate_fail "the HTTP process exited $status after SIGTERM"
}
if [ -s "$scratch/http.stdout" ]; then
	gate_fail "the HTTP process wrote to stdout"
fi
python3 - "$port" <<'PY' || gate_fail "the HTTP listener survived shutdown"
import socket, sys
s = socket.socket()
s.settimeout(1)
if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0:
    raise SystemExit(1)
PY

./scripts/gates/fixture-agent.sh

gate_log "integration PASS"
