#!/bin/sh
# G10 provenance: the repository manifest verifies against the two immutable
# sibling sources. The sources are supplied through the environment because
# they never live inside this worktree.
set -eu
. "$(dirname "$0")/lib.sh"
cd "$GATE_ROOT"

require_tool "$GO"

resolve_source() {
	name=$1
	value=$2
	if [ -n "$value" ]; then
		[ -d "$value" ] || gate_fail "$name source directory does not exist: $value"
		printf '%s' "$value"
		return
	fi
	for candidate in "$GATE_ROOT/../$name" "/home/whoami/projects/remote-any-mcp/$name"; do
		if [ -d "$candidate" ]; then
			printf '%s' "$candidate"
			return
		fi
	done
	gate_fail "$name source directory is unavailable; set SALLYPORT_WIN_RDP_MCP / SALLYPORT_SSH_MCP"
}

win=$(resolve_source win-rdp-mcp "${SALLYPORT_WIN_RDP_MCP:-}")
ssh=$(resolve_source ssh-mcp "${SALLYPORT_SSH_MCP:-}")

"$GO" run ./cmd/provenance verify --source "win-rdp-mcp=$win" --source "ssh-mcp=$ssh"

gate_log "provenance PASS"
