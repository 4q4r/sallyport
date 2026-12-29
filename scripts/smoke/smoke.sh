#!/bin/sh
# Host-side control for the disposable W14 Windows guest.
#
# All runtime state lives outside the repository, under
# ${SALLYPORT_SMOKE_ROOT} (default /home/whoami/.cache/sallyport-w14-vm-host):
# credentials.env (mode 600), iso/custom.iso, storage (guest disk), shared
# (Samba share = Z: in the guest) and evidence (every command and its output).
#
# Usage:
#   scripts/smoke/smoke.sh up        start the guest (memory gate + detection wait)
#   scripts/smoke/smoke.sh wait [S]  wait for WinRM and verify the guest channels
#   scripts/smoke/smoke.sh job FILE  run FILE as an interactive-session job
#   scripts/smoke/smoke.sh cmd TEXT  run TEXT through WinRM (session 0)
#   scripts/smoke/smoke.sh ps TEXT   run TEXT as PowerShell through WinRM
#   scripts/smoke/smoke.sh config [PIN]  write the controller config; PIN adds the trust table
#   scripts/smoke/smoke.sh mcp NAME SCENARIO  drive the built controller over stdio MCP
#   scripts/smoke/smoke.sh status    container, ports and the last log lines
#   scripts/smoke/smoke.sh down      stop the guest, keep storage for a resume
#   scripts/smoke/smoke.sh teardown  remove container, disk, ISO and image; keep evidence
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
ROOT=${SALLYPORT_SMOKE_ROOT:-/home/whoami/.cache/sallyport-w14-vm-host}
ISO=$ROOT/iso/custom.iso
ISO_BYTES=5387960320
NAME=sallyport-w14-windows
BIN=${SALLYPORT_SMOKE_BIN:-$ROOT/evidence/bin/sallyport}
COMPOSE="docker compose -f $SCRIPT_DIR/compose.yaml"
EVIDENCE=$ROOT/evidence
export SALLYPORT_SMOKE_ROOT=$ROOT SALLYPORT_SMOKE_REPO=$REPO

mkdir -p "$EVIDENCE" "$ROOT/storage" "$ROOT/shared/jobs" "$ROOT/iso"

utcnow() { date -u +%Y%m%dT%H%M%SZ; }

# One evidence file per action: the exact command, host time and raw output.
record() { # record NAME <<< content
    name=$1
    file=$EVIDENCE/$name-$(utcnow).log
    cat >"$file"
    printf '%s\n' "$file"
}

ensure_credentials() {
    creds=$ROOT/credentials.env
    if [ -f "$creds" ]; then
        mode=$(stat -c '%a' "$creds")
        [ "$mode" = "600" ] || { echo "credentials.env mode is $mode, want 600" >&2; exit 1; }
        return 0
    fi
    umask 077
    password=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)
    {
        printf 'USERNAME=sallyport\n'
        printf 'PASSWORD=%s\n' "$password"
    } >"$creds"
    chmod 600 "$creds"
    unset password
}

memory_available_kb() { awk '/^MemAvailable:/ {print $2}' /proc/meminfo; }

cmd_up() {
    ensure_credentials
    if [ ! -f "$ISO" ]; then
        echo "missing ISO: $ISO" >&2
        exit 1
    fi
    size=$(stat -c '%s' "$ISO")
    if [ "$size" -ne "$ISO_BYTES" ]; then
        echo "ISO size $size, want $ISO_BYTES" >&2
        exit 1
    fi
    avail=$(memory_available_kb)
    if [ "$avail" -lt 4096000 ]; then
        echo "MemAvailable ${avail} kB is below the 4000 MiB gate; not starting" >&2
        exit 1
    fi
    $COMPOSE config -q
    {
        echo "time=$(date -Is)"
        echo "MemAvailable_kB=$avail"
        echo "iso_bytes=$size"
        df -h "$ROOT" | tail -1
        docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.Status}}'
        docker image inspect dockurr/windows:latest --format '{{.Id}} {{.RepoDigests}}'
    } | record pre-up >/dev/null
    # The gate reading immediately before start and the value recorded above are
    # the same sample; the guest RAM actually allocated is read back from QEMU.
    $COMPOSE up -d
    waited=0
    while [ "$waited" -lt 600 ]; do
        if docker logs "$NAME" 2>&1 | grep -q 'Detected:'; then
            break
        fi
        if docker logs "$NAME" 2>&1 | grep -qiE 'Failed to (detect|configure|extract)|falling back to manual'; then
            break
        fi
        sleep 5
        waited=$((waited + 5))
    done
    {
        echo "time=$(date -Is)"
        echo '--- docker logs (last 200) ---'
        docker logs "$NAME" 2>&1 | tail -n 200
        echo '--- allocated guest memory (dockur finalizeMemory line) ---'
        docker logs "$NAME" 2>&1 | grep -E 'Allocated .* of RAM' | tail -n 2 || true
        echo '--- MemAvailable after start ---'
        echo "MemAvailable_kB=$(memory_available_kb)"
    } | record guest-detection
}

cmd_wait() {
    timeout=${1:-14400}
    uv run "$SCRIPT_DIR/ctl.py" wait --timeout "$timeout"
    uv run "$SCRIPT_DIR/ctl.py" verify-guest
}

cmd_job() {
    [ $# -eq 1 ] || { echo "job needs one file" >&2; exit 2; }
    id=sallyport-$(utcnow)-$$
    # cmd.exe expects CRLF batch files; the host copy stays LF for review.
    sed 's/$/\r/' "$1" >"$ROOT/shared/jobs/$id.cmd"
    printf '%s' "$id" >"$ROOT/shared/jobs/current.txt"
    # The Windows SMB client can serve a cached current.txt right after the
    # previous job's .done and rerun it; wait out the stale cache before firing.
    sleep "${SALLYPORT_SMOKE_JOB_GAP:-15}"
    uv run "$SCRIPT_DIR/ctl.py" task-run SallyportRunner >/dev/null
    waited=0
    while [ "$waited" -lt "${SALLYPORT_SMOKE_JOB_TIMEOUT:-1800}" ]; do
        if [ -f "$ROOT/shared/jobs/$id.done" ]; then
            echo "job=$id"
            echo "--- stdout ---"; cat "$ROOT/shared/jobs/$id.out" 2>/dev/null || true
            echo "--- stderr ---"; cat "$ROOT/shared/jobs/$id.err" 2>/dev/null || true
            echo "--- rc ---"; cat "$ROOT/shared/jobs/$id.rc" 2>/dev/null || true
            echo "--- meta ---"; cat "$ROOT/shared/jobs/$id.meta" 2>/dev/null || true
            return 0
        fi
        sleep 2
        waited=$((waited + 2))
    done
    echo "job $id did not finish in ${SALLYPORT_SMOKE_JOB_TIMEOUT:-1800}s" >&2
    exit 1
}

cmd_launch() {
    [ $# -eq 1 ] || { echo "launch needs one file" >&2; exit 2; }
    mkdir -p "$ROOT/shared/agent"
    cp "$SCRIPT_DIR"/agent/agent.toml "$SCRIPT_DIR"/agent/launch-agent.ps1 "$ROOT/shared/agent/"
    password=$(sed -n 's/^PASSWORD=//p' "$ROOT/credentials.env")
    umask 077
    printf '%s' "$password" >"$ROOT/shared/agent/win.pass"
    unset password
    id=sallyport-$(utcnow)-$$
    sed 's/$/\r/' "$1" >"$ROOT/shared/jobs/$id.cmd"
    printf '%s' "$id" >"$ROOT/shared/jobs/current.txt"
    # The Windows SMB client can serve a cached current.txt right after the
    # previous job's .done and rerun it; wait out the stale cache before firing.
    sleep "${SALLYPORT_SMOKE_JOB_GAP:-15}"
    uv run "$SCRIPT_DIR/ctl.py" task-run SallyportRunner >/dev/null
    echo "launched=$id"
}

cmd_push() {
    [ $# -eq 0 ] || { echo "push takes no arguments" >&2; exit 2; }
    mkdir -p "$ROOT/shared"
    cp "$SCRIPT_DIR"/oem/fix-setup.ps1 "$SCRIPT_DIR"/oem/fix-setup.cmd "$ROOT/shared/"
    echo "staged=$ROOT/shared"
}

cmd_config() {
    pin=${1:-}
    ensure_credentials
    mkdir -p "$ROOT/config"
    password=$(sed -n 's/^PASSWORD=//p' "$ROOT/credentials.env")
    umask 077
    printf '%s' "$password" >"$ROOT/config/win.pass"
    unset password
    chmod 600 "$ROOT/config/win.pass"
    if [ -n "$pin" ]; then
        trust="[targets.win.trust]
certificate_sha256 = \"$pin\""
    else
        trust='# no pinned certificate yet: the first connect reports the guest certificate'
    fi
    sed -e "s|@PASSWORD_FILE@|$ROOT/config/win.pass|g" \
        -e "s|@AGENT_BINARY@|$ROOT/evidence/bin/win-rdp-mcp.exe|g" \
        -e "s|@LOG_FILE@|$EVIDENCE/controller.log|g" \
        "$SCRIPT_DIR/config/sallyport.toml.template" >"$ROOT/config/sallyport.toml"
    # Replace the single trust placeholder line with the assembled block.
    python3 - "$ROOT/config/sallyport.toml" "$trust" <<'PY'
import sys
path, block = sys.argv[1], sys.argv[2]
lines = open(path, encoding="utf-8").read().splitlines()
out = []
for line in lines:
    if line.strip() == "@TRUST_BLOCK@":
        out.extend(block.splitlines())
    else:
        out.append(line)
open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")
PY
    $COMPOSE config -q >/dev/null
    echo "$ROOT/config/sallyport.toml"
    grep -n 'certificate_sha256\|binary =\|password_file' "$ROOT/config/sallyport.toml"
}

# Validate the materialized config without touching the guest: the server loads
# and checks the whole configuration before it answers initialize, so a clean
# handshake proves the file parses and every referenced path resolves.
cmd_validate() {
    printf '{"steps": []}\n' >"$EVIDENCE/validate-scenario.json"
    python3 "$SCRIPT_DIR/mcp_client.py" --bin "$BIN" --config "$ROOT/config/sallyport.toml" \
        --scenario "$EVIDENCE/validate-scenario.json" --evidence "$EVIDENCE" --name config-validate
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("initialize:", d["initialize"]["result"]["serverInfo"]); sys.exit(0 if d["exit_code"]==0 else 1)' \
        "$(ls -t "$EVIDENCE"/config-validate.ledger.json | head -1)"
}

cmd_mcp() {
    [ $# -eq 2 ] || { echo "mcp needs NAME and SCENARIO" >&2; exit 2; }
    # The controller stages the agent binary in os.TempDir(). On this host /tmp is
    # a quota-limited tmpfs, and a staging write there fails with "disk quota
    # exceeded" long before the product is reached. Pin TMPDIR to the host cache.
    mkdir -p "$ROOT/tmp"
    TMPDIR=$ROOT/tmp python3 "$SCRIPT_DIR/mcp_client.py" --bin "$BIN" --config "$ROOT/config/sallyport.toml" \
        --scenario "$2" --evidence "$EVIDENCE" --name "$1"
}

cmd_status() {
    docker ps -a --filter "name=$NAME" --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'
    echo '--- last log lines ---'
    docker logs "$NAME" 2>&1 | tail -n 20
}

cmd_down() {
    $COMPOSE down
}

cmd_teardown() {
    # The pre-record must run before `down`, or it documents a state in which
    # the container it removes no longer exists.
    {
        echo "time=$(date -Is)"
        df -h "$ROOT" | tail -1
        du -sh "$ROOT/storage" "$ROOT/shared" "$ROOT/iso" 2>/dev/null || true
        docker ps -a --filter "name=$NAME" --format '{{.Names}}\t{{.Status}}'
        docker volume ls --filter "name=sallyport-w14"
        docker network ls --filter "name=sallyport-w14"
        docker images --format '{{.Repository}}:{{.Tag}}' | grep -x 'dockurr/windows:latest' || true
    } | record pre-teardown >/dev/null
    $COMPOSE down --remove-orphans || true
    # The Go module cache uses read-only directories (0555), so a plain rm -rf
    # fails with EACCES and, under `set -e`, aborts the teardown before the
    # post-state is recorded. Restore write permission first and never let one
    # stubborn tree suppress the proof.
    chmod -R u+w "$ROOT/storage" "$ROOT/shared" "$ROOT/tmp" "$ROOT/gomod" "$ROOT/gates" 2>/dev/null || true
    rm -rf "$ROOT/storage" "$ROOT/shared" "$ROOT/tmp" "$ROOT/gomod" "$ROOT/gates" || true
    rm -f "$ISO" || true
    if docker image inspect dockurr/windows:latest >/dev/null 2>&1; then
        docker image rm dockurr/windows:latest >/dev/null 2>&1 || echo "image still in use; not removed" >&2
    fi
    post=$( {
        echo "time=$(date -Is)"
        echo '--- docker ps -a ---'; docker ps -a --format '{{.Names}}\t{{.Image}}'
        echo '--- docker images ---'; docker images --format '{{.Repository}}:{{.Tag}}'
        echo '--- docker volume ls ---'; docker volume ls
        echo '--- docker network ls ---'; docker network ls
        echo '--- host tree ---'; du -sh "$ROOT" "$EVIDENCE" 2>/dev/null; ls -la "$ROOT"
        echo '--- df ---'; df -h "$ROOT" | tail -1
    } | record teardown )
    cat "$post"
}

case ${1:-} in
    up) shift; cmd_up "$@" ;;
    wait) shift; cmd_wait "$@" ;;
    job) shift; cmd_job "$@" ;;
    launch) shift; cmd_launch "$@" ;;
    push) shift; cmd_push "$@" ;;
    cmd) shift; uv run "$SCRIPT_DIR/ctl.py" cmd "$@" ;;
    ps) shift; uv run "$SCRIPT_DIR/ctl.py" ps "$@" ;;
    config) shift; cmd_config "$@" ;;
    validate) shift; cmd_validate ;;
    mcp) shift; cmd_mcp "$@" ;;
    status) shift; cmd_status ;;
    down) shift; cmd_down ;;
    teardown) shift; cmd_teardown ;;
    *) sed -n '2,20p' "$0"; exit 2 ;;
esac
