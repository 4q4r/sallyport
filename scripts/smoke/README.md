# Disposable Windows smoke harness (W14)

This directory is the reproducible harness for the bounded, non-destructive
Windows smoke in `docs/plans/tasks/W14-platform-provenance.md` item 2. It
stands up a disposable Windows 11 guest with `dockurr/windows` on QEMU/KVM,
provides two control planes, and removes every trace afterwards. It does not
run load tests, Tier 3 tools or the upstream end-to-end suites.

## What runs where

| Piece | Runs on | Purpose |
| :-- | :-- | :-- |
| `compose.yaml` | host | one `dockurr/windows` container, every port on `127.0.0.1` |
| `oem/install.bat`, `oem/setup.ps1` | guest, at SetupComplete and first logon | RDP, WinRM, and the `SallyportRunner` interactive task |
| `oem/run-job.cmd` | guest, interactive session | executes `Z:\jobs\<id>.cmd` and writes `.out/.err/.rc/.meta/.done` |
| `smoke.sh` | host | lifecycle, memory gate, evidence capture, teardown proof |
| `ctl.py` | host | WinRM (session 0): identity, services, task triggers, small reads |
| `mcp_client.py` | host | drives the built `sallyport serve` over stdio MCP and records every frame |

Two guest channels, deliberately separate:

- **WinRM** (`127.0.0.1:5985`, basic auth, `AllowUnencrypted`) is session 0
  only. It has no desktop and no WTS session, so it is used only for identity,
  service state, task triggering and log reads.
- **`SallyportRunner`** is a scheduled task with `LogonType Interactive`. The
  host writes a batch file and a job id onto the Samba share (`Z:` in the
  guest), triggers the task, and reads the captured output back. Anything that
  needs the interactive session (desktop, clipboard, WTS, Go toolchain) goes
  through this channel.

## Runtime layout

All mutable state lives outside the repository, in
`${SALLYPORT_SMOKE_ROOT}` (default
`/home/whoami/.cache/sallyport-w14-vm-host`):

```text
<root>/
  credentials.env     generated, mode 600, never printed or committed
  iso/custom.iso      official Windows 11 Enterprise Evaluation x64 ISO
  storage/            dockur storage: guest disk, boot markers
  shared/             Samba share = \\host.lan\Data = Z: in the guest
    jobs/             job protocol files
  evidence/           every command, its output, and the teardown proof
```

Nothing under `<root>` is tracked by git. The repository only holds the
harness; the guest disk, ISO and credentials never enter a commit.

## Prerequisites

- Linux with `/dev/kvm` (readable) and `/dev/net/tun`, Docker with the compose
  plugin, and at least 4 CPUs.
- `MemAvailable` of at least 4000 MiB immediately before start. `smoke.sh up`
  refuses to start below that gate; the guest requests `RAM_SIZE=3G` and the
  RAM actually allocated is read back from dockur's `Allocated ... of RAM`
  log line.
- About 20 GB of free disk for the ISO plus the sparse guest disk (64 GB
  virtual, roughly 12 GB on disk after installation).
- The ISO at `<root>/iso/custom.iso` with exactly 5,387,960,320 bytes. The
  harness records the SHA-256; the file was fetched from the official static
  Microsoft URL and the recorded digest is the only integrity claim made here
  (Microsoft publishes no checksum on that endpoint).
- `uv` on `PATH` for `ctl.py` (its PEP 723 header installs `pywinrm` into an
  ephemeral environment).
- The container image is `dockurr/windows:latest`; the pulled digest is
  recorded in the evidence directory before the first start.

## Commands

```sh
scripts/smoke/smoke.sh up        # memory gate, compose up, wait for edition detection
scripts/smoke/smoke.sh wait      # poll WinRM (up to 4 h), then verify the guest
scripts/smoke/smoke.sh cmd 'ver' # session-0 command
scripts/smoke/smoke.sh ps '...'  # session-0 PowerShell
scripts/smoke/smoke.sh job ./job.cmd   # interactive-session job, waits for .done
scripts/smoke/smoke.sh config [PIN]    # write the controller config; PIN pins the guest certificate
scripts/smoke/smoke.sh validate        # config parse + MCP handshake, no guest traffic
scripts/smoke/smoke.sh mcp NAME SCEN   # run one scenario through the stdio controller
scripts/smoke/smoke.sh status
scripts/smoke/smoke.sh down      # stop the guest, keep the disk for a resume
scripts/smoke/smoke.sh teardown  # remove container, disk, ISO and image; keep evidence
```

### The smoke sequence

```sh
scripts/smoke/smoke.sh config                     # unpinned
scripts/smoke/smoke.sh mcp 01-cert scripts/smoke/scenarios/01-certificate-unpinned.json
# the error names the guest certificate; pin exactly that digest
scripts/smoke/smoke.sh config <sha256-from-the-error>
scripts/smoke/smoke.sh mcp 02-desktop  scripts/smoke/scenarios/02-connect-desktop.json
scripts/smoke/smoke.sh job scripts/smoke/jobs/10-profile.cmd
scripts/smoke/smoke.sh job scripts/smoke/jobs/20-fixture-create.cmd
scripts/smoke/smoke.sh mcp 03-agent    scripts/smoke/scenarios/03-agent-tools.json
scripts/smoke/smoke.sh job scripts/smoke/jobs/40-agent-launch-probe.cmd
scripts/smoke/smoke.sh job scripts/smoke/jobs/30-native-go-tests.cmd
scripts/smoke/smoke.sh job scripts/smoke/jobs/50-fixture-cleanup.cmd
scripts/smoke/smoke.sh teardown
```

`scenarios/04-large-file-read.json` exists for the paged-read path; it only runs
when the in-session agent comes up, because `rdp_file_read` is an agent tool.

Every `mcp` run writes `<name>.ledger.json` (each request, response and elapsed
time), `<name>.frames.log` (the raw JSON-RPC lines) and `<name>.stderr.log`.
Images are saved as PNG files next to the ledger; their semantic interpretation
is a separate Z.AI Vision MCP call, never a claim made by this client.

Expected waits:

- **First installation**: roughly 3 hours 15 minutes before WinRM answers
  (measured in the earlier R3 provisioning run on this host). Slow setup is not
  a failure; the poller runs for four hours by default.
- **Cold boot of an installed guest**: WinRM in about 2–3 minutes, longer if
  Windows Update runs.
- **Interactive job**: bounded by `SALLYPORT_SMOKE_JOB_TIMEOUT` (default
  1800 s).

## Landmines

1. **`LOG=Y` is mandatory.** dockur injects the OEM `install.bat` hook into
   the answer file only when `LOG` is enabled (`answer.sh:enableLog`). Without
   it the guest installs without RDP, WinRM or the runner task.
2. **Never run `setup.ps1` through WinRM.** `Enable-PSRemoting`/WinRM work is
   safe at SetupComplete or first logon, but a `Restart-Service WinRM` executed
   inside a WinRM child kills its own process tree (R3 incident). The script
   never restarts WinRM and is retried by the dockur logon script until
   `C:\OEM\setup.done` exists.
3. **`/tmp` is not used.** The tmpfs is small and has hit `EDQUOT` before;
   every artifact stays under the runtime root.
4. **dockur clamps RAM.** `RAM_SIZE` is a request; `finalizeMemory` reduces it
   under host pressure. The evidence records the allocated value instead of
   the requested one.
5. **The automated Microsoft ISO request is IP-blocked.** Only the static
   `software-static.download.prss.microsoft.com` URL worked; the downloader
   keeps resuming on TLS EOF.
6. **A bound `/custom.iso` makes `VERSION` irrelevant.** dockur detects the
   edition from `install.wim`; the compose file therefore leaves `VERSION`
   unset. If detection fails, dockur falls back to a manual GUI installation —
   `smoke.sh up` stops at that message instead of burning three hours.
7. **The guest clock is UTC-8.** Guest timestamps in `.meta`/logs are 11 hours
   behind MSK; use host timestamps for sequencing.
8. **btrfs storage warning.** dockur warns about `/storage` on btrfs. The
   earlier run completed and booted; the warning is recorded, not fixed.
9. **`install.bat` is started asynchronously** (`start ... cmd /d /c`), so the
   first run can finish before the local account exists. `setup.ps1` only
   writes its marker after the task, RDP and WinRM checks pass, and the dockur
   logon script retries it.

## Security posture

Every published port binds `127.0.0.1`. WinRM uses HTTP basic auth with
`AllowUnencrypted=true` and a 32-character random password, which is acceptable
only because the port is loopback-only; it is never published beyond that.
Credentials live in `credentials.env` with mode 600 and are never printed,
copied into evidence, or committed. The Samba share is the only guest-writable
path, and it only carries job files and captured output.
