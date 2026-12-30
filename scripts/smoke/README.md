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
- The pass recorded below used that image with the Windows 11 Enterprise
  Evaluation 24H2 ISO (build `26100.1742`, 64-bit): 2 vCPU,
  3,216,273,408 bytes of RAM actually allocated, and `MemAvailable` read
  immediately before start as the gate requires.

## Commands

```sh
scripts/smoke/smoke.sh up        # memory gate, compose up, wait for edition detection
scripts/smoke/smoke.sh wait      # poll WinRM (up to 4 h), then verify the guest
scripts/smoke/smoke.sh cmd 'ver' # session-0 command
scripts/smoke/smoke.sh ps '...'  # session-0 PowerShell
scripts/smoke/smoke.sh job ./job.cmd   # interactive-session job, waits for .done
scripts/smoke/smoke.sh launch ./job.cmd  # stage agent assets, fire a job, do not wait
scripts/smoke/smoke.sh push            # stage the OEM repair scripts into the share
scripts/smoke/smoke.sh config [PIN]    # write the controller config; PIN pins the guest certificate
scripts/smoke/smoke.sh validate        # config parse + MCP handshake, no guest traffic
scripts/smoke/smoke.sh mcp NAME SCEN   # run one scenario through the stdio controller
scripts/smoke/smoke.sh status
scripts/smoke/smoke.sh down      # stop the guest, keep the disk for a resume
scripts/smoke/smoke.sh teardown  # remove container, disk, ISO and image; keep evidence
```

`job` and `launch` sleep `SALLYPORT_SMOKE_JOB_GAP` seconds (default 15) after
writing `shared/jobs/current.txt` and before triggering `SallyportRunner`,
because the Windows SMB client can serve a cached `current.txt` (landmine 11).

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
scripts/smoke/smoke.sh job scripts/smoke/jobs/31-native-go-tests-386.cmd
scripts/smoke/smoke.sh mcp 05-corrected scripts/smoke/scenarios/05-agent-corrected.json
scripts/smoke/smoke.sh mcp 06-wire     scripts/smoke/scenarios/06-wire-probe.json
scripts/smoke/smoke.sh mcp 07-reconnect scripts/smoke/scenarios/07-reconnect.json
scripts/smoke/smoke.sh mcp 08-close    scripts/smoke/scenarios/08-close-join.json
scripts/smoke/smoke.sh mcp 09-cancel   scripts/smoke/scenarios/09-cancel.json
scripts/smoke/smoke.sh mcp 10-install  scripts/smoke/scenarios/10-install-task.json
scripts/smoke/smoke.sh job scripts/smoke/jobs/50-fixture-cleanup.cmd
scripts/smoke/smoke.sh teardown
```

`scenarios/04-large-file-read.json` drives the managed result path for the
8 MiB fixture. `rdp_file_read` must return an operation handle whose result
reference is published at transfer start; the `live_drain` step then waits for
`rdp_output_status` to declare the first stream and drains pages from
`streams[0].initial_cursor` while the operation is still running, retrying the
canonical `page_not_ready` fault on the same cursor and advancing `next_cursor`
on every returned page. The step records the operation and result state probed
before each page and fails when the early reference is empty or when no page was
read while the operation was still running. A pass requires the joined base64
pages to decode to the 8,388,608 guest bytes with the guest fixture SHA-256; the
scenario then asserts `rdp_output_status` reports `completed`/`verified` with
11,184,812 accepted bytes, recomputes the fixture digest on the host, reads the
guest's own `Get-FileHash`, and moves the whole file through
`rdp_file_download` with `local_path`, the redirected-drive direct copy that
transfers the whole file. The 04 run of run 4 returned a bounded inline preview
with no operation handle (landmine 12); the scenario fails at the drain step if
that happens again, so the paged path is either proven or recorded as absent.
Two configuration facts are required for the download and cost an hour if
missed:

- `rdp_file_download` must be listed in `[targets.win].tools`; otherwise the
  call is rejected before it reaches the guest.
- the agent must be allowed to write the staged copy, so
  `\\tsclient\mcp` must appear in `allowed_paths`. Without it the download fails
  in milliseconds with `{"code":"not_found"}`, which reads like a missing remote
  file but is the agent's path policy rejecting the transfer destination.

The same list must contain every tool a scenario calls: `rdp_shell`,
`rdp_output_read`, `rdp_output_status`, `rdp_operation_status` and
`rdp_operation_cancel` were added for scenarios 04 and 09, and a missing grant
fails at the call, not at the guest.

`scenarios/07-reconnect.json` reconnects with `force: true` while the session is
connected, waits five seconds, and then captures a snapshot
(`07-reconnect-reconnect-post-img*.png`). A desktop frame can only be captured
through a re-established session, so the image is the proof; the earlier pass
sent no `force` and the guest refused the reconnect
(`The RDP session … is connected; pass force to reconnect anyway`).

`scenarios/09-cancel.json` starts a bounded managed shell command
(`ping -n 30 127.0.0.1`), cancels the operation its reply names, and reads both
handles back: `rdp_operation_status` must report `cancelled` and
`rdp_output_status` the aborted result. `Shell` is a managed source
(`internal/rdp/operations.go:20-26`) and the reply is the
`{inline, task, operation}` triple, so the operation id and the result ref come
from `operation`. A fallback to the request-owned path leaves both handles empty
and fails the cancel step, which is the finding to record.

`scenarios/10-install-task.json` is guest-local and does not open an RDP
session: it runs `jobs/48-install-task.cmd` through the interactive runner,
which stages the product binary and a local agent config, runs
`sallyport install -binary … -config …`, reads the `WinRdpMCP` action back from
the task store (`schtasks /query /fo LIST /v` and
`Get-ScheduledTask`), starts the task, and probes `http://127.0.0.1:8090/health`
plus an MCP `initialize` POST on `/mcp`. The fixture cleanup job stops the task,
removes it and deletes the staging tree; a running task holds its staged binary
open, so the order matters. Job 50 also prints the labels the run-9 acceptance
row reads: `TASK ABSENT` (or `TASK PRESENT`) from the same `schtasks` query,
`NO_SALLYPORT_OR_WINRDP_PROCESS` (or `PROCESSES_PRESENT=<n>`) from
`Get-Process` over `sallyport`, `sallyport-windows-amd64` and `win-rdp-mcp`, and
`8090_CLOSED` (or `8090_OPEN`) from a `Get-NetTCPConnection` listener probe on
port 8090, with `cleanup_rc=0` as the last line.

`scenarios/05-agent-corrected.json` is the decisive experiment for the current
agent-bootstrap defect: while the controller holds an RDP session, a host step
launches the agent with the correct command shape
(`sallyport agent -transport rdpvc -build <16 hex> -config <path>`, see
`jobs/45-manual-agent.cmd` and `agent/`). The launch step removes any stale
`shared/agent/agent.err`, starts job 45 through `smoke.sh launch`, and polls
`shared/agent/agent.err` for `info.server_started` (up to 240 s, one check per
second; a timeout prints `AGENT_START_TIMEOUT` and the tails of the polled file
and the job's `.out` file and fails the step), then sleeps 3 s for the channel
attach before the next call.
If the controller accepts the late agent connection, the ordinary agent tools
start working in the same session; if it does not, the experiment shows that
correcting the launch string alone is insufficient. In this pass the controller
did accept the late connection, so the experiment is what made the rest of the
smoke possible.

`scenarios/06-wire-probe.json` repeats that experiment and adds the byte-exact
large transfer; `scenarios/07-reconnect.json` launches the agent the same way
before its first agent-backed call and again after the forced reconnect (its
five-second reconnect wait step is unchanged); `scenarios/08-close-join.json`
closes the controller and archives the agent's own stderr, which is where the
channel unblock and the process exit are visible (`evidence/08-agent.err`).
Scenarios 05, 06, 07 and 08 all poll `shared/agent/agent.err` for
`info.server_started` (up to 240 s, one check per second; a timeout prints
`AGENT_START_TIMEOUT` and the tails of the polled file and the job's `.out`
file and fails the step) before the next call instead of a fixed sleep.

The scenarios name absolute paths under the default runtime root, because that
is exactly what ran and the evidence quotes them. If `SALLYPORT_SMOKE_ROOT`
differs, edit the `local_path`/`cp` paths in the scenarios first; the harness
does not rewrite them.

Every `mcp` run writes `<name>.ledger.json` (each request, response and elapsed
time), `<name>.frames.log` (the raw JSON-RPC lines) and `<name>.stderr.log`.
Images are saved as PNG files next to the ledger; their semantic interpretation
is a separate Z.AI Vision MCP call, never a claim made by this client.

### Run 9: native re-verification

Run 9 re-checks the five post-campaign fixes on a fresh guest without touching
the product. The controller's verdicts and the exact command list live in
`docs/platforms.md`; these are the harness pieces it uses.

```sh
scripts/smoke/smoke.sh mcp 12-install-no-config scripts/smoke/scenarios/12-install-no-config.json
scripts/smoke/smoke.sh mcp 13-retire-bye        scripts/smoke/scenarios/13-retire-bye.json
scripts/smoke/smoke.sh job scripts/smoke/jobs/32-native-mcpserver.cmd
scripts/smoke/smoke.sh job scripts/smoke/jobs/50-fixture-cleanup.cmd
```

The campaign order is scenario 12, then 13, then scenario 10
(`10-install-task.json`), the other standard scenarios in their usual places,
then job 32, with the job 50 cleanup last. Two constraints force it:

- Scenario 12 needs an empty task store. `48-install-task.cmd` registers and
  runs the `WinRdpMCP` task and nothing removes it until
  `50-fixture-cleanup.cmd`; the refusal `sallyport install` without `-config`
  registers nothing, so a leftover task would be read as a product failure.
  The job prints the `WinRdpMCP` state before the call as well, so that case
  is visible in its own output. Run 12 before scenario 10, or only after a
  cleanup.
- Scenario 13's last job counts every `sallyport*` and `win-rdp-mcp*` process.
  Scenario 10's install starts the `WinRdpMCP` task, which is a running
  `C:\W14\sallyport.exe` (process name `sallyport`) that nothing stops until
  `50-fixture-cleanup.cmd`, so the count would include it. Run 13 before
  scenario 10 too, or only after a cleanup stopped the task.

The cleanup also deletes the whole `C:\W14` (toolchain, module cache, repo),
so placing it before job 32 would force the job to robocopy the module cache
again. That is why job 50 stays last.

`jobs/32-native-mcpserver.cmd` stages the toolchain, module cache and source
exactly as `jobs/30-native-go-tests.cmd` does, then runs three stages: the
`internal/mcpserver` suite, the controller retire tests
(`-run "TestStopRetires|TestStopBounds|TestStopWithout"`), and
`BenchmarkPreflightPayload` with `-benchmem -count=5`. Each stage prints its own
`stageN_rc=` line and a failure does not stop the next stage, so one run yields
all three verdicts; the job exits nonzero when any stage failed.

`jobs/49-install-no-config.cmd` stages the binary and a local agent config the
way `jobs/48-install-task.cmd` does, then runs
`sallyport install -binary <dest>` with no `-config`. The refusal must print on
stderr (folded into the job's own stdout with `2>&1`) and exit 2, and the task
store must stay empty. The job exits 0 only when the code is 2 and both the
`schtasks` and `Get-ScheduledTask` reads report the task absent.

`jobs/52-agent-retire.cmd` is the retire measurement for fix 1. It derives the
build id from the staged binary exactly as `jobs/45-manual-agent.cmd` does,
hashing the staged binary once and taking the first 16 hex digits of its
sha256, then runs the agent in the FOREGROUND of the job - no `Start-Process`,
no `start /b`, no redirection. The launcher path cannot report the agent's
exit status on this guest: `Start-Process -PassThru` hands back an object whose
`ExitCode` is null once the launching shell has exited, so `%ERRORLEVEL%` is
observable only when cmd itself waits. The runner's `> <id>.out 2> <id>.err` then carries
`agent_rc=<n>` and the agent's diagnostics. The control still fails in either
outcome when the `bye` is never delivered: a retire that never causes the agent
to exit leaves the job running until the harness timeout (`JOB_NOT_DONE`),
while an agent that exits after the controller closes the channel reports a
non-zero `agent_rc` and fails the `agent_rc=0` check (`AGENT_RC_NOT_ZERO`).
The failure signals live in the files that carry them, not in `controller.log`
(which holds only JSON lifecycle lines such as `info.server_started` and
`info.server_stopped`): `did not detach` is the controller's package `logf`
line (`[sallyport-rdp] …` on stderr, captured into `<name>.stderr.log`), and
`No process is on the other end of the pipe` is the agent-side error in the
agent/job `.err` (`13-retire-job.err`, `08-agent.err` or the job's `<id>.err`).
Neither may appear.

`scenarios/12-install-no-config.json` is guest-local and runs job 49 only.

`scenarios/13-retire-bye.json` connects, snapshots, launches job 52 through
`smoke.sh launch`, and polls `shared/jobs/<id>.err` for `info.server_started`
(up to 240 s, one check per second; the poll also ends as soon as the job's
`<id>.done` appears without the marker, so a failed launch fails fast instead
of waiting out the bound; a timeout or a done-without-marker prints
`AGENT_START_TIMEOUT` with the tails of `<id>.err` and `<id>.out` and fails the
step). The launch step takes the id from the `launched=<id>` line and
never reads `current.txt`, which can be stale. Once the agent logs
`info.server_started`, the step sleeps 3 s for the channel attach so the
controller can adopt the manually launched agent, makes one
`rdp_get_system_info` call, and closes the session. A host step then reads
the job id from `shared/jobs/current.txt`, waits at most 60 s for `<id>.done`,
copies `.out/.err/.rc` to `evidence/13-retire-job.*`, prints all three and fails
unless the stdout carries `agent_rc=0`. That check is the negative control: if
the retire never causes the agent to exit, the job is still running at the 60 s
wait and the step exits nonzero with `JOB_NOT_DONE`; if the agent exits after
the channel closes, it reports a non-zero `agent_rc` and the step fails its
`agent_rc=0` grep with `AGENT_RC_NOT_ZERO`. The scenario fails in either case,
so the control still holds. The final step runs
`jobs/53-retire-check.cmd`, which covers `win-rdp-mcp.exe`,
`sallyport-windows-amd64.exe` and `sallyport.exe` through `tasklist` and prints
`WINRDP_PROCESSES=<n>` from `Get-Process`, so the agent is shown gone and not
merely detached. That job always exits 0; the printed count is the verdict.

Expected waits:

- **First installation**: roughly 3 hours 15 minutes before WinRM answers
  (measured in the earlier R3 provisioning run on this host). Slow setup is not
  a failure; the poller runs for four hours by default.
- **Cold boot of an installed guest**: WinRM in about 2–3 minutes, longer if
  Windows Update runs.
- **Interactive job**: bounded by `SALLYPORT_SMOKE_JOB_TIMEOUT` (default
  1800 s).
- **Job launch gap**: `smoke.sh job` and `smoke.sh launch` sleep
  `SALLYPORT_SMOKE_JOB_GAP` seconds (default 15) after writing `current.txt`
  and before triggering `SallyportRunner`, to wait out the Windows SMB client's
  stale cache (landmine 11).

## Landmines

1. **`LOG=Y` is mandatory.** dockur injects the OEM `install.bat` hook into
   the answer file only when `LOG` is enabled (`answer.sh:enableLog`). Without
   it the guest installs without RDP, WinRM or the runner task.
2. **Never run `setup.ps1` through WinRM.** `Enable-PSRemoting`/WinRM work is
   safe at SetupComplete or first logon, but a `Restart-Service WinRM` executed
   inside a WinRM child kills its own process tree (R3 incident). The script
   never restarts WinRM and is retried by the dockur logon script until
   `C:\OEM\setup.done` exists.
3. **`/tmp` is not used — including by the product.** The controller stages
   the agent binary into `os.TempDir()`. On this host `/tmp` is a quota-limited
   tmpfs that already holds other sessions' scratch data; the staging write
   failed with `disk quota exceeded` and the agent-bootstrap path reported
   `agent start failed … disk quota exceeded` instead of the real product defect.
   `cmd_mcp` therefore exports `TMPDIR=$ROOT/tmp` for the controller process.
   Every other artifact stays under the runtime root.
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
   logon script retries it — but only once per logon, and the retry runs hidden.
   On this run the first `setup.ps1` died on `Add-Content` against
   `C:\OEM\setup.log` (`being used by another process`) because a second writer
   held the file; `install.log` was held the same way and `setup.done` never
   appeared, leaving WinRM/RDP disabled. The repair path is
   `scripts/smoke/oem/fix-setup.ps1`, staged with `smoke.sh push` and started
   from the desktop with Win+R → `\\host.lan\Data\fix-setup.cmd`; approve the
   SmartScreen prompt with `Alt+R`. It logs each step to
   `\\host.lan\Data\fix-setup.log` and writes `setup.done` only after the WinRM
   listener, the firewall rules and the interactive task all verify. A guest
   repaired this way never has `C:\OEM\setup.log`; `ctl.py verify-guest` prints
   `setup.log absent (repair path)` for it instead of failing, so `smoke.sh wait`
   exits 0 once WinRM answers and the script finishes. `C:\OEM\setup.done` is
   the authoritative completion marker in both the normal and repair paths.
10. **A locked console does not block the runner.** After an RDP
    connect/disconnect cycle the physical console falls to the lock screen in a
    new session while the user's session shows `Disc`; the interactive task still
    runs there (`user=…` and the `query session` block in `.meta` prove it).
    WinRM is unaffected; only the Win+R/sendkey channel needs an unlocked
    desktop.
11. **One runner slot.** `SallyportRunner` uses `MultipleInstances=IgnoreNew`;
    `schtasks /run` while a previous job is still running is silently ignored.
    `smoke.sh job` waits for `.done`, and `smoke.sh launch` is for jobs that stay
    alive (the manual agent), so never fire either while a `.done` is missing.
    Both also sleep `SALLYPORT_SMOKE_JOB_GAP` seconds (default 15) after writing
    `current.txt` and before triggering the task: the Windows SMB client can
    serve a cached `current.txt` for a second or two after the previous job's
    `.done` and rerun the old job instead of the new one.
12. **`rdp_file_read` took the inline preview path in the recorded pass.** The
    reply carried a 32 KiB text block and no operation handle, so there was
    nothing to page. `managedCandidate` (`internal/rdp/operations.go:400-414`)
    selects the managed path and `invokeManaged`
    (`internal/rdp/operations.go:417-431`) falls back to the request-owned path
    when the v1 wire association is absent; the controller logged no reason.
    Treat that as observed behaviour, not a diagnosis.
    `scenarios/04-large-file-read.json` now asserts the managed handle and pages
    it, so a repeat of the fallback is recorded as a failure instead of a quiet
    preview. Until that scenario passes, read large fixtures with
    `rdp_file_download` + `local_path` and do not describe that as a paged read
    in a report.
13. **The guest can power itself off between runs.** dockur logs
    `Shutdown completed!` and the container exits 0 about four minutes after
    the last scenario (observed twice). A later scenario then fails instantly
    with `{"code":"outcome_unknown"}` because nothing listens on 3389. Check
    `docker ps` before blaming the controller, and resume with
    `docker start sallyport-w14-windows` — the installed disk is intact.
14. **Staged Go module caches are read-only.** `chmod -R u+w` before deleting
    any `gomod`/`gates` tree; otherwise `rm -rf` reports `Permission denied` for
    every file inside 0555 directories. `smoke.sh teardown` now does this and
    no longer aborts its own proof recording.
15. **NAT setup can fall back to user-mode networking.** On this host kernel
    dockur's iptables NAT setup fails (`iptables v1.8.11 RULE_APPEND failed`,
    `Extension comment revision 0 not supported`) and QEMU falls back to
    user-mode passt networking (`Mode: User (passt)`). In that mode dockur
    forwards only the Windows defaults `3389/tcp` and `3389/udp`, so WinRM
    `5985` is not reachable unless the container env `USER_PORTS` includes it;
    the container log carries dockur's `USER_PORTS` notice in that case.
    `compose.yaml` sets `USER_PORTS: "5985"` (dockur appends `/tcp` to a bare
    port). NAT mode does not read `USER_PORTS`.

## Security posture

Every published port binds `127.0.0.1`. WinRM uses HTTP basic auth with
`AllowUnencrypted=true` and a 32-character random password, which is acceptable
only because the port is loopback-only; it is never published beyond that.
Credentials live in `credentials.env` with mode 600 and are never printed,
copied into evidence, or committed. The Samba share is the only guest-writable
path, and it only carries job files and captured output.
