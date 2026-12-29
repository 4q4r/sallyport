# Platform matrix and execution evidence

This document records the G7 platform scope for Sallyport and separates three
different facts that are easy to conflate:

1. a target **compiles**;
2. its test binaries **compile**;
3. the produced code **executes** on that operating system and architecture.

A cross-build is not execution evidence. Every cell below carries an explicit
status. Anything not executed is recorded as unexecuted with the reason, never
as a pass.

## Host and toolchain

| Fact | Value | Evidence |
| :-- | :-- | :-- |
| Host kernel and architecture | `Linux 7.3.8-zen1-1-zen`, `x86_64` | `uname -s -m -r` |
| Go toolchain used by the gates | `go1.27.5-X:nodwarf5 linux/amd64`, resolved as `/usr/bin/go` | `command -v go`; `go version`; `scripts/gates/lib.sh:25` fixes `GOTOOLCHAIN=local` |
| Declared module requirements | `go 1.27`, `toolchain go1.27.4` | `go.mod:3-5` |
| CGO | disabled for every build in the matrix | `scripts/gates/crossplatform.sh:11` |
| Build flags | `-trimpath` | `scripts/gates/crossplatform.sh:40-42` |
| Emulation/foreign-runtime tooling | `qemu-aarch64`, `qemu-aarch64-static`, `qemu-arm`, `qemu-arm-static`, `qemu-i386`, `wine`, `wine64` are all absent from the host | `command -v` for each name |

The gate builds the product command `./cmd/sallyport` for the eight G7 targets,
then compiles test binaries for Windows amd64/386/arm64 and the native host
(`scripts/gates/crossplatform.sh:47-76`). It finally attempts the linux/386
frame test (`crossplatform.sh:78-94`). The host itself has no macOS, Windows,
arm64 or arm runner and no emulator, so those executions are unavailable rather
than skipped for convenience. Windows amd64 and 386 execution evidence comes
from a disposable native Windows guest driven by `scripts/smoke/` (see
[Native Windows execution](#native-windows-execution-w14-smoke)); it does not
extend to Windows arm64.

## Target matrix

The exact build commands are the two branches of `build()` in
`scripts/gates/crossplatform.sh:39-43`:

```sh
GOOS=<os> GOARCH=<arch> go build -trimpath -o <artifact> ./cmd/sallyport
GOOS=<os> GOARCH=<arch> GOARM=<arm> go build -trimpath -o <artifact> ./cmd/sallyport
```

| Target (`GOOS`/`GOARCH`/`GOARM`) | Product build | Compiled test binaries | Execution evidence | Status |
| :-- | :-- | :-- | :-- | :-- |
| `linux/amd64` | PASS | 29 native test binaries | Product `health` exit 0 and `--help` exit 0; compiled `rdp.test` focused frame test PASS | **EXECUTED NATIVELY** |
| `linux/arm64` | PASS | not compiled | No arm64 runner and no `qemu-aarch64` on the host | **COMPILED ONLY** (execution unavailable) |
| `linux/arm` (`GOARM=7`) | PASS | not compiled | No arm runner and no `qemu-arm` on the host | **COMPILED ONLY** (execution unavailable) |
| `darwin/amd64` | PASS | not compiled | No macOS runner on this host | **COMPILED ONLY** (execution unavailable) |
| `darwin/arm64` | PASS | not compiled | No macOS runner on this host | **COMPILED ONLY** (execution unavailable) |
| `windows/amd64` | PASS | 29 Windows test binaries | Native Windows 11 24H2/QEMU guest: `go test ./internal/rdp -run Frame` PASS, product `health`/`--help` exit 0 | **EXECUTED NATIVELY** |
| `windows/arm64` | PASS | 29 Windows test binaries | No Windows arm64 runner or emulator | **COMPILED ONLY** (native execution not attempted) |
| `windows/386` | PASS; retained target | 29 Windows test binaries | Native Windows 11 24H2 guest under WoW64: `GOARCH=386 go test ./internal/rdp -run Frame` PASS, 386 product `health`/`--help` exit 0, prebuilt 386 frame tests PASS | **EXECUTED NATIVELY** |
| `linux/386` (test-only, not a product target) | not built | 386 test binary produced by `go test` | `GOARCH=386 go test -run '^TestFrameLengthPortable32$' ./internal/rdp` PASS | **EXECUTED NATIVELY** (32-bit x86 process on the x86-64 kernel; not emulated) |

Status vocabulary used by this document:

- **EXECUTED NATIVELY** — the produced artifact or test binary ran on the
  matching operating system and architecture.
- **EMULATED** — the binary ran through a named emulator; this is never native
  evidence for the target platform. No emulator is installed on this host.
- **COMPILED ONLY** — the build succeeded, but the binary was not executed on
  its target platform.
- **NOT ATTEMPTED** — the build or the execution was deliberately not
  performed, with the reason stated.

Summary counts:

- Product targets: 8 total. **3 executed natively** (`linux/amd64`,
  `windows/amd64`, `windows/386`), **5 compiled only**.
- Native Windows product targets: 3 total (`windows/amd64`, `windows/arm64`,
  `windows/386`). **2 executed** — amd64 natively, 386 under WoW64 — and
  **1 compiled only** (`windows/arm64`).
- Test-only target: `linux/386` **executed natively** through the focused frame
  test. No `linux/386` product binary is claimed.
- Test-binary compilation: 4 sets of 29 = **116 test binaries** built
  (`tests-native`, `tests-windows-amd64`, `tests-windows-386`,
  `tests-windows-arm64`). The amd64 and 386 Windows sets were executed; the
  arm64 set was not.

## Windows/386 retention

Windows/386 is a required product target, not a legacy leftover to drop when a
build is inconvenient:

- G7 names `windows/amd64+arm64+386` explicitly
  (`docs/plans/full-implementation-plan.md:399`, outside this repository).
- The campaign records the missing native Windows/386 runner as a narrow
  external-input gap whose only consequence is missing native runtime evidence
  (`docs/plans/full-implementation-plan.md:422`).
- The repository contract requires Windows amd64 and 386 compilation, including
  test binaries (`AGENTS.md:40`).
- The platform gate builds `windows/386` and compiles its test binaries
  (`scripts/gates/crossplatform.sh:54,60,72`).

The 386 build passed in this pass (`windows-386/sallyport.exe`, SHA-256
`9a89fc7824e2a2e075ef1bd161a8e53390e425989fc97b92f4761dd896ec1241`).
In the W14 smoke the 386 frame tests and the 386 product binary executed
natively under WoW64 (see
[Native Windows execution](#native-windows-execution-w14-smoke)), so the narrow
external-input gap recorded for this target is closed for execution evidence. A
failed or unavailable 386 execution is still reported as unexecuted; the target
is never removed to make the matrix look green.

## Linux/386 frame path

The only deliberate 32-bit execution check is:

```sh
GOARCH=386 go test -count=1 -run '^TestFrameLengthPortable32$' ./internal/rdp
```

(`scripts/gates/crossplatform.sh:82`.)

What it exercises:

- `TestFrameLengthPortable32` feeds hostile declared lengths
  `0x7fffffff`, `0x80000000`, `0xffffffff`, plus `maxWireBody+1` and exactly
  `maxWireBody`, into the RDPVC wire decoder
  (`internal/rdp/rdpvc_test.go:213-244`).
- The decoder reads the declared length as `uint32`, widens it to `uint64`, and
  compares it with the 64 MiB `maxWireBody` limit before converting to `int` or
  allocating the body (`internal/rdp/wire.go:22,457-478`). The hostile signed
  values therefore cannot become negative and slip under a naive cap.

Result in this pass: the gate logged `linux/386 frame test PASS`; the retained
log records `ok github.com/4q4r/sallyport/internal/rdp` (timing field omitted
because this host is under external load and no duration is interpreted).

The same focused test was also executed from the compiled native
`tests-native/rdp.test` binary and passed. What this does not prove: native
32-bit Windows runtime behavior, Windows API calls, the WTS channel, or any RDP
interoperability. It proves the portable frame-length comparison on 32-bit Go
targets.

## Binary → commit mapping

Two full gate runs produced artifacts and both are recorded here. The evidence
run is the one the rest of this document cites; the confirming run re-executed
the same gate at the documentation commit after the update was pushed.

### Evidence run at `9cf3c2ff5d03ac08cc5f8f9d7c9651d724e9274b`

All eight product artifacts report the same VCS identity:

```text
vcs.revision=9cf3c2ff5d03ac08cc5f8f9d7c9651d724e9274b
vcs.time=2026-12-14T01:47:35Z
vcs.modified=false
-trimpath=true
```

| Artifact | Target settings | SHA-256 |
| :-- | :-- | :-- |
| `linux-amd64/sallyport` | `GOOS=linux GOARCH=amd64` | `c4d9f85c88385ef3449170cef6874bacff8fc36cf7cfac02095c621246eb538b` |
| `linux-arm64/sallyport` | `GOOS=linux GOARCH=arm64` | `1814737741e1c5feb3072c6d5ec609cafad3b6f180fed0f59cff29e31f4c0a5a` |
| `linux-arm-v7/sallyport` | `GOOS=linux GOARCH=arm GOARM=7` | `b190f2a15c3bea1de5c94740c572a59638f5a1c06e097cc76b36762d9af6da29` |
| `darwin-amd64/sallyport` | `GOOS=darwin GOARCH=amd64` | `d98ab005789842a138ee9ce2278f9fcfed168e340dea4a45e93178405bb84c62` |
| `darwin-arm64/sallyport` | `GOOS=darwin GOARCH=arm64` | `90d1efeefa5919c2fc4a70c45ee74d6a44aafec8499331b4149b43fb431df2e4` |
| `windows-amd64/sallyport.exe` | `GOOS=windows GOARCH=amd64` | `fe689c15d805894615beebdd469618e28ea8cb997959d2bca2bffd3cca18e537` |
| `windows-arm64/sallyport.exe` | `GOOS=windows GOARCH=arm64` | `a3b35fe18fbdaa79efeb36f74982ba113bd4dc4c1e8a6535f1215b447cfdcb32` |
| `windows-386/sallyport.exe` | `GOOS=windows GOARCH=386` | `9a89fc7824e2a2e075ef1bd161a8e53390e425989fc97b92f4761dd896ec1241` |

Build metadata sample (`go version -m linux-amd64/sallyport`):

```text
linux-amd64/sallyport: go1.27.5-X:nodwarf5
	path	github.com/4q4r/sallyport/cmd/sallyport
	mod	github.com/4q4r/sallyport	v0.0.0-20261214014735-9cf3c2ff5d03
```

The pseudo-version is derived from the commit timestamp and is not a release
tag; no release exists. All eight binaries contain the full dependency module
list with their `h1:` hashes; the per-artifact hashes above are also retained in
the gate's `SHA256SUMS`.

### Confirming run at `dbe1a3a5ef46751346f67edcda78373e1e458305`

After the platform update was pushed, both allowed gate stages were re-run at
the documentation commit. All eight artifacts report `vcs.revision` of that
commit, `vcs.modified=false` and `-trimpath=true`:

```text
vcs.revision=dbe1a3a5ef46751346f67edcda78373e1e458305
vcs.time=2026-12-14T02:02:33Z
vcs.modified=false
-trimpath=true
```

| Artifact | Target settings | SHA-256 |
| :-- | :-- | :-- |
| `linux-amd64/sallyport` | `GOOS=linux GOARCH=amd64` | `f5bee3859c9ca6d53af18812aa8121972ca81499f83eafa447efbb3ca1ff9f57` |
| `linux-arm64/sallyport` | `GOOS=linux GOARCH=arm64` | `5d8c139e3537fdcbf639fc7710a604e86069aa85b506cffa18af32e5ec2816de` |
| `linux-arm-v7/sallyport` | `GOOS=linux GOARCH=arm GOARM=7` | `bcd1f7a78fb5a282fddfbaebb335a0b0d45fd802b2547e11258fa0688556e565` |
| `darwin-amd64/sallyport` | `GOOS=darwin GOARCH=amd64` | `5c52f8cb3cc976e1ffe38bdde0fbddc7839e3528b4a5323394186cd1a7cc8d0a` |
| `darwin-arm64/sallyport` | `GOOS=darwin GOARCH=arm64` | `36f8c8f810aeb97f40165a363ade619d3e4c1984c44d82f47911c1457f62c02d` |
| `windows-amd64/sallyport.exe` | `GOOS=windows GOARCH=amd64` | `b59b724938cca96e3fb394ed040372ce5d21fb8897de11cb8220aa116bc4331e` |
| `windows-arm64/sallyport.exe` | `GOOS=windows GOARCH=arm64` | `e4f27e39b50c44112454b156dea4b4bc7941e26dda03bd4c530caa368e306c70` |
| `windows-386/sallyport.exe` | `GOOS=windows GOARCH=386` | `f40886f497e97e16fdf14106c16bfb1e5c4fc589c512ebf2034516e6e2f94032` |

Build metadata sample (`go version -m linux-amd64/sallyport`):

```text
linux-amd64/sallyport: go1.27.5-X:nodwarf5
	path	github.com/4q4r/sallyport/cmd/sallyport
	mod	github.com/4q4r/sallyport	v0.0.0-20261214020233-dbe1a3a5ef46
```

The commit delta between the two runs is exactly `docs/platforms.md`,
`docs/provenance/README.md` and `provenance.json` (`git diff --stat 9cf3c2f
dbe1a3a`): no Go source, build script or dependency changed. Each artifact's
bytes therefore differ only through the embedded VCS stamp, which is why the
two hash columns differ. Each gate run replaces the artifacts in the gate
cache; the tables above name the commit each set was built from, so a later
run invalidates neither record.

## Native Windows execution (W14 smoke)

A bounded, non-destructive smoke ran on a disposable Windows 11 Enterprise
Evaluation 24H2 guest whose ports were published on loopback only. Recorded by
the in-guest profile job (`evidence/jobs/sallyport-20261214T050645Z-1708755.out`):
`Microsoft Windows 11 Enterprise Evaluation`, `10.0.26100.1742`, `64-bit`,
QEMU `Standard PC (Q35 + ICH9, 2009)`, `TotalPhysicalMemory 3216273408`,
`NumberOfLogicalProcessors 2`. The guest was created from the public
evaluation ISO (5,387,960,320 bytes, SHA-256
`755a90d43e826a74b9e1932a34788b898e028272439b777e5593dee8d53622ae`, recorded in
`evidence/iso-sha256.txt`), driven through the reproducible harness in
`scripts/smoke/`, and destroyed after the first run. Runs 2–4 used a second
guest on the same ISO/image pairing; it was kept intact for the fix retest and
destroyed in the controller teardown recorded below (section "Element 11 —
teardown and disk-return, measured by the controller").

Recorded before any other check, in this order:

1. **Edition/build/architecture** — `GetSystemInfo` returned
   `Microsoft Windows 11 Enterprise Evaluation 24H2 (x86_64)` with build
   `10.0.26100.1742`; the desktop watermark in the captured frame reads
   `Build 26100.ge_release.240331-1435`.
2. **Certificate policy** — an unpinned connect failed with
   `the TLS certificate of RDP server 127.0.0.1 (SHA-256 861ecf87…) is not trusted`
   (`evidence/01-cert.stderr.log`); pinning `[targets.win.trust]
   certificate_sha256` made the same target connect. The failure hint
   recommends the legacy `tls_cert_sha256` key, which the current parser
   rejects — a cosmetic defect, recorded, not fixed here.
3. **Read-only snapshot** — `rdp_snapshot` returned a 1280×800 frame
   (`evidence/02-desktop-desktop-img1.jpg`); the Z.AI Vision MCP
   `analyze_image` call confirmed the same Windows 11 desktop and watermark.
   No input was sent to the guest during this step.

### Native frame tests (item 1)

Both Windows product architectures executed the focused frame tests inside the
guest from a staged source tree with `GOPROXY=off`, `GOTOOLCHAIN=local` and CGO
disabled (the recorded `go env` line shows `CGO_ENABLED 0`):

```sh
# windows/amd64, go1.27.5 windows/amd64
go test ./internal/rdp -run Frame -count=1 -v
# windows/386 under WoW64
set GOARCH=386 && go test ./internal/rdp -run Frame -count=1 -v
```

Both runs passed every `Frame` test plus the fuzz seeds
(`ok …/internal/rdp 1.262s` for amd64, job
`sallyport-20261214T051340Z-1719851`; `ok …/internal/rdp 1.657s` for 386,
job `sallyport-20261214T051803Z-1723685`). The same jobs also executed the
prebuilt `rdp-386.test.exe` and the 386 product binary (`health` and `--help`
exit 0). Artifact hashes: `sallyport-windows-amd64.exe`
`9432a35cbe7ab81d07a735b32b9a72a94d2419ed61cf1eeea3b56b5e9e332ea4`,
`sallyport-windows-386.exe`
`bf75008d7c32dda35d240e8f4a52c28b292a5d9616e4d9e7790fe33b429fe3d2`.
`-run Frame` also matches `TestPaintComposesBitmapsIntoTheFramebuffer` and
`FuzzWireFrameLength` by substring; all of them passed.

### Agent bootstrap defect (product defect, fixed in `b258fd5`)

At the observed commit the controller launched the in-session agent with
`launchCommand()` (`internal/rdp/controller_agent.go:507`) as:

```text
cmd /c \\tsclient\mcp\win-rdp-mcp.exe --transport rdpvc --build <16 hex>
```

That string omitted both the `agent` subcommand and `-config`. Run natively
against the byte-identical binary, it exits 2 with
`sallyport: unknown command "--transport"`; adding the subcommand alone exits 2
with `sallyport agent: an explicit -config path is required`
(`evidence/10-local-cli-grammar-probe.log`). The correct shape, confirmed by
`agent --help` and by a live connection, is:

```text
sallyport agent -transport rdpvc -build <16 hex> -config <path>
```

Consequence: on a stock Windows target the agent never connected, so every
agent-backed tool failed with `{"code":"outcome_unknown"}` while desktop tools
still worked. The controller's stderr named the failed launch
(`evidence/03-agent.stderr.log`), which is how the defect was isolated.

**Resolved by `b258fd5` (PR #40, "stage a minimal agent config and launch the
RDPVC agent with the required grammar").** The launch now stages a comment-only
agent configuration in the private session workdir (mode 0600, accepted by the
real `config.Load`) and starts
`cmd /c \\tsclient\mcp\win-rdp-mcp.exe agent -transport rdpvc -build <id> -config \\tsclient\mcp\agent.toml`;
the staging, ordering and command grammar are pinned by
`TestLaunchStagesAgentBinaryAndConfig` and
`TestStageAgentForLaunchReturnsTheLaunchCommand`, each with mutation evidence.

Run 4 re-ran the stock path unchanged (`r4-03-bootstrap`, rc 0, 5/5 steps ok).
The controller stderr records the automatic launch verbatim:

```text
launching the agent in the session: cmd /c \\tsclient\mcp\win-rdp-mcp.exe agent -transport rdpvc -build a9f0a704b3e2f392 -config \\tsclient\mcp\agent.toml
```

(`evidence/r4-03-bootstrap.stderr.log:22`.) `GetSystemInfo` returned
`Microsoft Windows 11 Enterprise Evaluation 24H2 (x86_64)` with uptime 4h7m,
and the task binding carried `agent_generation a9f0a704b3e2f392`. No manual
launch step was present in the scenario; the `45-manual-agent` host step was
removed from scenarios 04 and 09 and scenario 03 is new.

### Manual corrected launch (run 1, pre-fix workaround)

With the agent started from the interactive session using the correct command,
all of the following ran against the native guest. That manual launch was the
pre-fix workaround; run 4 repeats the same checks through the stock automatic
bootstrap (`r4-03-bootstrap`).

- `GetSystemInfo` — `Microsoft Windows 11 Enterprise Evaluation 24H2 (x86_64)`.
- `FileList` of `C:\W14` — exact directory listing.
- small `FileRead` — `small.txt`, 34 bytes, SHA-256
  `f95633e74f1697a0e92d32cab2cb3c697eca43b34be068b32694134ebe3651a6`,
  identical to the fixture hash.
- large fixture — `large.bin`, 8,388,608 bytes, transferred in full through
  `rdp_file_download` with `local_path` (redirected-drive direct copy) and
  hashed on the controller:
  `7d212b9c884f5c77896de960ae17cc341cda43b14d6a971f34ca29ebd4badf7f`,
  identical to the guest fixture.
- **paged result path not exercised** — every `rdp_file_read` on the 8 MiB file
  returned the bounded inline preview (33,354 bytes of reply JSON, 32,768
  payload bytes, `task.operation_id` empty and no `operation` key) instead of a
  managed result handle. The controller logged no reason for the fallback. This
  is recorded as observed behaviour, not as a diagnosed defect: the transfer was
  proven byte-exact, the paged `rdp_output_read` variant was not. The managed
  path had not engaged at that commit; run 4 drives it directly (see below).

The fixture was then deleted and `C:\W14` removed; the cleanup job verified
`small.txt ABSENT`, `large.bin ABSENT`, `W14 ABSENT`, `cleanup_rc=0`
(job `sallyport-20261214T053534Z-1744339`). The disk was destroyed with the
guest, so no fixture can survive this run.

### Native WTS channel, close/unblock/join (item 3)

The agent process executed `RunAgentChannel` on Windows
(`internal/app/app.go:514`), opened the native WTS virtual channel and served
the calls above. When the controller closed the connection, the agent's
blocking channel read unblocked with
`reading from the controller: reading the virtual channel: No process is on the
other end of the pipe.`, then ran its private-filesystem cleanup and exited. The
cleanup reported two files still held open by another process; the roots were
removed with the guest, so the residual handles did not survive. The start/exit
pair and PID are recorded in `evidence/08-agent.err` and
`evidence/08-agent.pid`.

In this first pass neither bounded cancellation nor a forced in-session
reconnect was exercised: `rdp_reconnect_session` reports the session is
connected and refuses without `force` (`evidence/07-reconnect.ledger.json`),
and no long-running managed operation was available to cancel once the paged
path had fallen back. Both were proven later: the forced reconnect in RUN2
(element 6, `evidence/jobs/r3-07-reconnect.ledger.json`) and bounded
cancellation in run 4 (element 7, `r4-09-cancel`).

### Second authorized run (RUN2) on the preserved guest

The same guest was restarted on its existing disk to drop stale WinRM sockets;
the `up` memory gate reported `MemAvailable 5,227,608 kB`. The pinned
certificate and the corrected manual agent launch were reused. Executed
natively:

- **Certificate policy** — the unpinned connect refused with the guest digest
  `3715cbd9…`, then the pinned connect succeeded and `rdp_snapshot` returned a
  1280×800 frame; the Z.AI Vision MCP `analyze_image` call confirmed
  `Windows 11 Enterprise Evaluation` and build `26100.ge_release`
  (`evidence/r3-02-desktop-desktop-img1.jpg`).
- **Annotated snapshot without an agent** — the annotated call reported exactly
  `{"code":"connection_lost","message":"connection lost"}`, the provably
  undelivered declaration added by `ebae56f`; no native-vision substitute was
  used for the frame interpretation.
- **Agent-backed tools** — after the corrected manual launch,
  `GetSystemInfo`, `FileList` and small `FileRead` returned live guest data;
  the task binding carried `agent_generation 9d3f2d45f7477b1a`
  (`evidence/r3-05-corrected.ledger.json`). Scenario `03-agent-defect` keeps the
  stock-launch defect on record (`evidence/r3-03-agent-defect.ledger.json`).
- **Forced reconnect** — `rdp_reconnect_session` with `force: true` returned
  `Reconnected the RDP session to 127.0.0.1:3389`; the frame captured after the
  reconnect was interpreted through the Z.AI Vision MCP stdio path (the
  in-process client hits the Node-fetch proxy landmine) and shows a normal
  interactive desktop with no reconnect, lock or login dialog
  (`evidence/jobs/r3-07-reconnect.ledger.json`,
  `evidence/jobs/r3-07-reconnect.vision.json`).
- **Close/join** — `rdp_close` returned `state: "closed"`; eight seconds later
  the agent logged `info.server_stopped` and unblocked with `No process is on
  the other end of the pipe`, then exited (element 8,
  `evidence/r3-08-close.ledger.json`, `r3-08-close.agent.err`).
- **Whole-file download** — `rdp_file_download` with `local_path` stayed on the
  direct redirected-drive path: 8,388,608 bytes, SHA-256
  `7d212b9c884f5c77896de960ae17cc341cda43b14d6a971f34ca29ebd4badf7f`,
  byte-identical to the guest fixture (`evidence/r3-06-wire.ledger.json`,
  `evidence/large-download.bin`).
- **Stock install task** — `sallyport install -binary … -config …` registered
  `WinRdpMCP` with `Task To Run: C:\W14\sallyport.exe agent
  -transport streamable-http -config C:\W14\agent.toml`; starting the task
  answered `/health` with `{"status":"ok"}` and `/mcp` `initialize` with
  `serverInfo: sallyport` (element 9,
  `evidence/jobs/diag-install-task-fixed.out`). The standalone HTTP agent
  requires explicit `server.http.allowed_hosts` and `allowed_origins`; the
  harness agent config now carries the loopback values.

Teardown is deliberately paused at the owner's instruction so this same guest
can retest the managed-path fix; no destruction is claimed for RUN2.

### Managed result path: wire-probe and early-reference defects fixed

For most of the campaign the managed path never engaged. Instrumenting the
swallowed branch with a temporary local build (product source reverted
afterwards) produced the exact error:

```text
diag: managed fallback (rdp_file_read): rdpvc: status frame carries a
forbidden "controller_generation" field
```

Root cause: `agentConn.probeWire` sent the `wireStatus` probe with
`ControllerGeneration` set (`internal/rdp/controller_agent.go:342-348`), but
`wireSpecs[wireStatus]` allows no `controller_generation` field
(`internal/rdp/wire.go:187`). `wireMessage.validate()` rejected the frame
before it was written; `ensureWire` failed and `invokeManaged` silently fell
back to the legacy request-owned path (`internal/rdp/operations.go:442`). The
fallback deliberately logged nothing.

**Resolved by `035ed11` (PR #39).** The probe no longer sends the field;
`wireConfigure` still carries the generation. Regression test
`TestWireProbeHandshakeDrivesTheManagedPath` drives the real
`agentConn.ensureWire` over `net.Pipe` against the real `serveWire` and fails
before the fix with the exact error above. Run 4 confirms the path engages
natively: `rdp_file_read` now answers `{"operation": OperationInfo}` and the
paged stream is read through `rdp_output_status` → `rdp_output_read`.

#### Positive control: a 5 MiB result pages end to end

A 5 MiB slice of the large fixture (`C:\W14\large5.bin`, 5,242,880 bytes,
SHA-256 `2e7cab6314e9614b6f2da12630661c3038e5592025f6534ba5823c3b340a1cb6`)
was read through the managed path (`r4-04b-managed`, rc 0). The wait observed
`completed` at 5.002 s; `rdp_output_status` reported `state: completed`,
`integrity: verified` and 6,990,508 accepted bytes (the base64 stream), and
107 `rdp_output_read` pages of 65,536 bytes (43,692 on the last page)
reassembled to a decoded SHA-256 that matches the guest fixture. The paging
path itself works inside the quota. Run 5 re-ran the control on the merged tip
(`r5-04b-managed`, rc 0): the wait observed `completed` at 1.002 s, 107 pages
of 65,536 bytes decoded to 5,242,880 bytes with the same SHA-256
`2e7cab63…1cb6`.

#### The 8 MiB result does not: quota deadlock

`r4-04-large` (scenario `04-large-file-read`) starts the managed read of
`C:\W14\large.bin` and stops at the wait step: `rdp_operation_status` returned
`running` on 36 consecutive polls with an empty `result.ref`, then `failed`
with fault `{"code":"deadline_exceeded","message":"deadline exceeded"}` at
180.066 s. That wait is the exact element-5 failing step:
`operation state 'failed', expected 'completed'`. `r4-probe2-large` shows the
same shape with 35 running polls and a stalled output directory of 128 files /
8,355,840 bytes.

Root cause: the default `output.max_unread_bytes_per_result` is 8,388,608
(`internal/config/schema.go:268`; `config/sallyport.toml` sets no override),
while the base64 encoding of an 8 MiB result is 11,184,812 bytes. Once the
unread quota is exhausted, `(*Writer).Write` blocks waiting for a page ACK.
The SIGQUIT dump (`r4-diag-stall.stderr.log:633-639`) shows the controller
blocked in `output.(*Writer).Write` (`internal/output/writer.go:235`) under
`invokeManaged.func3` (`internal/rdp/operations.go:551`), not in the
transport. Before `ec7deb96` the result ref was published only at terminal
state (`finishOperation`, `internal/rdp/operations.go:261-273`), so the page
ACK could not be produced before the operation ended, and the 180 s deadline
fired first. The deadlock was structural for any result whose base64 form
exceeds the per-result quota; it was recorded here, not configured away — no
config override was added and no `internal/` change was part of that evidence
pass.

#### Resolved by `ec7deb96` (PR #41): the early result reference

The prepared result metadata is recorded on the operation right after the
output is published, so the `rdp_file_read` reply and `rdp_operation_status`
expose a usable `result.ref` while production continues; the terminal pass
still owns the final state and integrity, and the early record is skipped once
the operation is terminal. Run 5 drains the 8 MiB result through that early
reference while the operation is still running (`r5-04`, rc 0):

- the reply carried `operation.state: pending`,
  `operation.result.state: receiving` and ref
  `77c49fe6ed35bff4c0e72e0231efe2c2`;
- `rdp_output_status` declared the first stream at 540,672 accepted bytes; the
  first page was read while `rdp_operation_status` still reported
  `running`/`receiving`, and 94 of the 171 pages were read in that state;
- every returned page advanced `next_cursor`; no `page_not_ready` retry was
  needed at 65,536-byte pages. The retry branch is covered by the merged
  harness (`internal/rdp/earlyresult_test.go` drives a quota below the streamed
  payload and drains through the early reference), not by this guest run;
- the joined 11,184,812 base64 bytes decoded to 8,388,608 bytes with SHA-256
  `7d212b9c884f5c77896de960ae17cc341cda43b14d6a971f34ca29ebd4badf7f`, equal to
  the guest `Get-FileHash` and to the host-computed fixture digest;
- the final `rdp_output_status` reported `state: completed`,
  `integrity: verified` and 11,184,812 accepted bytes; the last page carried
  `eof: true`, `integrity: verified`, 43,692 bytes; 171 pages drained in
  1.626 s, well inside the 180 s run deadline;
- the same scenario then moved the whole file through `rdp_file_download`
  (`r5-large-download.bin`, 8,388,608 bytes, identical SHA-256).

### Still unproven after run 5

- Windows arm64 native execution (compiled only).
- Windows Server 26100 / issue 27 compatibility — a Windows 10/11 result does
  not close that risk (`docs/plans/full-implementation-plan.md:424`).
- DACL/ACL refusal branches, reparse-point rejection and the `ReplaceFileW`
  failure policy. The private roots were created and cleaned on Windows, but the
  rejection branches
  (`internal/credential/credential_platform_windows.go:60-119`,
  `internal/diagnostics/diagnostics_platform_windows.go:56-124`,
  `internal/privatefs/platform_windows.go:61-159,166-203`,
  `internal/privatefs/replace_error.go`) were not exercised.

### Run 9 — re-verification of the five fixes

Run 9 re-verified the five post-campaign fixes on the native Windows guest:
#46 `bbd41696` (retire the in-session agent with a protocol `bye`),
#47 `e287b14f` (`install` refuses to register the task without `-config`),
#48 `b8e0adc4` (untrusted-certificate refusal names the accepted pin key),
#49 `fbcb1e19` (`ctl.py wait --timeout` is a hard bound) and
#50 `9b7459b1` (bounded preflight cache). It does not change the G9 verdict or
its scope. The product tree is `cde099ab292178fb4b4355c2e4b91bc6c2aa788b`
(recorded as M). The first run on `81dd093` exposed that #48's hint was built in
an error that was never logged (the MCP facade reports `outcome_unknown`) and
used the literal `<id>` placeholder; PR #55 (`cde099a`) carries the target id
into the hint and logs the refusal through the package stderr sink, and the
campaign was then repeated on M. The run-9 branch carries only `scripts/smoke/`
harness additions and this documentation; `git diff cde099a..HEAD -- internal/
cmd/ tests/` is empty.

The controller `sallyport` SHA-256 is
`6c17a1a90b4f63a75adafb5bf2de38bcdc69331a530537c576d1c21b08588f6d` and the agent
`win-rdp-mcp.exe` SHA-256 is
`50454ee0fdcd3b8b637a1ed85edaa62d4623a614a3f9d21659a2d2f5080e89ad`
(build id `50454ee0fdcd3b8b`); both were built from M with
`vcs.revision=cde099a`, `vcs.modified=false` and `go1.27.5-X:nodwarf5`. The
Windows/386 binary, the Windows test binaries and the staged source archive
were also built from M.

Guest: Windows 11 Enterprise Evaluation 24H2 `10.0.26100.1742` x64, recorded by
`evidence/05-winrm-ready-20261229T002949Z.json` and
`evidence/06-guest-verify-20261229T002956Z.json` (status 0; `setup.done` present;
`setup.log absent (repair path)` is expected on the `fix-setup.ps1` repair
path). The desktop frame `evidence/02-desktop-desktop-img1.jpg` was interpreted
through the mandatory Z.AI Vision MCP `analyze_image` call: a live interactive
Windows 11 desktop whose watermark reads `Windows 11 Enterprise Evaluation`,
`Windows License valid for 90 days`, `Build 26100.ge_release.240331-1435`.
The first annotated-snapshot call after the reboot returned
`AnnotatedSnapshot error: building the UI Automation condition: UI Automation
returned no object from method 23` (`02-desktop-attempt1-uia-error.*`,
preserved); the immediate retry returned `Annotated 6 elements:` and is the
recorded `02-desktop.ledger.json`.

| Fix | PR | Verdict | Decisive evidence |
| :-- | :-- | :-- | :-- |
| 1 — retire with `bye` | #46 | PASS | `13-retire-bye.ledger.json`; `13-retire-job.out` (staged build `50454ee0fdcd3b8b`, `agent_rc=0`); `13-retire-job.err` (`info.server_started` → `info.server_stopped`); job 53 `WINRDP_PROCESSES=0`; `08-close-join.ledger.json` + `08-agent.err` (`info.server_started` → `info.server_stopped`); `03-agent-bootstrap.ledger.json` (product-launched agent generation `50454ee0fdcd3b8b`, fixture read decoded); forbidden strings `did not detach` / `No process is on the other end of the pipe` count 0 in `13-retire-bye.stderr.log`, `13-retire-job.err`, `08-close-join.stderr.log`, `08-agent.err` and `03-agent-bootstrap.stderr.log`; job 32 stage 2 PASS: `TestStopRetiresAV1AgentWithABye`, `TestStopRetiresALegacyAgentWithABye`, `TestStopWithoutAnAttachedAgentSendsNothing`, `TestStopBoundsTheRetireSendWhenTheTransportStalls` (legacy and v1) |
| 2 — install requires `-config` | #47 | PASS | `12-install-no-config.ledger.json`: `WinRdpMCP_BEFORE=absent`, `sallyport install: -config is required`, `install_rc=2`, `WinRdpMCP_TASK=absent`, `install_no_config_verdict=PASS`; positive control `10-install-task.ledger.json`: `install_rc=0`, `args=agent -transport streamable-http -config C:\W14\agent.toml`, `health_status=200` `{"status":"ok"}`, `mcp_status=200` on `/mcp` initialize |
| 3 — certificate refusal hint | #48 (+ #55 `cde099a`) | PASS | `01-cert.ledger.json`: connect `ready`, `rdp_snapshot` refused `outcome_unknown`; `01-cert.stderr.log` line `[sallyport-rdp] RDP connection to 127.0.0.1:3389 as sallyport failed: [connection err] the TLS certificate of RDP server 127.0.0.1 (SHA-256 63989d09532a2ffc136df593f9e0fe2fd1d800bb128a31dd891b493a268ef6a2) is not trusted: x509: cannot validate certificate for 127.0.0.1 because it doesn't contain any IP SANs; if that is the certificate you expect, pin it at targets.win.trust.certificate_sha256 = "63989d09532a2ffc136df593f9e0fe2fd1d800bb128a31dd891b493a268ef6a2"`; grep counts in that file: `targets.win.trust.certificate_sha256` = 1, `tls_cert_sha256` / `tls_skip_verify` / `--tls-cert-sha256` / `[target]` = 0; pinned positive control `02-desktop` below |
| 4 — `wait --timeout` hard bound | #49 | PASS | `01-timed-wait.elapsed`: `wall_seconds=4.772 rc=1`; `01-timed-wait.stdout`: `WinRM not ready after 4s (1 attempts)`; `01-winrm-timeout-20261229T000727Z.json`: `attempts: 1`, history `[{"attempt":1,"tcp":"closed"}]`; no record written after the command returned; the blocked-probe path is preserved from the first attempt as `attempt1-81dd093/01-winrm-wait-attempt-20261228T204617Z.json` and `attempt1-81dd093/02-winrm-timeout-20261228T204617Z.json` (`blocked_at_expiry: true`, one attempt record plus one timeout record, no late record) |
| 5 — preflight cache | #50 | PASS | `16-job32-native-mcpserver.stdout`: `go version go1.27.5 windows/amd64`, `go.mod` SHA-256 `5ae84979e6ffd7f37d0e01066c3c5ccc2be4d816876d52b19b77e3c6d430a282`; stage 1 `ok github.com/4q4r/sallyport/internal/mcpserver 9.346s` / `stage1_rc=0`; stage 2 `stage2_rc=0`; stage 3 benchmark five samples `49.47–52.36 ns/op`, `0 B/op`, `0 allocs/op` / `stage3_rc=0`; `stages_failed=0`, job rc 0 |

Exact sequence run on the guest (scenario 12 and 13 precede scenario 10 per
the ordering constraint in `scripts/smoke/README.md`: scenario 12 needs an empty
task store, and scenario 13's process check must not see scenario 10's running
`WinRdpMCP` task):

```sh
scripts/smoke/smoke.sh config
scripts/smoke/smoke.sh mcp 01-cert scripts/smoke/scenarios/01-certificate-unpinned.json
scripts/smoke/smoke.sh config 63989d09532a2ffc136df593f9e0fe2fd1d800bb128a31dd891b493a268ef6a2
scripts/smoke/smoke.sh mcp 02-desktop scripts/smoke/scenarios/02-connect-desktop.json
scripts/smoke/smoke.sh job scripts/smoke/jobs/10-profile.cmd
scripts/smoke/smoke.sh job scripts/smoke/jobs/20-fixture-create.cmd
scripts/smoke/smoke.sh mcp 12-install-no-config scripts/smoke/scenarios/12-install-no-config.json
scripts/smoke/smoke.sh mcp 13-retire-bye scripts/smoke/scenarios/13-retire-bye.json
scripts/smoke/smoke.sh mcp 10-install-task scripts/smoke/scenarios/10-install-task.json
scripts/smoke/smoke.sh mcp 03-agent-bootstrap scripts/smoke/scenarios/03-agent-bootstrap.json
scripts/smoke/smoke.sh mcp 08-close-join scripts/smoke/scenarios/08-close-join.json
scripts/smoke/smoke.sh job scripts/smoke/jobs/32-native-mcpserver.cmd
scripts/smoke/smoke.sh job scripts/smoke/jobs/50-fixture-cleanup.cmd
scripts/smoke/smoke.sh teardown
```

Job `50-fixture-cleanup.cmd` output (`17-job50-fixture-cleanup.stdout`, rc 0):
`WinRdpMCP ABSENT`, `TASK ABSENT`, `small.txt ABSENT`, `large.bin ABSENT`,
`W14 ABSENT`, `NO_SALLYPORT_OR_WINRDP_PROCESS`, `8090_CLOSED`, `cleanup_rc=0`.

**Bring-up notes.** The host's docker/containerd content store returns
`blob ... operation not permitted` for `docker image inspect` and
`docker images` (`evidence/19-post-teardown-host-check-20261229T015458Z.log`,
where `docker inspect sallyport-w14-windows` also answers `no such object` and
no sallyport network or volume exists), and `docker compose up --dry-run` fails
with `unable to get image 'dockurr/windows:latest'`
(`evidence/20-compose-up-dryrun-eperm-20261229T015458Z.log`), so `smoke.sh up`
could not run; the already-created
container was started with `docker start` and the pre-up record is
`00-pre-up-equivalent-20261229T000644Z.log` (`MemAvailable` 4,775,112 kB, ISO
5,387,960,320 bytes, container image ID
`sha256:16fd7c39a3e48bb946d29c59dc6015942e5b900a1fa5d7e5552053bfc48ee2ea`).
On this boot dockur's iptables NAT setup failed (`Rule_APPEND failed`) and QEMU
fell back to user-mode passt, which forwards only `3389/tcp+udp` by default;
the running container's `/run/network.sh` was patched to include `5985/tcp`
and the harness now sets `USER_PORTS: "5985"` in `scripts/smoke/compose.yaml`
(README landmine 15). The OEM setup path did not complete WinRM, so the
documented `fix-setup.ps1` repair ran over the working RDP session; the
permanent guest state is recorded by `05-winrm-ready` and `06-guest-verify`.
The guest was stopped and started once (`docker stop`/`start`) to produce the
pre-WinRM timing window; `00-before-attempt2-restart-*.log` and
`00-stop-guest-*.log` preserve that transition.

**Teardown.** `scripts/smoke/smoke.sh teardown` exited 0
(`18-teardown.stdout`). The harness records are
`pre-teardown-20261229T004500Z.log`: 03:45:00+03:00, 77G free (92%), `storage`
12G, `shared` 274M, `iso` 5.1G, container `sallyport-w14-windows` Up 37
minutes, network `sallyport-w14_default` present, no volumes; and
`teardown-20261229T004523Z.log`: 03:45:23+03:00, `docker ps -a` lists only the
unrelated `dvwa-tls` and `panic-lab-1`, and the `docker images` section is
empty because the host content store fails every image query with the same
`operation not permitted`. `18-teardown.stdout` shows the container and
network removal. The controller's post-teardown host-state observation
records that `storage`, `shared`, `tmp`, `gomod` and `gates` are gone,
`custom.iso` is gone (`iso/` keeps its fetch logs), 88G free (91%) — an 11G
return, and that `evidence/` (including `attempt1-81dd093/`), `config/` and the
61-byte `credentials.env` are kept. Image removal therefore cannot be confirmed
on this host (`evidence/19-post-teardown-host-check-20261229T015458Z.log` is
the recorded post-teardown host check: `docker inspect sallyport-w14-windows`
reports no such object, no sallyport network or volume exists, and `docker
image inspect`/`docker images` fail with the blob `operation not permitted`),
and no sallyport container, volume or network remains.

**Run 9 gate stages at M (branch harness head `a7491ee`).** All 13 stages
passed (`evidence/gates-run9-attempt2.log`): format (392 Go files), whitespace
(against base `cde099a`), vet, lint (golangci-lint 2.15.0), imports, unit,
integration, race, fuzz (16 targets), security (govulncheck clean, module graph
verified, no pattern hits), crossplatform (all eight product targets, Windows
amd64/386/arm64 test binaries, native 32-bit frame test), provenance
(`tracked=521 records=521 non-self=520 destination-hashed=520 sources=143:
PASS`, classes `106/37/378`), sshlive (`/usr/sbin/sshd`, 12.918s). Windows
amd64 and 386 builds are part of the crossplatform stage and passed.

## Source archive correspondence

The source archive was generated from the same commit the binaries report:

```sh
git archive --format=tar --prefix=sallyport-9cf3c2f/ \
  9cf3c2ff5d03ac08cc5f8f9d7c9651d724e9274b \
  -o /home/whoami/.cache/sallyport-w14-go/sallyport-9cf3c2f.tar
```

| Check | Result |
| :-- | :-- |
| Archive SHA-256 | `072a367d01a935670242fafbcbd5f26865db86fb88143206812382f574b729df` |
| Archive size | 5,181,440 bytes |
| Entries | 530 (467 regular files, 63 directories) |
| Paths recorded in `provenance.json` | 467 |
| Archive files vs manifest paths | exact 1:1; 0 missing, 0 extra |
| Per-file SHA-256 vs manifest `destination_sha256` | 466 checked, 0 mismatches; `provenance.json` self-record excluded by design |
| Forbidden paths (`.git/`, `.cache/`) | none |
| Required inputs present | `go.mod`, `go.sum`, `LICENSE`, `LICENSES/ssh-mcp-MIT.txt`, `NOTICE`, `cmd/sallyport/main.go`, `cmd/provenance/main.go` |
| Commit the archive was taken from | `9cf3c2ff5d03ac08cc5f8f9d7c9651d724e9274b` |

The archive is a local file under the gate cache; it was not published. A
second archive was taken at the confirming commit and checked the same way;
later documentation commits add only evidence and do not change the source
content either archive contains.

### Confirming archive at `dbe1a3a5ef46751346f67edcda78373e1e458305`

A second archive was generated at the confirming commit and checked the same
way against the manifest as of that commit:

```sh
git archive --format=tar --prefix=sallyport-dbe1a3a/ \
  dbe1a3a5ef46751346f67edcda78373e1e458305 \
  -o /home/whoami/.cache/sallyport-w14-go/sallyport-dbe1a3a.tar
```

| Check | Result |
| :-- | :-- |
| Archive SHA-256 | `33a0d94e84889b732266517dd81d7736952d5050a19f3720d40a92c1b24f94be` |
| Archive size | 5,191,680 bytes |
| Entries | 530 (467 regular files, 63 directories) |
| Archive files vs manifest paths | exact 1:1; 0 missing, 0 extra |
| Per-file SHA-256 vs manifest `destination_sha256` | 466 checked, 0 mismatches; `provenance.json` self-record excluded by design |
| Required inputs present | `go.mod`, `go.sum`, `LICENSE`, `LICENSES/ssh-mcp-MIT.txt`, `NOTICE`, `docs/platforms.md`, `docs/provenance/README.md` |
| Commit the archive was taken from | `dbe1a3a5ef46751346f67edcda78373e1e458305` |

## G9 status

**G9 SATISFIED — all eleven elements are proven natively on Windows 11
Enterprise Evaluation 24H2, each on the tree its own run built. Runs 6 and 7
built `be930b3` and `e470b4e`, which carry PR #42 (`207fcd7`, contract states
at the DTO boundary) but not PR #43: elements 4, 5 and 7 were proven in run 6,
and 1, 2, 3, 6, 9 and 10 in run 7. Run 8 built `9405ae4`, which carries #43
(`8e33b7c`, agent-shutdown cleanup ordering) as well, and re-proved element 8
there — the only element whose observed behaviour the privatefs cleanup path
can change. Element 11 is proven by run 8's fixture cleanup plus the
controller's teardown and disk-return measurement (below). `git show --stat
8e33b7c` is the privatefs file, its test and the manifest, so the earlier
elements' observations are unaffected by #43 — but they were not re-executed
after it, and this verdict does not claim they were.**

The verdict covers exactly what the runs measured: the stock build
(`vcs.modified=false`) executed on Windows 11 Enterprise Evaluation 24H2
(`10.0.26100`) x86_64, with the certificate pin enforced, the RDPVC and stdio
agent shapes both exercised, and the guest torn down with its disk measured
returned. It does not extend to native Windows arm64 execution, Windows Server
26100, or the refusal branches listed under "Unexecuted on Windows, and not
claimed" below.

Runs 1–3 first proved elements 1–3, 6, 8 and 9 on their own branches. Runs 6
and 7 re-proved them on the post-#42 tree rather than carrying them forward
across a product change, so the table above rests on `be930b3` and `e470b4e`,
with element 8 additionally on `9405ae4`. The product defects found on the
guest are all fixed on `main` and merged into this branch: `035ed11` (PR #39,
RDPVC wire-probe field), `b258fd5` (PR #40, automatic agent bootstrap) via
`daf89f3` (parents `b252399` + `b258fd5`), and `ec7deb96` (PR #41, early result
reference) via `3a9e58d` (parents `45c6205` + `ec7deb96`). The agent-shutdown
cleanup defect that run 7 recorded is fixed by `8e33b7c` (PR #43) and re-proved
in run 8. Run 4 exercised the stock build of the first merged branch
(`vcs.modified=false`) on the preserved guest:

- **Element 4 — stock bootstrap** (`r4-03-bootstrap`, rc 0, 5/5 steps ok):
  no manual launch step; controller stderr records
  `cmd /c \\tsclient\mcp\win-rdp-mcp.exe agent -transport rdpvc -build a9f0a704b3e2f392 -config \\tsclient\mcp\agent.toml`;
  `GetSystemInfo` → `Microsoft Windows 11 Enterprise Evaluation 24H2 (x86_64)`;
  binding `agent_generation a9f0a704b3e2f392`; `FileList` and the small
  `FileRead` completed through the managed path (`state: completed`,
  `integrity: verified`, the single page decoded to 34 bytes,
  SHA-256 `f95633e7…51a6`).
- **Element 5 — failed in run 4 (fixed since).** Scenario `04-large-file-read`
  (`r4-04-large`, rc 1) started the managed read of `C:\W14\large.bin`
  (8,388,608 bytes) and stopped at the wait: 36 `running` polls with empty
  `result.ref`, then `failed`, fault
  `{"code":"deadline_exceeded","message":"deadline exceeded"}` at 180.066 s
  (`operation state 'failed', expected 'completed'`). Root cause and its stack
  proof are in "Managed result path" above; `ec7deb96` publishes the reference
  at transfer start and run 5 proves the retest below. The byte-exact
  download still holds: `r4-05-download` re-transferred the 8 MiB fixture with
  SHA-256 `7d212b9c884f5c77896de960ae17cc341cda43b14d6a971f34ca29ebd4badf7f`,
  identical to the guest. The positive control `r4-04b-managed` (5 MiB)
  completed and paged in 107 reads with a matching decoded SHA-256.
- **Element 7 — bounded cancellation** (`r4-09-cancel`, rc 0): `rdp_shell`
  returned a pending operation `b9b84a0ad38266ceac24c3cd51d39e65`;
  `rdp_operation_cancel` answered `state: cancelled`; a later
  `rdp_operation_status` returned `state: cancelled` with a result ref, and
  `rdp_output_status` on that ref answered `not_found` — the aborted output
  was discarded, not reported as success.
- **Element 11 — cleanup** (`scripts/smoke/jobs/50-fixture-cleanup.cmd`,
  rc 0, `evidence/jobs/50-fixture-cleanup.*`): `W14 ABSENT`,
  `cleanup_rc=0`; direct check afterwards: `W14_exists=False`, no
  `sallyport`/`win-rdp-mcp` process, `WinRdpMCP` task absent, port 8090
  closed. Teardown and disk return were not performed at that point — the
  guest was kept intact at the owner's instruction, and both were closed later
  (element 11 section below).

Run 5 re-ran the stock path from the tip that merges the early-reference fix
(`3a9e58d`, parents `45c6205` + `ec7deb96`; binaries report
`vcs.revision=3a9e58d1a8174decf1ebfbc9344f3a82750225b8`,
`vcs.time=2026-12-14T21:28:35Z`, `vcs.modified=false`; agent build
`506a77d5f5260ae2`):

- **Element 5 — proven** (`r5-04`, rc 0): `rdp_file_read` of
  `C:\W14\large.bin` answered `operation.state: pending` with
  `result.state: receiving` and ref `77c49fe6…`; the live drain read the first
  page at `running`/`receiving` and 94 of 171 pages while the operation was
  still running; the joined base64 decoded to 8,388,608 bytes with SHA-256
  `7d212b9c…badf7f`, identical to the guest `Get-FileHash` and to the host
  fixture digest; the final status reported `completed`/`verified` with
  11,184,812 accepted bytes; 171 pages drained in 1.626 s. The same scenario
  moved the whole file through `rdp_file_download` with the same hash. The
  5 MiB control (`r5-04b-managed`, rc 0) completed at 1.002 s, paged 107 reads
  and decoded to 5,242,880 bytes, SHA-256 `2e7cab63…1cb6`; the download
  control (`r5-05-download`, rc 0) re-transferred 8,388,608 bytes with the
  same hash.
- **Element 4 — re-proven** (`r5-03-bootstrap`, rc 0, 8/8 steps ok): the stock
  launch records `… agent -transport rdpvc -build 506a77d5f5260ae2 -config
  \\tsclient\mcp\agent.toml`; `GetSystemInfo`, `FileList` and the managed small
  `FileRead` completed (`state: completed`, `integrity: verified`, single
  34-byte page, SHA-256 `f95633e7…51a6`).
- **Element 7 — re-proven** (`r5-09-cancel`, rc 0): `rdp_shell` returned
  pending operation `6a9648f8475a8cc76d60f15f43185c6e`;
  `rdp_operation_cancel` answered `state: cancelled`; a later
  `rdp_operation_status` returned `state: cancelled` with result ref
  `7d781f46…`; `rdp_output_status` on that ref answered `not_found`.

Proven on Windows natively: elements 1–7 and 9–10 on `be930b3`/`e470b4e`
(post-#42), and elements 8 and 11 on `9405ae4` (post-#42 and post-#43), with
element 11 closed by the teardown and disk-return measurement in its own
section below. Unexecuted on Windows, and not claimed:

- Windows arm64 native execution — compiled only;
- Windows Server 26100 / issue 27 — untested; the risk stays open
  (`docs/plans/full-implementation-plan.md:424`);
- DACL/ACL refusal branches, reparse-point rejection and the `ReplaceFileW`
  failure policy;
- the detached agent's own exit code in scenario 08 — not observable on this
  guest (`Start-Process -PassThru` returns a null `ExitCode`), so run 8 measures
  it through foreground batches that write `%ERRORLEVEL%` to a file;
- the channel teardown race — run 8 recorded it and did not fix it; the
  controller now retires the connected agent with the protocol bye before it
  closes the channel (`retireAgent` in `internal/rdp/controller_session.go`),
  proven by Linux tests only — see the note under the run-8 narrative;
- elements 1–7, 9 and 10 were not re-executed after PR #43 — the verdict scope
  above says so;
- the unpinned control's third step (`rdp_connections`) did not run; the
  negative control rests on the connect and the refusal (`01-certificate-
  unpinned.json` has three steps, the run-7 ledger two).

The harness scenarios (`03-agent-bootstrap`, `04-large-file-read`,
`09-cancel`) stay in `scripts/smoke/`; run 5 retested the per-result quota
natively through the early-reference live drain, and the guest was kept intact
for the runs that followed.

### Run 6 at `be930b3` — contract states and the live-drain re-proof

Run 6 is the first guest run on the tree that merges PR #42 (`207fcd7`,
"publish only contract-enum states at the DTO boundary"). That change maps the
internal pre-launch name to the published vocabulary where a record becomes a
public value: `pending` becomes `prepared`, the live RDP endpoint becomes
`ready`, and a terminal connection becomes `completed`. Internal records and
comparisons keep their own names, and every wire frame and schema is unchanged.
The run-4 and run-5 transcripts above quote `operation.state: pending` exactly
as the wire returned it at their tips; run 6 is on the merged tree, so the
value quoted here is the contract value. `pending` still appears in run 6 as an
*integrity* value while a transfer is in progress, which the contract also
publishes.

Both binaries were rebuilt from `be930b321698ad97004787723589f70c83708eb3`
(`vcs.modified=false`) instead of reusing the run-5 artifacts: controller
`sallyport` SHA-256 `2272ed0b8d986b0e17f93081c1eb4245e4e808fa2809d50bcf3b6ed978750779`,
agent `win-rdp-mcp.exe` SHA-256
`b86b1d7a175d691ba6674bad815c0a6da4e549d1500e7b61bd6af9a4fb36e4b0`, agent
build id `b86b1d7a175d691b` (first 16 hex characters of the agent digest).
Both are staged under `evidence/bin/`, and the agent is copied byte-identically
to `shared/bin/sallyport-windows-amd64.exe`. Every managed reply in the five
scenarios below reported `binding.agent_generation: b86b1d7a175d691b`.

Guest fixtures were re-hashed on the guest before the run (`Get-FileHash`,
`evidence/60-winrm-ps-20261215T082011Z.json`): `large.bin` 8,388,608 bytes
`7d212b9c…badf7f`, `large5.bin` 5,242,880 bytes `2e7cab63…1cb6`, `small.txt`
34 bytes `f95633e7…51a6`.

| Scenario | Exit | Operation | Early reply | Pages | Joined / decoded | Decoded SHA-256 | Terminal |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| `r6-03-bootstrap` | 0 | `4079e865c6085dbbde92721ecc378188` | `prepared` / `receiving`, ref `7a6c1268a58c5e3437e72b63c778cf03` | 1 (after completion) | 34 bytes | `f95633e7…51a6` | `completed` / `verified` |
| `r6-04` (8 MiB) | 0 | `e5f24d298ecd3d01bf85bbb430ea7da4` | `prepared` / `receiving`, ref `9867b72113e2b0b2d0fd6f81fd2c7174` | 171 (90 live) | 11,184,812 b64 → 8,388,608 | `7d212b9c…badf7f` | `completed` / `verified` |
| `r6-04b-managed` (5 MiB) | 0 | `3aa7cdd1d48c0d0b6710689dc88fd88f` | `prepared` / `receiving`, ref `87c9daa3d865f4858ac59b2ce563e37d` | 107 (after completion) | 6,990,508 b64 → 5,242,880 | `2e7cab63…1cb6` | `completed` / `verified` |
| `r6-05-download` | 0 | task `20db13b989fc349b0a4a13eec4c08751` | n/a | n/a | 8,388,608-byte file | `7d212b9c…badf7f` | downloaded |
| `r6-09-cancel` | 0 | `25a391c154a0b6204afa30601732db17` | `prepared` / `receiving`, ref `413266406de98487093323db32c7f018` | 0 | 0 | n/a | `cancelled` |

**Element 5 proof (`r6-04`).** `rdp_file_read` of `C:\W14\large.bin` returned
these `operation` fields at transfer start (other binding fields omitted):

```json
"state": "prepared"
"result": {"state": "receiving", "integrity": "pending",
           "ref": "9867b72113e2b0b2d0fd6f81fd2c7174", "streams": []}
```

The early reference was non-empty, so the drain started while the operation was
non-terminal. `rdp_output_status` declared stream 0 at 540,672 accepted bytes,
and the first returned page carried:

```json
{"page": 1, "offset": 0, "bytes": 65536, "eof": false,
 "integrity": "pending", "operation_state": "running",
 "result_state": "receiving",
 "cursor": "AZhntyET4rCy0P1vgf0scXQAAAAAAAAAAAAAAAAaXCOX2EcQN1xCawmINZpt",
 "elapsed_seconds": 0.06}
```

That is a page read while `rdp_operation_status` reported `running` and the
result reported `receiving` — the load-bearing element-5 condition. The state
pairs across all 171 pages were 90 × (`running`, `receiving`) followed by 81 ×
(`completed`, `completed`); the last live page was page 90, offset 5,832,704,
integrity already `verified`. No `page_not_ready` retry was needed at
65,536-byte pages.

The joined 11,184,812 base64 bytes decoded to 8,388,608 bytes with SHA-256
`7d212b9c884f5c77896de960ae17cc341cda43b14d6a971f34ca29ebd4badf7f`, identical
to the guest `Get-FileHash` and to the host fixture digest computed inside the
same scenario. The final `rdp_output_status` reported `state: completed`,
`integrity: verified` and 11,184,812 accepted bytes; the terminal page was
43,692 bytes at offset 11,141,120 with `eof: true`. The live drain completed in
1.784 s, well inside the 180 s run deadline, the operation carried no fault, and
`deadline_exceeded` appears nowhere in the ledger. The same scenario then moved
the whole file through `rdp_file_download` to `r6-large-download.bin`
(8,388,608 bytes, identical SHA-256).

The controls behaved as on the previous tip: the 5 MiB managed read
(`r6-04b-managed`) completed at 1.002 s, paged 107 reads and decoded to
5,242,880 bytes with SHA-256 `2e7cab63…1cb6`, equal to the guest hash; the
whole-file download control (`r6-05-download`) re-transferred 8,388,608 bytes
with the same digest.

**Element 4 — re-proven** (`r6-03-bootstrap`, rc 0, 8/8 steps ok): the stock
launch records `… agent -transport rdpvc -build b86b1d7a175d691b -config
\\tsclient\mcp\agent.toml`; `GetSystemInfo` returned `Microsoft Windows 11
Enterprise Evaluation 24H2 (x86_64)`; the managed small `FileRead` completed
(`state: completed`, `integrity: verified`, single 34-byte page, SHA-256
`f95633e7…51a6`).

**Element 7 — re-proven** (`r6-09-cancel`, rc 0): `rdp_shell` returned
operation `25a391c154a0b6204afa30601732db17` in `prepared`/`receiving`;
`rdp_operation_cancel` answered `state: cancelled`, `state_lost: false`; a
later `rdp_operation_status` returned `state: cancelled` with result ref
`41326640…`, and `rdp_output_status` on that ref answered `not_found`.

## Evidence log

Gate command:

```sh
PATH=/home/whoami/go/bin:$PATH \
SALLYPORT_GATE_CACHE=/home/whoami/.cache/sallyport-w14-go/gates \
./scripts/gates/all.sh crossplatform
```

Exit status `0`. Raw stage lines:

```text
gate: built linux-amd64
gate: built linux-arm64
gate: built linux-arm-v7
gate: built darwin-amd64
gate: built darwin-arm64
gate: built windows-amd64
gate: built windows-arm64
gate: built windows-386
gate: compiled tests windows/amd64
gate: compiled tests windows/386
gate: compiled tests windows/arm64
gate: compiled tests native
gate: linux/386 frame test PASS
gate: crossplatform PASS (artifacts in /home/whoami/.cache/sallyport-w14-go/gates/dist)
```

Native product execution on `linux/amd64`:

```text
$ ./linux-amd64/sallyport health
version: 0.3.1
platform: linux/amd64
generation: 
state: ready
exit: 0
```

The `--help` invocation also exited `0`. The README's JSON-shaped `health`
example does not match this artifact output; that README drift is recorded in
the W14 report for phase 3 and was not edited here.

Native compiled test execution on `linux/amd64`:

```text
$ ./tests-native/rdp.test -test.run '^TestFrameLengthPortable32$' -test.v
=== RUN   TestFrameLengthPortable32
--- PASS: TestFrameLengthPortable32 (0.01s)
PASS
exit: 0
```

Provenance verifier after the documentation records were registered:

```text
tracked=467 records=467 non-self=466 destination-hashed=466 sources=143: PASS
classes: imported-modified=106 imported-verbatim=37 new=324
pins: ssh-mcp=672cb2971c470b8ecfc7a7148b9b80261b7b2469 win-rdp-mcp=bf2faaf5a7001b420f19259e17f9c627eea0c723
```

### Confirming gate stages at `dbe1a3a`

Both stages were re-run from the worktree root at the documentation commit,
with the mandated cache prefix. Each stage exits non-zero on its first failure.

Provenance stage:

```sh
PATH=/home/whoami/go/bin:$PATH \
SALLYPORT_GATE_CACHE=/home/whoami/.cache/sallyport-w14-go/gates \
./scripts/gates/all.sh provenance
```

Exit status `0`. Raw output:

```text
tracked=467 records=467 non-self=466 destination-hashed=466 sources=143: PASS
classes: imported-modified=106 imported-verbatim=37 new=324
pins: ssh-mcp=672cb2971c470b8ecfc7a7148b9b80261b7b2469 win-rdp-mcp=bf2faaf5a7001b420f19259e17f9c627eea0c723
gate: provenance PASS
```

Platform stage:

```sh
PATH=/home/whoami/go/bin:$PATH \
SALLYPORT_GATE_CACHE=/home/whoami/.cache/sallyport-w14-go/gates \
./scripts/gates/all.sh crossplatform
```

Exit status `0`. Raw stage lines (14, the complete set):

```text
gate: built linux-amd64
gate: built linux-arm64
gate: built linux-arm-v7
gate: built darwin-amd64
gate: built darwin-arm64
gate: built windows-amd64
gate: built windows-arm64
gate: built windows-386
gate: compiled tests windows/amd64
gate: compiled tests windows/386
gate: compiled tests windows/arm64
gate: compiled tests native
gate: linux/386 frame test PASS
gate: crossplatform PASS (artifacts in /home/whoami/.cache/sallyport-w14-go/gates/dist)
```

The confirming run's `frame32.log` records `ok github.com/4q4r/sallyport/internal/rdp`
(the gate cache retains the raw line; the timing field is not interpreted here
because the host is under external load).

Native execution against the confirming-run artifacts:

```text
$ ./linux-amd64/sallyport health
version: 0.3.1
platform: linux/amd64
generation: 
state: ready
exit: 0

$ ./linux-amd64/sallyport --help
exit: 0

$ ./tests-native/rdp.test -test.run '^TestFrameLengthPortable32$' -test.v
=== RUN   TestFrameLengthPortable32
--- PASS: TestFrameLengthPortable32 (0.00s)
PASS
exit: 0
```

Until a target appears in the "EXECUTED NATIVELY" state above, it remains
unproven at runtime regardless of a green build.

### Run 5 gate stages at `3a9e58d`

The thirteen stages were each invoked separately against the run-5 tip, with
the merge base as the diff anchor and the mandated scratch caches:

```sh
SALLYPORT_BASE_REF=ec7deb96ef7e896555fd92700c9af3b2b65b71cc \
TMPDIR=/home/whoami/.cache/sallyport-w14-vm-go/tmp \
GOCACHE=/home/whoami/.cache/sallyport-w14-vm-go/build \
./scripts/gates/all.sh <stage>
```

| Stage | Exit | Recorded line |
| :-- | :-- | :-- |
| `format` | 0 | `gate: format PASS (382 Go files)` |
| `whitespace` | 0 | `gate: base diff checked against ec7deb96…`; `gate: whitespace PASS` |
| `vet` | 0 | `gate: windows/386 vet`, `gate: windows/arm64 vet`; `gate: vet PASS` |
| `lint` | 0 | `gate: lint PASS (golangci-lint 2.15.0)` |
| `imports` | 0 | `gate: imports PASS` |
| `unit` | 0 | `gate: unit PASS` |
| `integration` | 0 | `gate: integration PASS` |
| `race` | 0 | `gate: race PASS` |
| `fuzz` | 0 | `gate: fuzz PASS (16 targets)` |
| `security` | 0 | `gate: security PASS (govulncheck clean, module graph verified, no pattern hits)` |
| `crossplatform` | 0 | `gate: built windows-arm64`, `gate: built windows-386`; `gate: crossplatform PASS` |
| `provenance` | 1 → 0 | First run failed only on the three modified smoke files (`destination_hash_mismatch`); after `provenance refresh --date 2026-12-14 --note "W14 run 5: live-drain step…"` the stage passed: `tracked=504 records=504 non-self=503 destination-hashed=503 sources=143: PASS` |
| `sshlive` | 0 | `gate: sshlive sshd=/usr/sbin/sshd user=whoami`; `ok …/internal/ssh 12.022s`; `gate: sshlive PASS` |

Raw stage logs live under
`~/.cache/sallyport-w14-vm-host/evidence/gates-r5/`; the provenance
pre-refresh failure is kept as `provenance-prerefresh.log`.

### Run 6 gate stages at `be930b3`

The eight required stages were each invoked separately against the run-6 tip,
with the PR #42 merge as the diff anchor and the mandated scratch caches:

```sh
SALLYPORT_BASE_REF=207fcd79c8488ce4a548001f9b05b2da5be96e2a \
TMPDIR=/home/whoami/.cache/sallyport-w14-vm-go/tmp \
GOCACHE=/home/whoami/.cache/sallyport-w14-vm-go/build \
./scripts/gates/all.sh <stage>
```

| Stage | Exit | Recorded line |
| :-- | :-- | :-- |
| `format` | 0 | `gate: format PASS (386 Go files)` |
| `whitespace` | 0 | `gate: base diff checked against 207fcd79…`; `gate: whitespace PASS` |
| `vet` | 0 | `gate: native vet`, `gate: windows/amd64 vet`, `gate: windows/386 vet`, `gate: windows/arm64 vet`; `gate: vet PASS` |
| `lint` | 0 | `gate: lint PASS (golangci-lint 2.15.0)` |
| `imports` | 0 | `ok github.com/4q4r/sallyport/tests/imports 0.013s`; `gate: imports PASS` |
| `unit` | 0 | all packages `ok`; `gate: unit PASS` |
| `race` | 0 | `gate: fixture agent PASS`; `gate: race PASS` |
| `provenance` | 1 → 0 | First run failed only on the modified `docs/platforms.md` record (`destination_hash_mismatch`); after `provenance refresh --date 2026-12-15 --note "W14 run 6: record the contract-state live-drain proof and the run-6 gate stages."` the stage passed: `tracked=508 records=508 non-self=507 destination-hashed=507 sources=143: PASS` |

Windows cross-builds from the same tip:

| Build | Exit | Recorded line |
| :-- | :-- | :-- |
| `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...` | 0 | no output |
| `GOOS=windows GOARCH=386 CGO_ENABLED=0 go build ./...` | 0 | no output |

Raw stage logs live under
`~/.cache/sallyport-w14-vm-host/evidence/gates-r6/`; the provenance
pre-refresh failure is kept as `provenance-prerefresh.log`.

### Run 7 at `e470b4e` — the element set re-proved on the run-6 tree

Run 7 repeats elements 1, 2, 3, 6, 8, 9, 10 and 11 on
`e470b4ef73860980f10d151a7817053ba075cbda`, one documentation-only commit above
the `be930b3` merge, so the code under test is the run-6 tree and every element
is re-proved against it. During run 7 the guest was the preserved
`sallyport-w14-windows` container (Windows 11 Enterprise Evaluation,
10.0.26100.1742); that session did not restart, pause or tear it down.

Both binaries were rebuilt from this tip (`vcs.modified=false`) instead of
reusing the run-6 artifacts: controller `sallyport` SHA-256
`dad90f91949700b4a87840c45f31eec928e9bde9da68cf9194f09701e5b87b9e`, agent
`win-rdp-mcp.exe` SHA-256
`56524c5072dbc35402ae3102f500c7e78664b216d7b7961c012fcdc684d2184f`, agent build
id `56524c5072dbc354` (first 16 hex characters of the agent digest). The agent
is copied byte-identically to `shared/bin/sallyport-windows-amd64.exe`; every
managed task reply that carries an agent binding after the in-session agent
joined reported `binding.agent_generation: 56524c5072dbc354`. As in run 6,
`rdp_output_status` replies carry an empty `agent_generation` field while the
operation and result states are populated.

State vocabulary: the run-4/run-5 transcripts above quote the internal
pre-launch name `operation.state: pending`, and the pre-#42 `01-cert` ledger of
2026-12-14 recorded `state: configured` for a live connection. Run 7 is on the
merged tree, so the values quoted here are the contract values: `prepared` for
a pre-launch operation, `ready` for a live connection, `completed` for a
terminal connection. Internal records and every wire frame are unchanged.

| Element | Scenario / job | Exit | Wire state | Decisive evidence |
| :-- | :-- | :-- | :-- | :-- |
| 1 | `r7-01-system-info2` (`rdp_get_system_info`, then a managed `cmd /c systeminfo`) | 0 | connect `ready`; shell operation `prepared` / result `receiving`; wait polls `running` ×4 then `completed`; result `completed` / `verified`, 2,827 accepted bytes | `OS Name: Microsoft Windows 11 Enterprise Evaluation`, `OS Version: 10.0.26100 N/A Build 26100`, `System Type: x64-based PC` |
| 2 | `r7-02-unpinned` (`01-certificate-unpinned`) against an unpinned config, then the pin restored | 0 (error expected) | connect `ready`; `rdp_snapshot` refused | wire `{"code":"outcome_unknown","message":"outcome unknown","recovery":"inspect existing state before any new operation"}`; stderr names `SHA-256 3715cbd9…68a73`, the pinned digest |
| 3 | `r7-03-desktop` (`02-connect-desktop`) | 0 | connect `ready`; `rdp_snapshot` `completed`; `rdp_annotated_snapshot` `completed`; close `completed` | 60,879-byte and 55,497-byte JPEG frames; `**Annotated 6 elements:**` |
| 6 | `r7-06-reconnect` (`07-reconnect`, `force: true`) | 0 | connect `ready`; `rdp_reconnect_session` `completed`; `rdp_snapshot` after `completed`; `rdp_get_system_info` before/after `completed`; close `completed` | `Reconnected the RDP session to 127.0.0.1:3389`; uptime 16h37m34s → 16h37m56s |
| 8 | `r7-08-close-join` (`08-close-join`) | 0 | connect `ready`; `rdp_get_system_info` `completed`; close `completed` | agent log: `info.server_started` → `info.server_stopped`, then a cleanup finding (below) |
| 9 | `r7-09-install-task` (`10-install-task` → job `48-install-task.cmd`) | 0 | not applicable (guest-local task store) | `args=agent -transport streamable-http -config C:\W14\agent.toml`; `/health` 200 `{"status":"ok"}`; `/mcp` initialize 200 |
| 10 | job `40-agent-launch-probe.cmd` | 0 (`launch_rc=2`, `agent_rc=2`) | not applicable | binary `sha256=56524c…2184f`; stdout and stderr archived |
| 11 | job `50-fixture-cleanup.cmd` | 0 | not applicable | `W14 ABSENT`, `TASK_ABSENT`, `NO_SALLYPORT_OR_WINRDP_PROCESS`, `8090_CLOSED` |

**Element 1 — proven** (`r7-01-system-info2`, rc 0). The live managed shell
returned `{"state": "prepared", "result": {"state": "receiving", …}}`, the
operation-status polls reported `running` four times and then `completed`, and
the result closed `{"state": "completed", "integrity": "verified",
"accepted_bytes": 2827}`. The guest's own `systeminfo` output, decoded from the
managed result, carries the edition, build and architecture:

```text
OS Name:                       Microsoft Windows 11 Enterprise Evaluation
OS Version:                    10.0.26100 N/A Build 26100
System Type:                   x64-based PC
```

The first probe of this element drove nested PowerShell through `rdp_shell`;
the quoting stripped the `$k` variable, PowerShell failed to parse, and that
operation terminated `failed` with a 2,504-byte result (kept as
`r7-01-system-info.ledger.json`). The corrected probe above avoids PowerShell
variables and is the one quoted. The failure is recorded, not hidden.

**Element 2 — proven** (`r7-02-unpinned`, rc 0 with the refusal expected).
With the trust table removed (`scripts/smoke/smoke.sh config`, no pin),
`rdp_connect` returned `state: ready` and the first desktop call was refused:

```json
{"code":"outcome_unknown","message":"outcome unknown",
 "recovery":"inspect existing state before any new operation"}
```

The controller stderr names the certificate the guest presented:

```text
ERROR start NLA failed: err="the TLS certificate of RDP server 127.0.0.1
(SHA-256 3715cbd90f81b4bf7a5a642bb4c49cd84fa8920493047be0e83ad9a61c368a73)
is not trusted: x509: cannot validate certificate for 127.0.0.1 because it
doesn't contain any IP SANs"
```

That digest is exactly the value pinned in `[targets.win.trust]` after
`scripts/smoke/smoke.sh config 3715cbd9…68a73`, and the pinned positive control
is element 3 below, which connected and captured a desktop frame under the pin.
The scenario's third step (`rdp_connections`) did not run: the scenario client
stops after a refused call even when the refusal is the expected outcome, so the
negative control rests on the two steps above. The refused call is the product
behaviour under test; the extra step is harness bookkeeping.

**Element 3 — proven** (`r7-03-desktop`, rc 0, 4/4 steps). The pinned connect
returned `state: ready`, `rdp_snapshot` and `rdp_annotated_snapshot` returned
`"state":"completed"`, and `rdp_close` returned `"state":"completed"`. The
annotated reply named its elements verbatim:

```text
**Annotated 6 elements:**
  [1] Pane — center (804,99)
  [2] TabItem "C:\WINDOWS\system32\cmd.exe" — center (229,103)
  [3] SplitButton "New Tab" — center (386,103)
  [4] Text "Command Prompt" — center (634,412)
  [5] MenuBar "System" — center (89,97)
  [6] MenuItem "System" — center (89,97)
```

Semantic interpretation is the Z.AI Vision MCP tool `analyze_image`, called
with `image_source` on the saved frames; no other vision path was used. Its
tool description, quoted verbatim:

> General-purpose image analysis for scenarios not covered by specialized tools.
>
> Use this tool as a FALLBACK when none of the other specialized tools
> (ui_to_artifact, extract_text_from_screenshot, diagnose_error_screenshot,
> understand_technical_diagram, analyze_data_visualization, ui_diff_check) fit
> the user's need.
>
> This tool provides flexible image understanding for any visual content.

On `evidence/r7-03-desktop-desktop-img1.jpg` (60,879 bytes, SHA-256
`5cb2a2ec90429c72bcb0af476435deaf08bbcb155277d50b738641c94998ffd9`) it
reported a "functional, usable Windows 11 desktop (not a lock screen, not a
black/frozen session)", one elevated Windows Terminal window showing a
directory listing of `\\host.lan\Data` and an idle prompt at
`C:\Windows\System32>`, plus the normal taskbar. On
`evidence/r7-03-desktop-annotated-img1.jpg` (55,497 bytes, SHA-256
`421024107edc7352e4d1aef36a91ad7e81a9ce4ce7146b09818538650be53781`) it
reported a "real, live interactive Windows 11 desktop session", the numbered
accessibility markers over the terminal title bar and tab strip, the terminal
line `{"ts":"2026-12-15T08:41:57.3779265Z","level":"info","code":"info.server_started",…}`,
and "a text cursor (caret) blinks on the line below the log entry, indicating
the shell is live and idle".

**Element 6 — proven** (`r7-06-reconnect`, rc 0, 10/10 ledger steps). The connection was
`state: ready`; the pre-reconnect snapshot completed; `rdp_reconnect_session`
with `force: true` returned `"state":"completed"` and the reply text
`Reconnected the RDP session to 127.0.0.1:3389`; the post-reconnect snapshot
completed and produced `r7-06-reconnect-reconnect-post-img1.jpg` (61,165 bytes,
SHA-256 `56e2dbb9981984c8…`), a frame that can only come from a re-established
session. The connection info before and after the forced reconnect, both
`"state":"completed"` tasks bound to `agent_generation 56524c5072dbc354`:

```text
before: Uptime 16h37m34s (boot: 2026-12-14 08:06) · CPU 0.0% · Memory 78.0% — 2416MB / 3067MB
after:  Uptime 16h37m56s (boot: 2026-12-14 08:06) · CPU 1.6% · Memory 76.0% — 2343MB / 3067MB
```

The close returned `"state":"completed"`.

**Element 8 — proven, with a finding** (`r7-08-close-join`, rc 0, 6/6 ledger steps).
The connect was `state: ready`, the in-session `rdp_get_system_info` completed
against `agent_generation 56524c5072dbc354`, and `rdp_close` returned
`"state":"completed"` while the agent was joined. The archived agent log
(`evidence/08-agent.err`, pid `1104`) records the join and the stop:

```text
{"ts":"2026-12-15T08:45:19.3567003Z","level":"info","code":"info.server_started","reference":"4e47bce504d8efacfd0a8091787ae6e2"}
{"ts":"2026-12-15T08:45:20.7475651Z","level":"info","code":"info.server_stopped","reference":"4e47bce504d8efacfd0a8091787ae6e2"}
```

The same log ends with a finding, recorded as observed: cleanup of the agent's
private roots after the join hit Windows sharing violations.

```text
sallyport agent: cleanup: app: cleaning the output root: privatefs: cleanup: The process cannot access the file because it is being used by another process.
app: cleaning the input root: privatefs: cleanup: The process cannot access the file because it is being used by another process.
```

The close itself succeeded and the agent logged `info.server_stopped`; only the
post-exit cleanup of the redirected share failed. The finding is closed rather
than left open: `8e33b7c` (PR #43) closes each private root's handle before
removing its directory and pins the ordering through a regression test, and run
8 re-proves this scenario plus two further agent shapes on that tree with no
`cleanup:` line and no leftover pair (below).

**Element 9 — proven** (`r7-09-install-task`, rc 0; job `48-install-task.cmd`
rc 0). The staged binary's SHA-256 matched the controller's agent
(`56524c…2184f`) and `sallyport install` read back from the OS task store:

```text
TaskName:                             \WinRdpMCP
Status:                               Ready
Logon Mode:                           Interactive only
Task To Run:                          C:\W14\sallyport.exe agent -transport streamable-http -config C:\W14\agent.toml
Schedule Type:                        At system start up
exec=C:\W14\sallyport.exe
args=agent -transport streamable-http -config C:\W14\agent.toml
logon_type=Interactive
run_level=Limited
trigger=MSFT_TaskBootTrigger
```

The registered task started (`SUCCESS: Attempted to run the scheduled task
"WinRdpMCP".`, `run_rc=0`), the loopback health endpoint answered
`health_status=200` / `health_body={"status":"ok"}`, and an MCP `initialize`
POST to `/mcp` answered 200:

```text
event: message
data: {"jsonrpc":"2.0","id":1,"result":{"capabilities":{"logging":{},"tools":{"listChanged":true}},"protocolVersion":"2025-11-25","serverInfo":{"name":"sallyport","version":"702d919f709c463f19e40ef74ff1041c"}}}
```

**Element 10 — proven** (job `40-agent-launch-probe.cmd`, rc 0; stdout, stderr,
rc and meta archived as `evidence/r7-10-launch-probe-j40.*`). The probe ran the
freshly staged binary and reproduced the controller's launch shape:

```text
sha256=56524c5072dbc35402ae3102f500c7e78664b216d7b7961c012fcdc684d2184f
build=56524c5072dbc354
help_rc=0
launch_rc=2
agent_rc=2
agent_help_rc=0
sallyport: unknown command "--transport"
sallyport agent: an explicit -config path is required
```

**Element 11 — proven for the fixture and task, teardown withheld at that point**
(job `50-fixture-cleanup.cmd`, rc 0, `cleanup_rc=0`). The task was `Running`
before cleanup; the job stopped the process it had started
(`stopping_pid=8980`), deleted the task (`delete_rc=0`), deleted the fixture
tree and reported `W14 ABSENT`. Independent WinRM checks after the job, not the
job's own claims:

```text
if exist C:\W14 … → W14_ABSENT
schtasks /query /tn WinRdpMCP → TASK_ABSENT
Get-Process -Name sallyport,win-rdp-mcp → NO_SALLYPORT_OR_WINRDP_PROCESS
Get-NetTCPConnection -LocalPort 8090 -State Listen → 8090_CLOSED
```

Teardown and disk-return were still withheld at the time of run 7, at the
owner's instruction: the guest container, its disk and the evidence remained in
place, and the fixture files (`small.txt`, `large.bin`, `large5.bin`) were gone
by design with the smoke sequence's last step. Both were closed after run 8 —
see the element-11 teardown section.

### Run 7 gate stages at `e470b4e`

The eight required stages were each invoked separately against the run-7 tip,
with the PR #42 merge as the diff anchor and the mandated scratch caches:

```sh
SALLYPORT_BASE_REF=207fcd79c8488ce4a548001f9b05b2da5be96e2a \
TMPDIR=/home/whoami/.cache/sallyport-w14-vm-go/tmp \
GOCACHE=/home/whoami/.cache/sallyport-w14-vm-go/build \
./scripts/gates/all.sh <stage>
```

| Stage | Exit | Recorded line |
| :-- | :-- | :-- |
| `format` | 0 | `gate: format PASS (386 Go files)` |
| `whitespace` | 0 | `gate: base diff checked against 207fcd79…`; `gate: whitespace PASS` |
| `vet` | 0 | `gate: native vet`, `gate: windows/amd64 vet`, `gate: windows/386 vet`, `gate: windows/arm64 vet`; `gate: vet PASS` |
| `lint` | 0 | `gate: lint PASS (golangci-lint 2.15.0)` |
| `imports` | 0 | `ok github.com/4q4r/sallyport/tests/imports 0.018s`; `gate: imports PASS` |
| `unit` | 0 | every package `ok`; `gate: unit PASS` |
| `race` | 0 | `gate: fixture agent PASS (controlled production route, production adapter excluded)`; `gate: race PASS` |
| `provenance` | 1 → 0 | First run failed only on the modified `docs/platforms.md` record (`destination_hash_mismatch`); after `provenance refresh --date 2026-12-15 --note "W14 run 7: record the run-7 element re-proof and the run-7 gate stages."` the stage passed: `tracked=508 records=508 non-self=507 destination-hashed=507 sources=143: PASS` |

Windows cross-builds from the same tip:

| Build | Exit | Recorded line |
| :-- | :-- | :-- |
| `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...` | 0 | no output |
| `GOOS=windows GOARCH=386 CGO_ENABLED=0 go build ./...` | 0 | no output |

Raw stage logs live under
`~/.cache/sallyport-w14-vm-host/evidence/gates-r7/`; the provenance
pre-refresh failure is kept as `provenance-prerefresh.log`.

Not claimed by run 7: element 11 teardown and disk-return (closed later by the
controller's teardown, below); Windows arm64 native execution (compiled only);
Windows Server 26100 / issue 27; the DACL/ACL refusal branches, reparse-point
rejection and the `ReplaceFileW` failure policy. The agent's post-join cleanup
error recorded above is fixed by `8e33b7c` (PR #43) and re-proved in run 8
below.

### Run 8 at `9405ae4` — element 8 re-proved, and the agent-shutdown cleanup defect closed

Run 8 re-proves element 8 (close/join) together with the Windows agent-shutdown
defect that run 7 recorded: after the agent joined, cleanup of its private roots
failed with a Windows sharing violation and left one empty
`sallyport-output-<generation>-<hex>` / `sallyport-input-<generation>-<hex>` pair
in `%TEMP%` per agent start. The defect is fixed by `8e33b7c` (PR #43):
`(*Root).Cleanup` now closes the root handle *before* `os.Remove` on the
directory, and the ordering is pinned by a regression test through a
`removeRootDir` seam. Run 8 sits on
`9405ae48be62ed56219b32741ca6b54319030f47`, whose
`git diff --name-only 8e33b7c..HEAD -- internal/ cmd/ tests/` is empty, so the
code under test is exactly the post-#43 tree.

Both binaries were rebuilt from this tip (`vcs.modified=false`) instead of
reusing the run-7 artifacts: controller `sallyport` SHA-256
`9c4523673cb250a61c3db68fa703a3a187a305c6e27c479566f402fcb19658e9`, agent
`win-rdp-mcp.exe` SHA-256
`ab5c6c2f29f17efec51e3c7c67d94318996839eb9fe91edef65e00ad113b28e4`, agent build
id `ab5c6c2f29f17efe` (first 16 hex characters of the agent digest). The agent is
copied byte-identically to `shared/bin/sallyport-windows-amd64.exe` (`cmp`
clean, 24,002,560 bytes) and the guest derives the same build from
`Get-FileHash`. Every managed reply after the agent joined reported
`binding.agent_generation: ab5c6c2f29f17efe`. During the run the guest was the
preserved `sallyport-w14-windows` container; this session did not restart, pause
or tear it down (it was observed absent afterwards — see the end of this
section).

| Element / probe | Scenario / job | Exit | Wire state | Decisive evidence |
| :-- | :-- | :-- | :-- | :-- |
| 8 | `r8-08-close-join` (`08-close-join`) | 0 | connect `ready`; `rdp_snapshot` `completed`; `rdp_get_system_info` `completed`; close `completed` | agent log `info.server_started` → `info.server_stopped`; **no `cleanup:` line**; pid `6904` |
| cleanup, RDPVC shape | `r8-08b-rdpvc`, `r8-08c-share-redirect`, `r8-08d-share-redirect`, `r8-08b2-rdpvc-midflight` | 0, 0, 0, 1 | connect `ready`; info `completed`; close `completed` | `%ERRORLEVEL%` exit file per probe; stderr 258 bytes when the teardown race was won, 377 bytes when it was lost (exit 1); **no `cleanup:` line in any of them**; `TOTAL=80` before and after |
| cleanup, stdio shape | jobs `r8s1-stdio-hold.cmd` and `r8s2-stdio-eof.cmd` | 0 | not applicable: session 0, no RDP session | pair `94687c42` observed at `TOTAL=82`, absent at `TOTAL=80`; exit file `0` |

**Element 8 — proven** (`r8-08-close-join`, rc 0, 6/6 ledger steps). The connect
returned `state: ready`, the in-session `rdp_get_system_info` completed against
`agent_generation ab5c6c2f29f17efe`, and `rdp_close` returned
`"state":"completed"` while the agent was joined:

```json
{"binding": {"agent_generation": "ab5c6c2f29f17efe",
             "connection_id": "73829df8da7bc2e877f2519b96f3594e",
             "server_generation": "78b880ef668011a74fec044958a5e691",
             "target_id": "win",
             "target_ref": "b68dd8cf37be2ccef6db6b8a81cfe6d6"},
 "blocked_reason": "", "retry_exhausted": false,
 "state": "completed", "state_lost": false}
```

The in-session task record and its payload, quoted from the ledger:

```text
state: completed · agent_generation: ab5c6c2f29f17efe · category: query
[task:be9ac0f1e540ddc24ebc3617a5279973] [task:a539b6bb03b77657188f761e19f1efa7] **win-rdp-mcp:** 0.3.1
**System:** Microsoft Windows 11 Enterprise Evaluation 24H2 (x86_64)
**Uptime:** 17h45m54s (boot: 2026-12-14 08:06)
```

The archived agent log (`r8-08-close-join-agent.err`, 377 bytes) records the
join and the stop, and carries no `cleanup:` line:

```text
{"ts":"2026-12-15T09:52:53.0922443Z","level":"info","code":"info.server_started","reference":"8826a53ac63bafff4ba3a0e2441ef989"}
{"ts":"2026-12-15T09:52:53.7941594Z","level":"info","code":"info.server_stopped","reference":"8826a53ac63bafff4ba3a0e2441ef989"}
sallyport agent: reading from the controller: reading the virtual channel: No process is on the other end of the pipe.
```

The third line is quoted as observed and is not new: run 7's log carried it too.
It is the channel teardown race, not a cleanup failure — `app.Main` prints it
from `runErr` (no `cleanup:` prefix) and returns 1 when it is what ends the serve
loop, while a `closeErr` prints with the `cleanup:` prefix. Scenario 08 launches
the agent detached (`Start-Process`), so that instance's exit code is not
observable. The race was sampled deliberately in the foreground: `08c` and `08d`
won it and exited 0, and `08b2` — the same launcher, but with the agent left
idle in the channel read for 15 s before the close — lost it, printed the line
above and exited **1**, still with no `cleanup:` line and no leftover pair. That
is the one non-zero exit in run 8, it is measured rather than inferred, and it
belongs to the pre-existing teardown race, not to the fixed cleanup path.

**The teardown race now has a code fix, not a new run.** The race was in the
controller: `rdpSession.stop` closed the RDP transport without telling the agent
first, so an agent that was still reading the channel saw a transport failure
instead of a retirement. The controller now sends the protocol bye to the
connected agent — `wireBye` when the v1 session is active, the legacy `bye`
otherwise — and waits a bounded `agentChannelCloseWait` for the agent to detach
before closing the transport (`retireAgent` in
`internal/rdp/controller_session.go`). Linux unit tests serve a real
`ServeAgentChannel` over an in-memory channel and cover all three paths: a v1
agent observes a version-1 bye and its serve loop returns nil, a legacy agent
observes the legacy bye and returns nil, and a session with no attached agent
sends nothing. The run-8 transcript and exit codes above stand exactly as
recorded; this is a code fix proven on Linux, not a native Windows re-proof, so
the Windows behaviour still awaits a new guest run.

**Agent-shutdown cleanup — proven in both shapes.** The run-7 signature was one
`cleanup:` line per root plus one leftover pair per agent start. Run 8 measures
the count of `C:\Users\sallyport\AppData\Local\Temp\sallyport-*` directories
before and after, with a measure-only probe that deletes nothing:

| Point | `TOTAL` | Generation pairs |
| :-- | :-- | :-- |
| before any run-8 agent (`r8-00`) | 80 | 40 pairs, every one `entries=0 bytes=0`; newest created `2026-12-15T08:45:51Z` |
| after element 8, `08b`, `08c` and `08d` (`r8-02`) | 80 | identical name set to the start; nothing created in the `09:5x` window |
| stdio shape, mid-flight (`r8-03`) | 82 | this run's own pair: `sallyport-output-94687c42-64964dbb49296f63`, `sallyport-input-94687c42-18f788c9708edef0` |
| after that instance (`r8-04`) | 80 | generation `94687c42` absent; name set identical to the start |
| after the EOF instance (`r8-06`) | 80 | generation `5faf92b6` absent; the same 40 pairs as the start |
| RDPVC shape, mid-flight (`08b2`) | 82 | this run's own pair: `sallyport-output-c082c88e-1dc91f4f3384949c`, `sallyport-input-c082c88e-6e1fe9a3c20ad2c3` |
| after that instance (`08b2`) | 80 | generation `c082c88e` absent; name set identical to the start |

The mid-flight observations are what make "no new pair" a measurement rather than
an absence: in each shape the pair exists while the agent serves (`TOTAL=82`) and
its generation is the same value the agent logs as its own `reference`
(`94687c427dec5e2f8c8412592c457d58`, `c082c88e9aa69fe343e9dec8e50915cd`), so the
directories are provably the agent's and provably gone afterwards. The other four
RDPVC instances created and removed their pairs inside their serving windows, so
no directory ever carries those generations; they are visible only in the agent
logs (`8826a53a`, `8581337f`, `f7d166be`, `7fcaba09`). The 80 pre-existing
directories belonged to the disposable guest and were left untouched.

Exit codes are measured, not inferred. `Start-Process -PassThru` returns a null
`ExitCode` on this guest — verified against a `cmd /c exit 7` control — so every
exit below comes from a foreground batch that writes `%ERRORLEVEL%` to a file on
the share:

| Shape | Launcher | Exit | stderr |
| :-- | :-- | :-- | :-- |
| RDPVC, `%TEMP%` redirects | `r8-rdpvc-launch.cmd` (`08b`) | 0 | 258 bytes: `info.server_started` → `info.server_stopped` |
| RDPVC, share redirects | `r8-08c-launch.cmd` (`08c`) | 0 | 258 bytes, same two lines |
| RDPVC, share redirects, repeat | `r8-08d-launch.cmd` (`08d`) | 0 | 258 bytes, same two lines |
| RDPVC, share redirects, 15 s idle | `r8-rdpvc-launch.cmd` (`08b2`) | 1 | 377 bytes: the two lifecycle lines plus the teardown-race line; no `cleanup:` |
| stdio, session 0, stdin held open | `r8s1-stdio-hold.cmd` | not taken (its purpose is to name the pair) | 258 bytes, no `cleanup:` |
| stdio, session 0, stdin at EOF | `r8s2-stdio-eof.cmd` | 0 | 258 bytes, no `cleanup:` |

`08c`, `08d` and `08b2` are the same launcher shape sampled three times. The
stock scenario 08 launches the agent detached with the Samba share as its stderr
target, which hides the exit code, so `08c` reproduces that launcher shape in the
foreground, `08d` repeats it, and `08b2` repeats it while an inserted host step
lists `%TEMP%` mid-flight. `08c` and `08d` won the teardown race and exited 0;
`08b2` lost it and exited 1, with the pair named at `TOTAL=82` and absent at
`TOTAL=80` — the same probe, and the only difference from `08d` is 12 extra
seconds of the agent sitting idle in the channel read. One archiving slip
happened between the first two, recorded in
`evidence/r8/r8-archiving-note.md`: 08d's archiving step reused 08c's
destination names, so the files were relabeled to `r8-08d-agent.*`, and 08c's
own values (exit `0`, `2026-12-15T09:56:48.4660808Z`, 258-byte stderr with
reference `f7d166be…`) are preserved verbatim in its ledger and in that note. No
run-4/5/6/7 artifact was touched.

Guest state at the end of run 8. The full cleanliness probe (`r8-07`, taken
`2026-12-15T10:03:03Z`, after the stdio EOF instance and before `08b2`) reported
`ROOTS=80`, `NONEMPTY_ROOTS=0`, `SALLYPORT_FILES=0`, `AGENT_PROCS=0`,
`SallyportRunner` `Ready`, the `WinRdpMCP` task absent, port 8090 closed and
`C:\W14` absent. After `08b2` only the directory count and the name set were
re-measured (`r8-08`, `TOTAL=80`, byte-identical name list to the baseline); the
rest of that state was not re-probed in that window. Seven probe files
(`r8-rdpvc.*`, `r8s1.*`, `r8s2.*`, `r8s2-empty.txt`) were present in the guest
`%TEMP%`; they are the probes' own redirect targets, reported and not deleted.

After the run the controller tore the guest down at `2026-12-15T10:12:58Z` (see
"Element 11 — teardown and disk-return" below), which is why the following
observation finds it gone: at `2026-12-15T10:39:25Z` `docker ps -a` listed no
containers at all (`Containers=0`, daemon 29.10.1), `docker inspect
sallyport-w14-windows` answered `no such object`, nothing listened on
`127.0.0.1:5985`, `3389` or `8006`, and the runtime root held only `config/`,
`credentials.env`, `evidence/` and `iso/` — `storage/` and `shared/` were gone.
The run-8 worker neither started, stopped, removed nor tore the guest down; the
removal is the controller's teardown, and this observation is independent
corroboration of its post-state. The probe records under `evidence/` are the
last observations of that guest.

### Run 8 gate stages at `9405ae4`

The eight required stages were each invoked separately against the run-8 tip,
with the PR #42 merge as the diff anchor and the mandated scratch caches:

```sh
SALLYPORT_BASE_REF=207fcd79c8488ce4a548001f9b05b2da5be96e2a \
TMPDIR=/home/whoami/.cache/sallyport-w14-vm-go/tmp \
GOCACHE=/home/whoami/.cache/sallyport-w14-vm-go/build \
./scripts/gates/all.sh <stage>
```

| Stage | Exit | Recorded line |
| :-- | :-- | :-- |
| `format` | 0 | `gate: format PASS (386 Go files)` |
| `whitespace` | 0 | `gate: base diff checked against 207fcd79…`; `gate: whitespace PASS` |
| `vet` | 0 | `gate: native vet`, `gate: windows/amd64 vet`, `gate: windows/386 vet`, `gate: windows/arm64 vet`; `gate: vet PASS` |
| `lint` | 0 | `gate: golangci-lint 2.15.0 at /home/whoami/go/bin/golangci-lint (required >= 2.15.0)`; `gate: lint PASS (golangci-lint 2.15.0)` |
| `imports` | 0 | `ok github.com/4q4r/sallyport/tests/imports 0.014s`; `gate: imports PASS` |
| `unit` | 0 | every package `ok`; `gate: unit PASS` |
| `race` | 0 | `gate: fixture agent PASS (controlled production route, production adapter excluded)`; `gate: race PASS` |
| `provenance` | 1 → 0 | The first run failed only on the modified `docs/platforms.md` record (`destination_hash_mismatch`); after `provenance refresh --date 2026-12-15 --note "W14 run 8: record the element-8 re-proof, the agent-shutdown cleanup fix and the run-8 gate stages."` the stage passed |

Windows cross-builds from the same tip:

| Build | Exit | Recorded line |
| :-- | :-- | :-- |
| `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...` | 0 | no output |
| `GOOS=windows GOARCH=386 CGO_ENABLED=0 go build ./...` | 0 | no output |

Raw stage logs live under
`~/.cache/sallyport-w14-vm-host/evidence/gates-r8/`.

### Element 11 — teardown and disk-return, measured by the controller (2026-12-15)

Element 11 is the only element the operator runs could not close, because
`scripts/smoke/smoke.sh teardown` destroys the guest and is reserved to the
controller. Run 8 closed its first half — the fixture cleanup, proven in both
agent shapes above. The second half was executed by the controller after run 8
had pushed `600e72d`. The disk, storage, ISO and image figures below come from
the harness's own `pre-teardown` and `teardown` records. The container, volume
and network state at teardown time comes from the harness's stdout during the
same run, not from those records: at this commit `cmd_teardown` took its
pre-record *after* `$COMPOSE down`, so the record cannot show the container it
removes. That ordering defect is fixed in this PR (`scripts/smoke/smoke.sh`),
but the guest is gone, so the 13:12:52 container state remains an observation
rather than a recorded fact.

Printed on stdout by that run; `record` archives only its own block, so this
transcript is an observation rather than a record:

```text
$ ./scripts/smoke/smoke.sh teardown        # exit 0
 Container sallyport-w14-windows Stopped
 Container sallyport-w14-windows Removed
 Network sallyport-w14_default Removed
```

Before and after, from `evidence/pre-teardown-20261215T101252Z.log` and
`evidence/teardown-20261215T101258Z.log`:

| Point | Free on `/` | `$ROOT/storage` | `$ROOT/iso` | `$ROOT/shared` | Container / volume / network / image |
| :-- | :-- | :-- | :-- | :-- | :-- |
| pre-teardown (13:12:52+03:00) | 113G (88% used) | 13G | 5.1G | 46M | `dockurr/windows:latest` present (recorded); `sallyport-w14-windows` and `sallyport-w14_default` present at that moment, observed in the run's stdout — the container's age is ≈18 h from `pre-up-20261214T160653Z` and run 8's `17h45m54s` uptime, not from the record |
| post-teardown (13:12:58+03:00) | 131G (86% used) | ABSENT | 5.1G freed; `custom.iso` ABSENT, the `iso/` directory itself kept with its fetch logs | ABSENT | no sallyport container, volume, network or image |

That is an **18G df delta**, which matches the 13G of guest storage plus the
5.1G ISO file; the `dockurr/windows` image layers are freed too but were not
measured separately, so no split between them is claimed. The post-state
record also lists the full `docker ps -a`, `docker images`, `docker volume ls`
and `docker network ls` output, and none of them contains a `sallyport` entry.

What was deliberately kept: `$ROOT/evidence` (382M — every run's ledgers, raw
probe output, the `r8/` and `diag-w14-cleanup/` trees, the gate logs and the
built binaries' identity records) and `$ROOT/config` with the 61-byte
`credentials.env` of the now-removed guest. Deleting evidence, VM storage or
credentials is not part of a teardown and was not done. The host tree after
teardown is 382M: `$ROOT/evidence`, `$ROOT/config` with the guest credential
file, and `$ROOT/iso` holding the ISO fetch logs.

**Element 11 — proven**: run 8's cleanup in both shapes (pair observed at
`TOTAL=82` with the agent's own generation, absent at `TOTAL=80`, name set
identical to the 80-directory baseline), the teardown above, and the 18G
disk-return measurement. The preserved guest no longer exists, so no further
Windows run is possible without a fresh `smoke.sh cmd_up`, which stays behind
the 4,096,000 kB `MemAvailable` gate and outside this campaign.
