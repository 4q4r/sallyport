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
| Go toolchain used by the gates | `go1.27.5-X:nodwarf5 linux/amd64` | `go version`; `scripts/gates/lib.sh:25` fixes `GOTOOLCHAIN=local` |
| Declared module requirements | `go 1.27`, `toolchain go1.27.4` | `go.mod:3-5` |
| CGO | disabled for every build in the matrix | `scripts/gates/crossplatform.sh:11` |
| Build flags | `-trimpath` | `scripts/gates/crossplatform.sh:40-42` |
| Emulation/foreign-runtime tooling | `qemu-aarch64`, `qemu-aarch64-static`, `qemu-arm`, `qemu-arm-static`, `qemu-i386`, `wine`, `wine64` are all absent from the host | `command -v` for each name |

The gate builds the product command `./cmd/sallyport` for the eight G7 targets,
then compiles test binaries for Windows amd64/386/arm64 and the native host
(`scripts/gates/crossplatform.sh:47-76`). It finally attempts the linux/386
frame test (`crossplatform.sh:78-94`). The matrix has no macOS, Windows, arm64
or arm runner on this host, and no emulator is installed, so those executions
are unavailable rather than skipped for convenience.

## Target matrix

The exact build commands are the two branches of `build()` in
`scripts/gates/crossplatform.sh:39-43`:

```sh
GOOS=<os> GOARCH=<arch> go build -trimpath -o <artifact> ./cmd/sallyport
GOOS=<os> GOARCH=<arch> GOARM=<arm> go build -trimpath -o <artifact> ./cmd/sallyport
```

| Target (`GOOS`/`GOARCH`/`GOARM`) | Product build | Compiled test binaries | Execution evidence | Status in this pass |
| :-- | :-- | :-- | :-- | :-- |
| `linux/amd64` | required | native test binaries | Native execution on this host is possible; artifact and test execution are recorded in the evidence log below | NOT YET EXECUTED in this pass (gate run pending) |
| `linux/arm64` | required | not compiled | No arm64 runner and no `qemu-aarch64` on the host | COMPILED ONLY (build pending in this pass; execution unavailable) |
| `linux/arm` (`GOARM=7`) | required | not compiled | No arm runner and no `qemu-arm` on the host | COMPILED ONLY (build pending in this pass; execution unavailable) |
| `darwin/amd64` | required | not compiled | No macOS runner on this host | COMPILED ONLY (build pending in this pass; execution unavailable) |
| `darwin/arm64` | required | not compiled | No macOS runner on this host | COMPILED ONLY (build pending in this pass; execution unavailable) |
| `windows/amd64` | required | Windows test binaries | No Windows runner, no Wine, and no authorized Windows target in this pass | COMPILED ONLY (build pending in this pass; native execution not attempted) |
| `windows/arm64` | required | Windows test binaries | No Windows arm64 runner or emulator | COMPILED ONLY (build pending in this pass; native execution not attempted) |
| `windows/386` | required; retained target | Windows test binaries | No Windows 32-bit runner or emulator | COMPILED ONLY (build pending in this pass; native execution not attempted) |
| `linux/386` (test-only, not a product target) | not built | 386 test binary produced by `go test` | This host may execute 32-bit binaries natively; the gate attempts the focused frame test | NOT YET EXECUTED in this pass (gate run pending) |

Status vocabulary used by this document:

- **EXECUTED NATIVELY** — the produced artifact or test binary ran on the
  matching operating system and architecture.
- **EMULATED** — the binary ran through a named emulator; this is never native
  evidence for the target platform. No emulator is installed on this host.
- **COMPILED ONLY** — the build succeeded, but the binary was not executed on
  its target platform.
- **NOT ATTEMPTED** — the build or the execution was deliberately not
  performed, with the reason stated.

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

Accordingly, a failed or unavailable 386 execution is reported as unexecuted.
The target is never removed to make the matrix look green.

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

What it does not prove: native 32-bit Windows runtime behavior, Windows API
calls, the WTS channel, or any RDP interoperability. It proves the portable
frame-length comparison on a 32-bit Go target.

## Native Windows, WTS and RDPVC: unproven on this host

No native Windows execution was attempted in this pass. The following paths
compile for Windows but were not executed on Windows, so they remain unproven:

- **Agent transport and WTS channel.** `sallyport agent --transport rdpvc`
  enters `RunAgentChannel`, which validates mode/build and delegates to the
  native opener (`internal/rdp/agent_channel.go:36-42`). The Windows opener calls
  `WTSVirtualChannelOpenEx`, queries the channel file handle with
  `WTSVirtualChannelQuery`, and creates the overlapped I/O events
  (`internal/rdp/agent_channel_windows.go:42-57`). None of this ran on Windows.
- **DACL/ACL read and enforcement paths.** The credential, diagnostics and
  private-filesystem adapters inspect owner/DACL security descriptors and reject
  non-private custody (`internal/credential/credential_platform_windows.go:60-119`,
  `internal/diagnostics/diagnostics_platform_windows.go:56-124`,
  `internal/privatefs/platform_windows.go:61-159`). Not executed on Windows.
- **Reparse points.** The private filesystem rejects symbolic links and reparse
  points on Windows (`internal/privatefs/privatefs.go:33`,
  `internal/privatefs/platform_windows.go:166-203`). Not executed on Windows.
- **`ReplaceFileW`.** Atomic replacement on Windows goes through
  `ReplaceFileW` and a dedicated failure-code policy
  (`internal/privatefs/platform_windows.go:15,278-306`,
  `internal/privatefs/replace_error.go`). Not executed on Windows.
- **`GetSystemInfo`, `FileList`, `FileRead`.** These agent-backed tools are
  registered in `internal/rdp/tools.go:57,63,65` and grouped in
  `internal/rdp/tiers.go:14-15`. Their native Windows filesystem/runtime paths
  were not executed.

Windows compilation, `go vet` for Windows, and test-binary compilation are not
substitutes for this list. A Windows 10/11 result would also not close the
Windows Server 26100 compatibility risk (`docs/plans/full-implementation-plan.md:424`).

## G9 status

**G9 UNSATISFIED.**

A bounded, non-destructive Windows 10/11 smoke was not possible because the
required external inputs are absent. The exact needed target is the one listed
by the campaign:

- a Windows 10/11 project target profile: host and port;
- an account/domain and a protected source for its password;
- an approved TLS anchor or certificate pin;
- a disposable fixture path and size for the paged file-transfer/cleanup check.

Source: `docs/plans/full-implementation-plan.md:421`, outside this repository.
The task contract also requires recording the Windows edition/build/architecture
first, then certificate policy/connection, read-only snapshot, agent
bootstrap/reconnect, `GetSystemInfo`, `FileList`, a small `FileRead`, and paged
fixture cleanup (`docs/plans/tasks/W14-platform-provenance.md:29-39`). None of
that was executed.

## Evidence log

Exact commands, exit statuses and raw output are appended below by the gate run.
Until a command appears with its output, its cell above remains pending or
unexecuted.
