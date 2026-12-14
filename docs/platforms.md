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

| Target (`GOOS`/`GOARCH`/`GOARM`) | Product build | Compiled test binaries | Execution evidence | Status |
| :-- | :-- | :-- | :-- | :-- |
| `linux/amd64` | PASS | 29 native test binaries | Product `health` exit 0 and `--help` exit 0; compiled `rdp.test` focused frame test PASS | **EXECUTED NATIVELY** |
| `linux/arm64` | PASS | not compiled | No arm64 runner and no `qemu-aarch64` on the host | **COMPILED ONLY** (execution unavailable) |
| `linux/arm` (`GOARM=7`) | PASS | not compiled | No arm runner and no `qemu-arm` on the host | **COMPILED ONLY** (execution unavailable) |
| `darwin/amd64` | PASS | not compiled | No macOS runner on this host | **COMPILED ONLY** (execution unavailable) |
| `darwin/arm64` | PASS | not compiled | No macOS runner on this host | **COMPILED ONLY** (execution unavailable) |
| `windows/amd64` | PASS | 29 Windows test binaries | No Windows runner, no Wine, and no authorized Windows target in this pass | **COMPILED ONLY** (native execution not attempted) |
| `windows/arm64` | PASS | 29 Windows test binaries | No Windows arm64 runner or emulator | **COMPILED ONLY** (native execution not attempted) |
| `windows/386` | PASS; retained target | 29 Windows test binaries | No Windows 32-bit runner or emulator | **COMPILED ONLY** (native execution not attempted) |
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

- Product targets: 8 total. **1 executed natively** (`linux/amd64`),
  **7 compiled only**.
- Native Windows product targets: 3 total (`windows/amd64`, `windows/arm64`,
  `windows/386`). **0 executed**, 3 compiled only.
- Test-only target: `linux/386` **executed natively** through the focused frame
  test. No `linux/386` product binary is claimed.
- Test-binary compilation: 4 sets of 29 = **116 test binaries** built
  (`tests-native`, `tests-windows-amd64`, `tests-windows-386`,
  `tests-windows-arm64`).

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
A failed or unavailable 386 execution is reported as unexecuted. The target is
never removed to make the matrix look green.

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

## Native Windows, WTS and RDPVC: unproven on this host

No native Windows execution was attempted in this pass. The following paths
compile for Windows but were not executed on Windows, so they remain unproven:

- **Agent transport and WTS channel.** `sallyport agent --transport rdpvc`
  enters `RunAgentChannel`, which validates mode/build and delegates to the
  native opener (`internal/rdp/agent_channel.go:42-50`). The Windows opener calls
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
  `internal/rdp/tiers.go:14-15,24`. Their native Windows filesystem/runtime paths
  were not executed.

Windows compilation, `go vet` for Windows, and test-binary compilation are not
substitutes for this list. A Windows 10/11 result would also not close the
Windows Server 26100 compatibility risk (`docs/plans/full-implementation-plan.md:424`).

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
