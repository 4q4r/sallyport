# Remote Any MCP — RDP foundation

![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)
![License](https://img.shields.io/badge/license-GPL--3.0--only-blue)
![Stage](https://img.shields.io/badge/stage-RDP%20bootstrap-orange)

This separate Go module contains a traceable, buildable import of the RDP
implementation. It establishes a characterization baseline for later SSH/RDP
composition. There is no unified application or executable entrypoint yet.

## Contents

- [Scope and layout](#scope-and-layout)
- [Build and local checks](#build-and-local-checks)
- [Platform evidence](#platform-evidence)
- [Preserved legacy behavior](#preserved-legacy-behavior)
- [Provenance and licenses](#provenance-and-licenses)

## Scope and layout

```mermaid
flowchart LR
    U[win-rdp-mcp snapshot] --> R[internal/rdp]
    U --> G[internal/grdp]
    U --> D[internal/rdpdr]
    R --> G
    R --> D
    P[provenance.json] -. source paths and hashes .-> R
    P -. source paths and hashes .-> G
    P -. source paths and hashes .-> D
```

- `internal/rdp`: former top-level RDP source/tests, moved to package `rdp`.
- `internal/grdp`: retained RDP protocol, codecs, TLS/NTLM and virtual channels.
- `internal/rdpdr`: retained redirected-drive implementation and tests.
- `internal/rdp/tools.json`, `package.json` and `win-rdp-mcp.example.toml`:
  unchanged upstream embedded resources and configuration test fixture.
- `LICENSE`, `LICENSES/`, `NOTICE`, `provenance.json`: retained notices and exact
  source mapping.

SSH code, shared backend interfaces, strict unified TOML, asynchronous jobs/FIFO
spool, the integrated MCP registry, connection retries and chunk transfer are
follow-on work owned by the broader implementation plan. This module does not
claim those behaviors.

## Build and local checks

Use the installed Go 1.27 toolchain (the imported module specifies go1.27.4).
The bootstrap retains the reviewed upstream dependency versions, including the
official MCP Go SDK v1.9.0 and `golang.org/x/crypto` v0.59.0. That crypto version
already subsumes the SSH reference's v0.58.0; SSH-only UI/CLI dependencies are
not needed by this import.

Keep scratch and downloaded modules within this project:

```sh
mkdir -p .cache/go-build .cache/go-mod .cache/go-tmp .cache/test-tmp
export GOCACHE="$PWD/.cache/go-build"
export GOMODCACHE="$PWD/.cache/go-mod"
export GOTMPDIR="$PWD/.cache/go-tmp"
export TMPDIR="$PWD/.cache/test-tmp"
export GOWORK=off GOTOOLCHAIN=local GOENV=off

go mod download
go mod tidy
go mod verify
gofmt -l internal
go test -count=1 ./...
go vet ./...
go test -race -count=1 ./...
go build ./...
```

The formatting gate requires empty `gofmt -l` output. Before tests, ensure
`WIN_RDP_MCP_SMOKE_SERVER` is absent from the parent environment and there is no
operator `~/.config/win-rdp-mcp/win-rdp-mcp.toml` to affect legacy option tests.
The full bootstrap check logs capture the actual isolated cache/environment
settings; inherited RDP variables were removed from those checks.

The supplemental default `golangci-lint run --no-config ./...` diagnostic is
not clean: it reported 135 issues, versus 134 on the exact unmodified RDP source
copy. The additional finding is the retained `main` function becoming unused in
package `rdp`. Legacy lint cleanup and the eventual command wiring are later
work; no suppression or behavior change hides these findings. Native
`govulncheck ./...` reported no known vulnerabilities for this baseline.

Default tests use local/in-memory transports and scratch files. The stdio smoke
starts a child test executable, checks tool registration, and calls `Wait`.
Do not enable the `e2e` build tag during this bootstrap. The copied remote E2E
requires a standalone agent command that this module does not yet supply.
Benchmarks, load tests, profiling, and live desktop/system operations belong to
later assigned validation waves.

## Platform evidence

The baseline is verified on Linux/amd64. Windows build files and amd64/arm64/386
implementations are retained. Cross-compiling Windows amd64 and 386 packages and
test executables checks compilation only. It does not verify a Windows desktop,
COM/UI Automation, RDP negotiation or controller/agent runtime behavior.

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...
GOOS=windows GOARCH=386 CGO_ENABLED=0 go build ./...
mkdir -p .cache/windows-amd64 .cache/windows-386
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o .cache/windows-amd64/ ./...
GOOS=windows GOARCH=386 CGO_ENABLED=0 go test -c -o .cache/windows-386/ ./...
```

Raw Windows cross-vet runs with all default analyzers (`unsafeptr` included) and
passes on amd64 and 386. The clipboard read copies HGLOBAL bytes through the
Win32 process-memory API instead of converting a syscall-returned `uintptr` to
`unsafe.Pointer`. Native Linux vet also runs with all default analyzers. Windows
10/11 live smoke and Windows Server build 26100 compatibility are unverified by
this bootstrap.

## Preserved legacy behavior

Legacy server/controller functions, tool schemas, option precedence, identities,
version metadata and tests are kept for characterization. They are not the final
product API or configuration. The retained `main` function is an ordinary
unexported function in package `rdp`; no `go run .` launch command exists.

The known upstream audit findings are not repaired by this mechanical import.
No new test double or successful stub replaces a missing implementation.

## Provenance and licenses

RDP source: `stubbedev/win-rdp-mcp` at
`bf2faaf5a7001b420f19259e17f9c627eea0c723`. The GPLv3 license and nested license
are unchanged. The SSH reference at
`672cb2971c470b8ecfc7a7148b9b80261b7b2469` remains separate; its MIT notice is
retained in `LICENSES/ssh-mcp-MIT.txt` before a later SSH import.

`provenance.json` records source paths/commits/SHA-256, destination SHA-256 and
every mechanical modification, plus classifications for new files. The manifest
classifies itself with an explicit self-hash exclusion; the external review
package records its content hash. Preserve inline upstream attribution comments
and dependency license notices as described in `NOTICE`.

The bootstrap uses local `main` and `feat/bootstrap` branches with no remote.
There is no publication, release, deployment or claim of production readiness.
