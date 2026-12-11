# Sallyport: RDP foundation

## Current scope

This module is a characterization import of the existing RDP implementation
with an executable wrapper. `cmd/sallyport` builds the `sallyport` command,
which calls the exported `rdp.Main` entrypoint. It is not yet the unified MCP
application: there is no SSH implementation, shared backend API, unified
configuration, job spool, or new MCP registry. Do not infer those contracts
from the copied legacy code.

The broader architecture and detailed parameter contracts are maintained by
the architecture owner in the sibling workspace `../docs/`.

## Provenance and source boundaries

- Keep the sibling `../ssh-mcp` and `../win-rdp-mcp` checkouts immutable.
- `provenance.json` maps every imported file to its exact source snapshot and
  hashes, and classifies new files. `go run ./cmd/provenance verify --source
  win-rdp-mcp=<dir> --source ssh-mcp=<dir>` is the provenance gate; use `add`
  for new tracked files and `refresh --date/--note` for changed ones, never hand
  edits that rewrite or reorder history.
- Preserve LICENSE, LICENSES, inline attributions, nested license files, build
  tags and platform-specific assembly.
- Retained `internal/rdp/main.go`, configuration, tool schemas and package.json
  describe the upstream implementation for characterization, not the future
  product interface or release metadata. No npm command is part of this module.
- The e2e-tagged test builds the `cmd/sallyport` package as the Windows agent.
  It remains excluded from default checks and requires an explicitly
  authorized live Windows target.

## Engineering and verification

Use the installed Go 1.27 toolchain, module `github.com/4q4r/sallyport`, and the reviewed
dependency versions. Changes to dependencies or shared contracts require the
architecture owner's scope. Keep changes minimal and behavior-preserving until
the relevant follow-on wave explicitly changes behavior.

Run formatting, module download/tidy, native tests/vet/build and race checks for
the affected scope. Compile Windows amd64 and 386, including test binaries.
Raw Windows cross-vet must pass with all default analyzers on amd64 and 386.
Clipboard HGLOBAL bytes are copied through the Win32 process-memory API, so no
syscall-returned uintptr is converted to unsafe.Pointer and no unsafeptr
exception is needed.

Keep GOCACHE, GOMODCACHE, GOTMPDIR and test temporary files under `.cache/`.
Do not delete shared caches or other projects. Inspect inherited RDP environment
variables and user configuration before tests; ordinary tests must not enter
TestMain's server mode accidentally.

Default bootstrap tests may use in-memory transports, test scratch files and
the local stdio subprocess smoke. Do not select the e2e tag, contact a live RDP
target, run benchmarks/load/profiling, or execute desktop/system mutation tools
as a bootstrap check. Later runtime gates have their own authorized boundaries.

Report Linux runtime evidence, Windows compilation and unverified Windows
runtime separately. Use real exit statuses and retain complete failure logs.
Branch pushes and pull requests follow the repository review flow. Deployment,
publication and release remain separate owner decisions.
