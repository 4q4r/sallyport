<div align="center">

<h1>🚪 Sallyport</h1>

**One MCP server for SSH hosts and Windows desktops — over stdio, streamable HTTP, or the RDP session it controls.**

Sallyport is a single Go binary that opens one guarded door from an MCP client to a remote machine. It registers 75 tools: 45 preserved Windows-desktop capabilities and 30 lifecycle tools for SSH connections, jobs, staged uploads, RDP operations and paged output. The same executable runs as an integrated controller, a standalone agent, or an in-session agent pushed through a Windows remote-desktop session. Configuration is one strict TOML file; authorization is per principal and per target; large results are paged rather than truncated.

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![MCP SDK](https://img.shields.io/badge/MCP%20Go%20SDK-v1.9.0-6f42c1?style=for-the-badge)](https://github.com/modelcontextprotocol/go-sdk)
[![Transport](https://img.shields.io/badge/transport-stdio%20%C2%B7%20streamable%20HTTP%20%C2%B7%20RDPVC-2ea44f?style=for-the-badge)](https://modelcontextprotocol.io/)
[![Tools](https://img.shields.io/badge/tools-75%20%2845%20RDP%20%2B%2030%20lifecycle%29-8957e5?style=for-the-badge)](#-mcp-tool-surface)

[![Protocols](https://img.shields.io/badge/protocols-SSH%20%2B%20RDP-0078D4?style=for-the-badge)](#-system-architecture)
[![Acceptance](https://img.shields.io/badge/acceptance-78%20records%20%C2%B7%200%20fail-success?style=for-the-badge)](#-testing-and-acceptance)
[![Provenance](https://img.shields.io/badge/provenance-525%20files%20mapped-6e7781?style=for-the-badge)](#-provenance-and-licensing)
[![Release](https://img.shields.io/badge/release-v0.1.2-2ea44f?style=for-the-badge&logo=github)](https://github.com/4q4r/sallyport/releases/tag/v0.1.2)
[![License](https://img.shields.io/badge/license-GPL--3.0--only-blue?style=for-the-badge)](LICENSE)

[What is Sallyport](#-what-is-sallyport) · [Releases](https://github.com/4q4r/sallyport/releases) · [Architecture](#-system-architecture) · [Quick Start](#-quick-start) · [Tools](#-mcp-tool-surface) · [Configuration](#-configuration) · [Security](#-security-model) · [Platforms](#-platforms) · [Migration](#-migration-from-the-legacy-configuration) · [Provenance](#-provenance-and-licensing)

</div>

---

## 📑 Table of Contents

- [What is Sallyport](#-what-is-sallyport)
- [System architecture](#-system-architecture)
- [Project tree](#-project-tree)
- [Download and install](#-download-and-install)
- [Quick Start](#-quick-start)
- [MCP tool surface](#-mcp-tool-surface)
- [Configuration](#-configuration)
- [Limits and the request envelope](#-limits-and-the-request-envelope)
- [Security model](#-security-model)
- [Platforms](#-platforms)
- [Migration from the legacy configuration](#-migration-from-the-legacy-configuration)
- [Provenance and licensing](#-provenance-and-licensing)
- [Testing and acceptance](#-testing-and-acceptance)
- [Status](#-status)
- [Selected exclusions](#-selected-exclusions)
- [Documentation](#-documentation)
- [License](#-license)

---

## 🚪 What is Sallyport

A *sallyport* is the narrow, guarded gate through which a garrison leaves and re-enters a fortified place. This project applies the name to the one controlled opening an MCP client gets into a remote machine: every call names an explicit principal and an explicit target profile, and every capability is a named tool in one registry.

Sallyport is one executable with three roles:

| Role | Launch line | Transport | Runs on |
| :-- | :-- | :-- | :-- |
| **Integrated controller** | `sallyport serve` | `stdio` or `streamable-http` | Operator machine or a server |
| **Standalone agent** | `sallyport agent` | `stdio` or `streamable-http` | The managed host itself |
| **In-session agent** | `sallyport agent -transport rdpvc -build <16 hex> -config <path>` | RDPVC virtual channel inside an RDP session | Windows desktop, pushed by the controller |

The two MCP-facing roles advertise the same 75-tool registry. What differs is policy: `serve` is the controller and rejects `mode = "local"` target profiles; `agent` accepts remote and local profiles, and the in-session agent receives its effective tool list over the RDPVC channel and answers only for the subset that policy enables. RDP work reaches a Windows desktop either through an RDP connection with an in-session agent, or through a local-target handle when the agent already runs on that desktop. SSH work never uses the desktop channel: the controller dials the SSH host itself.

What ships in this repository:

- **SSH that works and was proven on the wire.** The `internal/ssh` package owns connections, asynchronous jobs, connection loss and ordered resume, staged command uploads, TOFU host-key trust and paged output. The full acceptance ledger is green on the merged tree, including three live rows against a real OpenSSH host (see [Testing and acceptance](#-testing-and-acceptance)).
- **Windows desktop control over RDP.** 45 preserved capabilities — screenshots, pointer and keyboard, PowerShell, files, registry, services, scheduled tasks, event logs, OCR, screen recording — plus the controller-side push of the in-session agent through `cmd /c \\tsclient\mcp\win-rdp-mcp.exe agent -transport rdpvc -build <id> -config \\tsclient\mcp\agent.toml`.
- **One strict configuration surface.** A single TOML file, a single parser, no environment overrides, no flag precedence, no fallback chain. Unknown, duplicate or wrongly typed keys are startup errors.
- **Bounded I/O in both directions.** Large results leave through paged reads with an explicit cursor; large inputs enter through staged, offset-addressed uploads whose commit is the only moment they become usable.
- **Local TOFU trust.** An unknown SSH host key is parked as pending (`[ssh] pending_trust_file` for raw endpoints, `targets.<id>.trust` for profiles) and can only be approved by an explicit local CLI action that presents the fingerprint.
- **Machine-checked provenance and fail-closed gates.** Every tracked file is mapped to a pinned upstream commit or classified as new; the gate runner has 13 stages and no warn-only step.

What this document does **not** claim: results outside the scope recorded in [docs/platforms.md](docs/platforms.md) — native Windows arm64 execution, Windows Server 26100, the Windows refusal branches, the channel teardown race (fixed in code and proven by Linux tests, but not re-run on a native Windows guest) and the other unexecuted surfaces listed there remain unproven; any performance figure; any deployment or production-readiness statement. The `v0.1.2` release publishes the eight product binaries and `SHA256SUMS`; it makes no runtime claim beyond the matrix in `docs/platforms.md`.

## 🏗 System architecture

```mermaid
flowchart TB
    subgraph Client["MCP client"]
        C1["stdio JSON-RPC"]
        C2["Streamable HTTP<br/>/mcp · OAuth bearer or trusted local"]
    end

    subgraph Process["sallyport process — one mode, one transport"]
        Mode["mode: serve or agent<br/>transport: stdio · streamable-http · rdpvc"]
        Config["one strict TOML<br/>immutable per process generation"]
        Policy["access policy<br/>principal × target × tool × credential"]
        Registry["MCP registry<br/>75 tools"]
        SSH["SSH facade<br/>connections · jobs · uploads · trust"]
        RDP["RDP facade<br/>connections · operations · uploads · results"]
        Spool["bounded output spool<br/>paged reads · cursors"]
        Stage["bounded input staging<br/>offset-addressed chunks"]
    end

    subgraph RDPTarget["Windows target"]
        Agent["in-session agent<br/>agent · rdpvc"]
        Desk["interactive desktop session"]
    end

    subgraph SSHTarget["SSH host"]
        Shell["login session<br/>PTY · environment · cwd"]
    end

    C1 --> Mode
    C2 --> Mode
    Config --> Mode
    Mode --> Registry --> Policy
    Policy --> SSH
    Policy --> RDP
    SSH --> Spool
    RDP --> Spool
    Registry --> Stage
    RDP -->|"authenticated RDP + redirected drive mcp"| Agent --> Desk
    SSH -->|"TCP · host glob + resolved-IP pin"| Shell
```

Request flows, numbered:

1. **`serve` over stdio — startup to first call.** The MCP client spawns `sallyport serve -transport stdio -config <file>`. The process loads the one TOML file, derives a 32-hex process generation, opens its private spool and staging roots, builds the access policy and registers all 75 tools. Nothing dials at startup: an RDP or SSH connection is opened by its own `*_connect` call. Stdout carries JSON-RPC only; diagnostics never go to stdout.
2. **`serve` over streamable HTTP.** `-transport streamable-http` binds `server.http.address` (loopback by default). `/mcp` is the transport route and `/health` returns exactly `{"status":"ok"}`. A non-loopback bind requires `network_enabled = true`, both TLS files, and verified resource-server OAuth; `allowed_hosts`, `allowed_origins` and the optional `client_ip_allowlist` are checked before dispatch. The OAuth protected-resource metadata at `oauth.metadata_path` is Bearer-exempt but stays inside the IP allowlist.
3. **RDP desktop path.** `rdp_connect` resolves the target through the policy, negotiates RDP with TLS/NLA, verifies the certificate pin when one is configured, exposes the redirected drive named `mcp`, uploads the agent binary from `targets.<id>.agent.binary`, hashes it into a 16-hex build identity and launches `cmd /c \\tsclient\mcp\win-rdp-mcp.exe agent -transport rdpvc -build <id> -config \\tsclient\mcp\agent.toml` inside the authenticated session. The agent joins an RDPVC virtual channel and answers with exactly the tool names its policy enables. Eight capabilities are driven by the controller itself over RDP — `rdp_snapshot`, `rdp_click`, `rdp_type`, `rdp_move`, `rdp_scroll`, `rdp_shortcut`, `rdp_wait` and `rdp_reconnect_session` — and every other RDP tool is proxied to the in-session agent; a failed launch is a named failure, never a fabricated result.
4. **SSH path.** `ssh_connect` accepts a registered target or an authorized raw endpoint. A hostname must match a `ssh.allowed_hosts` glob and every dialed address must be in the effective `allowed_resolved_ips` set, or any valid resolved address is permitted when that policy is the sole wildcard `*`; the credential kind must authenticate SSH. `ssh_execute` admits an asynchronous job and returns its record immediately; `ssh_output_read` advances a consuming cursor page by page. A dropped connection keeps its jobs in order: `ssh_reconnect` re-establishes transport, `ssh_jobs_resume` resumes status tracking, and no command is ever replayed. An unknown host key parks the connection in `trust_required` until a local `sallyport trust approve` pins the fingerprint. Raw endpoints take their trust files from `[ssh] known_hosts_file` and `pending_trust_file` and fail closed with `trust_required` when `known_hosts_file` is empty.
5. **Staged input path.** `ssh_upload_*` and `rdp_upload_*` reserve a staged upload, append canonical base64 chunks at fixed offsets (an identical retry returns the same receipt), and only `commit` makes the body usable — one later `ssh_execute`, or one atomic replacement attempt for an RDP file. `abort` discards the staging area.
6. **Local target path (`agent` only).** `rdp_local_target_open` acquires a handle for a `mode = "local"` profile. It dials nothing and reads no remote credential; the tools behind it work on the desktop the agent already runs in. `serve` rejects that profile at startup.

## 📦 Project tree

The tracked tree is 525 files: 394 Go files with 121,320 lines of Go, and 131 non-Go files (contract fixtures, gate scripts, acceptance rows, notices, the provenance manifest).

```text
sallyport/
├── .github/workflows/release.yml   tag-triggered GoReleaser v2 release workflow
├── .goreleaser.yaml                eight raw product binaries and SHA256SUMS
├── cmd/
│   ├── sallyport/                  the product command — arg parsing in internal/app
│   └── provenance/                 provenance verifier and manifest maintainer
├── internal/
│   ├── app/                        one composition root: config, generation, mode/transport, actions
│   ├── config/                     strict TOML schema, defaults, policy projection, legacy detection
│   ├── contract/                   IF-1 types: receipts, blocks, pages, generations
│   ├── access/                     principal × target × tool × credential authorization
│   ├── credential/                 password/key/agent credential sources, loaded on demand
│   ├── ssh/                        connections, jobs, resume, staged uploads, TOFU trust
│   ├── rdp/                        RDP facade, in-session agent, preserved capabilities, installer
│   ├── grdp/                       retained RDP protocol: TPKT, X.224, MCS, TLS/NLA, codecs, DVC
│   ├── rdpdr/                      retained redirected-drive (RDPDR) implementation
│   ├── mcpserver/                  MCP adapters: registry, dispatch, receipts, progress, HTTP
│   ├── toolargs/                   strict tool-argument decoding and schema conformance
│   ├── output/                     bounded result spool, pages, integrity, retention
│   ├── input/                      staged uploads, chunk accounting, commit/abort
│   ├── privatefs/                  private per-generation roots with restrictive permissions
│   ├── diagnostics/                redacting diagnostic sink (stderr or rotating file)
│   └── provenance/                 manifest model, SHA-256 hashing, verify/add/refresh
├── testdata/
│   ├── contracts/                  input/output schemas, inventories, IF-1 fixtures
│   ├── config/                     integrated and standalone-local example configurations
│   ├── acceptance/                 the 64-row acceptance inventory (rows.tsv)
│   ├── mcp/                        wire cases for the MCP adapter surface
│   ├── input/ · output/            staging and spool fixtures
├── tests/
│   ├── integration/                real-process and acceptance-tagged suites
│   ├── security/                   security-focused suites
│   ├── imports/                    import-boundary enforcement
│   └── performance/                measurement harness (no figures are published here)
├── scripts/
│   ├── gates/                      13 fail-closed gate stages + the runner
│   ├── smoke/                      disposable Windows 11 guest smoke harness
│   └── verify/                     acceptance.sh — the acceptance runner
├── docs/
│   ├── configuration.md            key-by-key configuration authority
│   ├── migration.md                the 25 removed legacy leaves, flags, environment variables
│   ├── platforms.md                platform matrix and execution evidence — the sole authority
│   └── provenance/README.md        provenance verdict, notices, dependency inventory
├── LICENSES/ssh-mcp-MIT.txt        retained MIT notice (no SSH source is shipped)
├── LICENSE · NOTICE                GPL-3.0-only text and upstream attribution
├── provenance.json                 per-file source mapping, hashes, classifications
├── go.mod · go.sum                 Go 1.27, MCP Go SDK v1.9.0, x/crypto, x/image, x/net
└── README.md
```

## 📥 Download and install

Releases ship raw binaries — one file per target, no archive — plus one checksum file on the [Releases page](https://github.com/4q4r/sallyport/releases).

| Asset | Target |
| :-- | :-- |
| `sallyport-linux-amd64` | `linux/amd64` |
| `sallyport-linux-arm64` | `linux/arm64` |
| `sallyport-linux-armv7` | `linux/arm` (`GOARM=7`) |
| `sallyport-darwin-amd64` | `darwin/amd64` |
| `sallyport-darwin-arm64` | `darwin/arm64` |
| `sallyport-windows-amd64.exe` | `windows/amd64` |
| `sallyport-windows-arm64.exe` | `windows/arm64` |
| `sallyport-windows-386.exe` | `windows/386` |
| `SHA256SUMS` | SHA-256 checksums for the eight binaries |

Download the asset for your target and `SHA256SUMS` into one directory, then verify before running:

```sh
sha256sum -c SHA256SUMS
```

Release binaries carry the release version stamped at link time, reported by `sallyport health`. A plain build from source reports the embedded upstream metadata version `0.3.1`; the build steps follow in [Quick Start](#-quick-start).

## 🚀 Quick Start

### 1. Build

Go 1.27 is required; `go.mod` pins `go 1.27` with `toolchain go1.27.4`.

```bash
go build ./cmd/sallyport
go build ./cmd/provenance
```

Cross-build the Windows agent from the same package. The controller reads the file named by `targets.<id>.agent.binary` and copies it into the session as `win-rdp-mcp.exe`:

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o agent/win-rdp-mcp.exe ./cmd/sallyport
```

### 2. Check the binary

```bash
./sallyport health
```

```text
version: 0.3.1
platform: linux/amd64
generation:
state: ready
```

`version` is the release version stamped at link time for release binaries; a plain build from source reports the embedded upstream package metadata (`internal/rdp/package.json`) `0.3.1`. `generation` is the process generation a running server fills; the `health` action constructs a fresh service, so it prints empty.

### 3. Write one configuration file

Every value has a default; an empty file is a valid configuration until a mode or a target needs more. A minimal local-target file for the agent:

```toml
[server.http]
address = "127.0.0.1:8090"
allowed_hosts = ["127.0.0.1:8090", "localhost:8090"]
allowed_origins = ["http://127.0.0.1:8090"]

[targets.localdesk]
protocol = "rdp"
mode = "local"
label = "Local desktop"
tools = ["rdp_snapshot"]
```

Full key reference: [docs/configuration.md](docs/configuration.md). Working examples: `testdata/config/integrated.toml` and `testdata/config/standalone-local.toml`.

### 4. Run the controller over stdio

```bash
./sallyport serve -transport stdio -config /etc/sallyport/sallyport.toml
```

An MCP client launches it and owns stdin/stdout. The command and args are the portable part of any client entry:

```json
{
  "mcpServers": {
    "sallyport": {
      "command": "/opt/sallyport/sallyport",
      "args": ["serve", "-transport", "stdio", "-config", "/etc/sallyport/sallyport.toml"]
    }
  }
}
```

### 5. Expose the controller over streamable HTTP

```bash
./sallyport serve -transport streamable-http -config /etc/sallyport/sallyport.toml
```

The endpoint is `/mcp` and the probe is `/health`. A loopback address may run under the trusted-local process policy without TLS or OAuth. Anything else needs all three of `network_enabled = true`, `certificate_file` + `key_file`, and `[server.http.oauth]` with `enabled = true`, an issuer, an audience, required scopes and a JWKS URL. Point the client at `https://host:8090/mcp` and let it obtain a token from your issuer; there is no dynamic client registration and no bearer-key shortcut.

### 6. Start the in-session agent

You do not start it by hand in the normal flow: `rdp_connect` copies the configured binary into the session through the redirected drive `mcp` and runs it with the build identity it derived from the file's SHA-256. For a manual launch or a diagnosis, the in-session command line is:

```powershell
cmd /c \\tsclient\mcp\win-rdp-mcp.exe agent -transport rdpvc -build 0123456789abcdef -config \\tsclient\mcp\agent.toml
```

`agent` requires an explicit `-transport` and `-config` path; for `rdpvc`, `-build` must be exactly 16 hex characters, and `serve` refuses every transport except `stdio` and `streamable-http`. The controller stages the configuration file as `\\tsclient\mcp\agent.toml`.

### 7. Register the Windows scheduled task

```powershell
.\sallyport.exe install -binary C:\sallyport\sallyport.exe -config C:\sallyport\sallyport.toml
.\sallyport.exe uninstall
```

`install` creates the scheduled task `WinRdpMCP`, triggered at boot and registered with an interactive-token logon type: it runs only in an existing interactive user session and never as SYSTEM, because a SYSTEM session has no desktop to capture. `install` requires an explicit `-config <path>`: without it the command exits 2 before constructing an installer and registers nothing. The registered action is the binary plus `agent -transport streamable-http -config <path>`. `uninstall` needs no `-config`: it removes the fixed task name and takes `-binary <path>` or defaults to the running executable.

### 8. Approve a first-seen SSH host key

A connection to an unknown host key parks with `trust_required`. List the parked keys and approve exactly one fingerprint:

```bash
./sallyport trust pending -config /etc/sallyport/sallyport.toml
./sallyport trust approve -config /etc/sallyport/sallyport.toml \
  -id <pending-id> -fingerprint SHA256:<fingerprint>
```

`trust pending` prints one tab-separated line per entry: id, host, port, algorithm, fingerprint. Approval is local state and has no policy override — the same configuration decides which keys can be pending. A changed key for a pinned host is rejected, not silently replaced.

## 🧰 MCP tool surface

The registry holds exactly **75** tools: **45 preserved** RDP capabilities and **30 additional** lifecycle tools. Every count below has a command you can re-run.

| Fact | Value | Derivation |
| :-- | --: | :-- |
| Registry size | 75 | `grep -c 'add(' internal/mcpserver/registry.go` |
| Preserved RDP tools | 45 | `sed -n '/var preservedRDP/,/^}/p' internal/mcpserver/registry.go \| grep -o '"rdp_[a-z_]*"' \| wc -l` |
| Additional tools | 30 | `python3 -c "import json;d=json.load(open('testdata/contracts/namespace-inventory.json'));print(d['preserved_rdp'],d['additional'],d['total'])"` → `45 30 75` |
| Tier map (risk split) | 20 / 10 / 15 | `python3 -c "import re;s=open('internal/rdp/tiers.go').read();print([len(re.findall(r'\"([A-Za-z]+)\"',b)) for b in re.findall(r'tier[123] = \[\]string\{(.*?)\n\t\}',s,re.S)])"` → `[20, 10, 15]` |
| Contract pin | 75 unique names | `go test -run '^TestRegistryRegistersEveryToolExactlyOnce$' ./internal/mcpserver` (asserts 75 tools, 45 preserved) |

Two properties matter when reading the tables:

- **The registry is global; authorization is not.** All 75 tools are advertised to every client. Which of them a caller can actually use is decided per call by the access policy: the global `[rdp.tools]` selection, the target profile's `tools` list, and the principal's grant must all allow the tool, and the credential is read only afterwards.
- **The 45 keep the upstream risk split as a map, not as a switch.** Tier 1 (20) is read-only observation, tier 2 (10) drives the desktop, tier 3 (15) changes or destroys state. In the unified application the exposed set comes from each target profile's `tools` list intersected with `[rdp.tools].enabled` / `[rdp.tools].disabled`; the migration-era `tier2_enabled` / `tier3_enabled` keys are accepted but do not by themselves add or remove a capability. A profile that does not list a tool never exposes it.

### Tier 1 — read-only observation · 20 tools

| Tool | Purpose |
| :-- | :-- |
| `rdp_snapshot` | Capture the desktop as one inline image, scaled to fit the response budget; region and downscale options are honored. |
| `rdp_annotated_snapshot` | Capture the desktop with a numbered element map for later element actions. |
| `rdp_get_clipboard` | Read the remote clipboard text. |
| `rdp_get_system_info` | Read remote system and session information. |
| `rdp_list_processes` | List remote processes with bounded ordering and count. |
| `rdp_file_list` | List one remote directory with hidden-file control. |
| `rdp_file_search` | Search remote files by pattern within a bounded result limit. |
| `rdp_reg_read` | Read one remote registry value. |
| `rdp_service_list` | List remote Windows services with a bounded filter. |
| `rdp_task_list` | List remote scheduled tasks with a bounded filter. |
| `rdp_event_log` | Read bounded entries from one remote event log. |
| `rdp_ping` | Ping a host from the remote session with a bounded packet count. |
| `rdp_port_check` | Check TCP reachability of a host and port from the remote session. |
| `rdp_net_connections` | List remote network connections with a bounded filter and limit. |
| `rdp_ocr` | Recognize text in a bounded region of the remote screen. |
| `rdp_screen_record` | Record the remote screen as a bounded GIF with ordered MIME metadata. |
| `rdp_notification` | Show a notification on the remote desktop. |
| `rdp_wait` | Wait the requested number of seconds before returning. |
| `rdp_get_task_status` | Return one associated task or a bounded task history page. |
| `rdp_get_running_tasks` | List pending and running tasks for one connection or local target. |

### Tier 2 — desktop interaction · 10 tools

| Tool | Purpose |
| :-- | :-- |
| `rdp_click` | Click, double-click or hover at a coordinate or on a numbered element. |
| `rdp_type` | Type text into the session, optionally clicking a coordinate first. |
| `rdp_move` | Move the mouse, optionally dragging from a start coordinate. |
| `rdp_scroll` | Scroll the session by bounded wheel steps. |
| `rdp_shortcut` | Send a supported keyboard shortcut. |
| `rdp_focus_window` | Focus a remote window by exact title or handle. |
| `rdp_minimize_all` | Minimize every window on the remote desktop. |
| `rdp_scrape` | Fetch a URL from the remote session and return its bounded text content. |
| `rdp_cancel_task` | Cancel one associated remote task through its public task ID. |
| `rdp_reconnect_session` | Reconnect the RDP session; this is not a replay of earlier actions. |

### Tier 3 — state-changing · 15 tools

| Tool | Purpose |
| :-- | :-- |
| `rdp_shell` | Run one shell command on the remote host and return its bounded output. |
| `rdp_app` | Launch, switch to or resize one application window. |
| `rdp_play_sound` | Play a sound on the remote host from a path or URL. |
| `rdp_file_read` | Read a remote file as UTF-8 text or base64; large results use an opaque reference. |
| `rdp_file_write` | Write, append to or replace a remote file. |
| `rdp_file_download` | Download a remote file; large transfers expose an opaque result reference first. |
| `rdp_file_upload` | Upload bytes or one local file to a remote path. |
| `rdp_kill_process` | Terminate one remote process by PID or exact name. |
| `rdp_reg_write` | Write one remote registry value with an explicit registry type. |
| `rdp_service_start` | Start one remote Windows service. |
| `rdp_service_stop` | Stop one remote Windows service. |
| `rdp_task_create` | Create one remote scheduled task with an explicit schedule. |
| `rdp_task_delete` | Delete one remote scheduled task by name. |
| `rdp_set_clipboard` | Replace the remote clipboard text. |
| `rdp_lock_screen` | Lock the remote Windows session. |

### Additional tools — targets, connections and SSH · 20 tools

| Tool | Group | Purpose |
| :-- | :-- | :-- |
| `targets_list` | targets | List the SSH and RDP targets this principal is authorized to use. |
| `rdp_connect` | RDP connection | Open a persistent RDP connection to one registered target. |
| `rdp_close` | RDP connection | Close an RDP connection and stop the work it owns. |
| `rdp_connections` | RDP connection | List this principal's RDP connections. |
| `rdp_local_target_open` | RDP connection | Acquire the local-target handle used by local operations and RDPVC uploads. |
| `ssh_connect` | SSH connection | Open a persistent SSH connection to a registered target or an authorized raw endpoint. |
| `ssh_reconnect` | SSH connection | Reconnect an existing SSH connection without replaying earlier commands or jobs. |
| `ssh_close` | SSH connection | Close an SSH connection and interrupt the jobs it owns. |
| `ssh_connections` | SSH connection | List this principal's SSH connections. |
| `ssh_execute` | SSH job | Admit an asynchronous SSH command or completed command upload and return its job record. |
| `ssh_job_status` | SSH job | Return the current state and bounded output metadata of one SSH job. |
| `ssh_jobs` | SSH job | List the jobs owned by one SSH connection. |
| `ssh_job_cancel` | SSH job | Cancel one SSH job and its owned remote process. |
| `ssh_jobs_resume` | SSH job | Resume status tracking for retained jobs; a command is never replayed. |
| `ssh_output_read` | SSH output | Read one bounded page from a job stream; reading advances the consuming cursor. |
| `ssh_upload_begin` | SSH upload | Reserve a staged command upload for one SSH connection. |
| `ssh_upload_chunk` | SSH upload | Append one canonical base64 chunk at a fixed offset; identical retries return the same receipt. |
| `ssh_upload_commit` | SSH upload | Commit a staged command upload so one later execute can use it as its command. |
| `ssh_upload_abort` | SSH upload | Abort and discard a staged command upload. |
| `ssh_upload_status` | SSH upload | Return the retained state of one staged command upload. |

### Additional tools — RDP operations, output and uploads · 10 tools

| Tool | Group | Purpose |
| :-- | :-- | :-- |
| `rdp_operation_status` | RDP operation | Return the current state of one managed RDP operation. |
| `rdp_operation_list` | RDP operation | List this principal's managed RDP operations. |
| `rdp_operation_cancel` | RDP operation | Cancel one managed RDP operation and report the cleanup outcome. |
| `rdp_output_read` | RDP output | Read one bounded page from a retained result; reading acknowledges consumed bytes. |
| `rdp_output_status` | RDP output | Return the retained streams and integrity state of one RDP result. |
| `rdp_upload_begin` | RDP upload | Reserve a staged file upload to a remote path through one connection or local target. |
| `rdp_upload_chunk` | RDP upload | Append one canonical base64 chunk at a fixed offset; identical retries return the same receipt. |
| `rdp_upload_commit` | RDP upload | Commit a staged file upload as one atomic replacement attempt. |
| `rdp_upload_abort` | RDP upload | Abort and discard a staged RDP file upload. |
| `rdp_upload_status` | RDP upload | Return the retained state of one staged RDP file upload. |

### Tool conventions

- **Handles are opaque and generation-bound.** A connection, operation, job, upload, result or cursor belongs to the process generation that created it. A restart rejects it rather than retargeting it.
- **Reads advance cursors.** `ssh_output_read` and `rdp_output_read` return one bounded page and move the consuming position; the retained result expires after its idle TTL.
- **Chunk writes are idempotent.** Re-sending the same canonical base64 chunk at the same offset returns the same receipt instead of duplicating bytes.
- **Output is paged, not truncated.** When a payload exceeds the inline budget, the reply carries an opaque reference and a page size that fits the response budget; nothing is silently dropped.
- **Cancellation is explicit.** `ssh_job_cancel`, `rdp_operation_cancel` and `rdp_cancel_task` return the state the task or operation actually reached; a terminal one is reported as terminal instead of pretending a second cancellation.

## 🔧 Configuration

Sallyport reads exactly one strict TOML file. The operator selects it explicitly with `-config`; there is no working-directory search, `HOME` fallback, alternate-file chain, environment override or flag precedence. Unknown keys, duplicate keys, wrong value types, explicit zero or negative values where a positive value is required, and an unreadable file are startup errors.

```sh
sallyport serve -transport stdio -config /etc/sallyport/sallyport.toml
sallyport agent -transport streamable-http -config /etc/sallyport/sallyport.toml
```

A relative `-config` path is resolved against the process working directory once. Relative paths *inside* the file (certificates, keys, credential files, trust files, spool and staging directories, the log file) are resolved once against the configuration file's directory. `~/` is the only home expansion; no environment substitution happens.

Configuration is immutable for the life of the process. A restart keeps target IDs meaningful but invalidates every handle created by the previous generation.

### Mode and transport

| Mode | `stdio` | `streamable-http` | `rdpvc` |
| :-- | :-- | :-- | :-- |
| `serve` | yes | yes | no — agent only |
| `agent` | yes | yes | yes, with `-build` |

`serve` rejects `mode = "local"` target profiles. HTTP options are projected only for `streamable-http`; a stdio-only process may leave `allowed_hosts` and `allowed_origins` absent, but every HTTP projection requires both.

### `[server.http]` · `[server.http.oauth]`

| Key | Default | Notes |
| :-- | :-- | :-- |
| `address` | `"127.0.0.1:8090"` | Literal `host:port`; no name resolution. |
| `network_enabled` | `false` | Required `true` for any non-loopback address. |
| `allowed_hosts` | `[]` | Required for HTTP mode. |
| `allowed_origins` | `[]` | Required for HTTP mode. |
| `client_ip_allowlist` | `[]` | Literal IP or CIDR; the sole incoming client-IP policy. |
| `max_request_body_bytes` | `4194304` | Whole serialized HTTP body. |
| `certificate_file` · `key_file` | `""` | Must be set together. |
| `oauth.enabled` | `false` | Requires `network_enabled = true`. |
| `oauth.issuer` · `oauth.audience` | `""` | Absolute issuer URL; nonempty audience. |
| `oauth.required_scopes` | `[]` | Nonempty scope tokens. |
| `oauth.metadata_path` | `"/.well-known/oauth-protected-resource"` | Absolute path; may not shadow `/mcp` or `/health`. |
| `oauth.jwks_url` | `""` | Absolute URL; plaintext HTTP only for loopback. |
| `oauth.principal_mappings` | `[]` | `{issuer, subject, principal}` tables. |

This is MCP **resource-server** OAuth: the server validates externally issued access tokens. It is not an OAuth client, and there is no client secret anywhere.

### `[server.stdio]` · `[server.timeouts]` · `[server.limits]`

| Key | Default | Notes |
| :-- | :-- | :-- |
| `stdio.max_request_bytes` | `4194304` | Whole newline-delimited JSON message. |
| `timeouts.request_read_seconds` | `30` | Read and decode deadline. |
| `timeouts.request_seconds` | `660` | Whole decoded request lifetime. |
| `timeouts.queue_wait_seconds` | `30` | Eligible queue budget. |
| `timeouts.shutdown_grace_seconds` | `10` | Stop admission, join work, clean private files. |
| `limits.list_items_max` | `1000` | Bounds tool-argument list sizes; larger values are rejected, not clamped. |

### `[output]` · `[input]`

| Key | Default | Notes |
| :-- | :-- | :-- |
| `output.max_response_bytes` | `3145728` | Whole serialized JSON-RPC response. |
| `output.page_bytes_default` | `1048576` | Must not exceed `page_bytes_max`. |
| `output.page_bytes_max` | `1048576` | Two encoded copies (structured content plus duplicated JSON text) plus envelope reserve must fit `max_response_bytes`. |
| `output.max_unread_bytes` | `67108864` | Aggregate unread spool quota. |
| `output.max_unread_bytes_per_result` | `8388608` | Per-result quota. |
| `output.initial_bytes_per_stream` | `65536` | First inline slice per stream. |
| `output.max_results` · `output.max_blocks` | `384` · `128` | Retained result and block ceilings. |
| `output.result_idle_ttl_seconds` | `600` | Terminal retention. |
| `output.spool_directory` | `""` | Absent selects a private per-process directory. |
| `input.chunk_bytes` | `65536` | Encoded chunk plus reserve must fit the argument budget. |
| `input.max_upload_bytes` | `268435456` | Must not exceed `max_staging_bytes`. |
| `input.max_staging_bytes` | `1073741824` | Aggregate staging quota. |
| `input.max_uploads` | `16` | Concurrent staged uploads. |
| `input.upload_idle_ttl_seconds` | `600` | Staging retention. |
| `input.staging_directory` | `""` | Absent selects a private per-process directory. |

### `[ssh]`

| Key | Default | Notes |
| :-- | :-- | :-- |
| `allowed_hosts` | `[]` | Required nonempty when SSH is enabled. Whole-host globs: `*` spans dots, `?` is one character. |
| `allowed_resolved_ips` | `[]` | Required nonempty when SSH is enabled. Exact IP literals only, or the sole entry `*` to permit any resolved address. |
| `allow_raw_targets` | `false` | Operator switch for raw SSH; also needs a registered SSH credential. |
| `known_hosts_file` | `""` | Raw-endpoint trust pair: known_hosts file for raw SSH endpoints; empty leaves raw endpoints failing closed with `trust_required`. |
| `pending_trust_file` | `""` | Raw-endpoint trust pair: pending-trust file for first-seen raw host keys, approved with `sallyport trust approve`. |
| `max_connections` | `16` | Live connections. |
| `max_jobs` | `256` | Retained jobs. |
| `max_jobs_per_connection` | `50` | Must not exceed `max_jobs`. |
| `max_queued_per_connection` | `32` | Must not exceed `max_jobs_per_connection`. |
| `connect_timeout_seconds` | `10` | DNS, dial, auth and session setup per attempt. |
| `command_timeout_seconds` | `30` | Must not exceed `command_timeout_max_seconds`. |
| `command_timeout_max_seconds` | `600` | Hard ceiling. |
| `reconnect.retries` | `2` | Bounded retry count. |
| `reconnect.initial_delay_ms` · `reconnect.max_delay_ms` | `250` · `4000` | Backoff bounds. |

SSH is enabled by `allow_raw_targets`, any SSH profile, or any SSH host/resolved-IP policy. `allowed_resolved_ips` is either exact IP literals or the sole wildcard entry `*` permitting any resolved address; `*` must be the only entry. A profile's `allowed_resolved_ips`, when present, must be a nonempty subset of the global set, or `["*"]` only when the global policy is `*`; under a global `*`, omitting the key inherits the wildcard and exact IPs narrow it. The effective set is the only set the dialer may use. This outbound policy is separate from the incoming HTTP `client_ip_allowlist`. Raw SSH endpoints use the `[ssh]` `known_hosts_file` and `pending_trust_file` pair for host-key trust; named SSH profiles keep `targets.<id>.trust`.

### `[rdp]` and `[rdp.tools]`

| Key | Default | Notes |
| :-- | :-- | :-- |
| `inline_result_bytes` | `32768` | Encoded wire allowance for one inline result. The worst legal case expands nineteen copies: one raw `<`, `>`, or `&` byte costs six bytes in the HTML-escaped structured copy, seven in the re-escaped duplicated JSON text, and six more when an image block's MIME is emitted a third time as `mcp.ImageContent.mimeType`. With the envelope reserve this gives `19 × inline_result_bytes + 4096 ≤ output.max_response_bytes`. Quotes and backslashes cost at most four times, U+2028/U+2029 at most 6.33 times, and base64 data twice. |
| `connect_timeout_seconds` | `20` | Establishment attempt. |
| `shell_timeout_seconds` · `shell_timeout_max_seconds` | `30` · `600` | Default and ceiling for one shell run. |
| `tool_timeout_seconds` · `tool_timeout_max_seconds` | `180` · `600` | Default and ceiling for one tool run. |
| `transfers.max_active` · `transfers.window_chunks` · `transfers.chunk_bytes` | `16` · `1` · `65536` | Transfer window; chunk at most 64 MiB per frame. |
| `limits.max_connections` | `8` | Live RDP connections. |
| `limits.max_operations` | `128` | Managed operations. |
| `limits.max_pending_tasks` · `limits.max_task_records` · `limits.max_task_history` | `32` · `256` · `100` | Task accounting, each bounded by the next. |
| `limits.max_elements` | `500` | Element map ceiling. |
| `limits.max_image_width` · `limits.max_image_pixels` | `16384` · `16777216` | Capture bounds. |
| `reconnect.*` | as SSH | Retry and backoff bounds. |
| `tools.tier2_enabled` | `true` | Migration-era toggle; accepted, not a surface switch. |
| `tools.tier3_enabled` | `false` | Migration-era toggle; accepted, not a surface switch. |
| `tools.enabled` | `[]` | Explicit `rdp_*` allowlist; empty means no global narrowing. |
| `tools.disabled` | `[]` | Explicit exclusion; a tool in both lists rejects. |

### `[logging]`

| Key | Default | Notes |
| :-- | :-- | :-- |
| `level` | `"info"` | `debug`, `info`, `warn` or `error`. |
| `destination` | `"stderr"` | `stderr` or `file`; never stdout. |
| `file_path` | `""` | Required for `file`, rejected for `stderr`. |
| `max_file_bytes` · `max_files` | `10485760` · `3` | Rotation bounds; includes the active file. |

Diagnostics never include raw commands, typed text, payload, file or clipboard contents, tokens, passwords, private keys or passphrases.

### Target profiles, credentials and grants

```toml
[ssh]
allow_raw_targets = true
allowed_hosts = ["*.example.test"]
allowed_resolved_ips = ["192.0.2.30"]

[targets.win]
protocol = "rdp"                  # "rdp" or "ssh"
mode = "remote"                   # "remote" or "local"
host = "192.0.2.20"
port = 3389                       # default 3389 for rdp, 22 for ssh
username = "administrator"
domain = "LAB"                    # RDP only; blank means a local account
credential_ref = "win-password"
label = "Lab desktop"
allowed_paths = ["C:/Users/administrator"]
tools = ["rdp_snapshot", "rdp_click"]

[targets.win.session]
width = 1280
height = 800

[targets.win.agent]
binary = "agent/win-rdp-mcp.exe"
disabled = false

[targets.win.trust]
certificate_sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

[targets.win.limits]
max_operations = 64
page_bytes_default = 32768
shell_timeout_seconds = 20

[targets.linux]
protocol = "ssh"
mode = "remote"
host = "shell.example.test"
username = "deploy"
credential_ref = "ssh-key"
allowed_resolved_ips = ["192.0.2.30"]
tools = ["ssh_execute", "ssh_output_read"]

[credentials.win-password]
kind = "rdp_password"
password_file = "secrets/win.pass"

[credentials.ssh-key]
kind = "ssh_key"
key_file = "secrets/id_ed25519"
passphrase_file = "secrets/id_ed25519.pass"

[credentials.ssh-agent]
kind = "ssh_agent"
agent_endpoint = "unix:///run/user/1000/ssh-agent.sock"

[[access.grants]]
principal = "alice"
targets = ["win", "linux"]
tools = ["rdp_snapshot", "rdp_click", "ssh_execute"]
credentials = ["win-password", "ssh-key"]
raw_ssh = true
```

| Credential kind | Required field | Forbidden fields |
| :-- | :-- | :-- |
| `ssh_password` | `password_file` | key, passphrase, agent |
| `ssh_key` | `key_file` | password, agent; `passphrase_file` optional |
| `ssh_agent` | `agent_endpoint` | password, key, passphrase |
| `rdp_password` | `password_file` | key, passphrase, agent |

Rules that decide behavior more than any single key:

- Target and credential IDs are 1–128 ASCII letters, digits, `_` or `-`. A remote profile requires `host`, `username` and a `credential_ref` whose kind authenticates that protocol.
- A profile can only narrow global limits, never widen them, and the complete cross-field feasibility suite is revalidated after narrowing.
- `local` is a reserved principal: the process-trust identity used by stdio and explicit trusted-loopback mode. It needs no grant and is accepted for every configured profile, narrowed only by that profile's tool list and protocol.
- Effective access is the intersection of the global tool policy, the profile tool list and the principal grant. Credentials are read only after tool and credential authorization.
- `raw_ssh = true` requires both `ssh.allow_raw_targets = true` and at least one granted SSH credential; the caller still selects an explicit `credential_ref` and cannot supply a secret value or an arbitrary path.

## 🧱 Limits and the request envelope

The defaults are chosen so the envelope can always hold the longest advertised run:

```text
request_seconds 660 = queue_wait 30 + RDP connect 20 + max run 600 + shutdown grace 10
```

A shorter `request_seconds` is rejected at startup instead of silently truncating a 600-second run. The other hard relationships are checked the same way, and arithmetic that would overflow is rejected rather than wrapped:

- `page_bytes_default ≤ page_bytes_max`, and two encoded copies of `page_bytes_max` (structured content plus duplicated JSON text) plus the envelope reserve must fit `max_response_bytes`.
- `input.chunk_bytes ≤ input.max_upload_bytes ≤ input.max_staging_bytes`, and an encoded chunk plus the reserve must fit the argument budget (`MaxArgumentBytes = min(4 MiB, HTTP body cap, stdio message cap)`).
- Nineteen copies of `rdp.inline_result_bytes` (the encoded wire allowance for one inline result — the HTML-escaped structured copy plus the duplicated JSON text, where one raw `<`, `>`, or `&` byte costs six bytes in the structured copy and seven in the re-escaped text, plus the six-byte copy when an image block's MIME is emitted a third time as `mcp.ImageContent.mimeType`) plus the reserve must fit `max_response_bytes`: `19 × rdp.inline_result_bytes + 4096 ≤ max_response_bytes`. Quotes and backslashes cost at most four times, U+2028/U+2029 at most 6.33 times, and base64 data twice.
- `max_jobs_per_connection ≤ max_jobs`; `max_queued_per_connection ≤ max_jobs_per_connection`.
- `max_pending_tasks ≤ max_task_records`; `max_task_history ≤ max_task_records`.
- Default run timeouts must not exceed their maxima; reconnect `max_delay_ms ≥ initial_delay_ms`.

No tool argument can raise a cap. Narrowing is the only direction a profile can move.

## 🔒 Security model

- **Every call names an explicit principal and target.** There is no default profile, no implicit single-profile selection and no raw/profile mixing. Foreign, unknown, revoked or stale handles share one bounded `not_found` surface.
- **Authorization is re-checked on every use.** Passing `rdp_connect` does not grant every later call: each tool call re-resolves the target, the tool and the credential against the live policy snapshot.
- **Credentials are files, loaded on demand.** Kinds are exclusive: a key never falls back to a password, `SSH_AUTH_SOCK` is never probed, and no environment variable supplies a secret. Loading configuration opens no credential file; a missing file fails only when an authorized operation needs it.
- **Host keys are pinned by explicit local approval.** An unknown key parks as pending and is listed with its fingerprint; approval is a local CLI action with no policy override. A changed key for a pinned host is rejected rather than replaced.
- **Outbound dialing is doubly bound.** An SSH hostname must match an `allowed_hosts` glob *and* every address actually dialed must be in the effective exact-IP set (or any valid resolved address when the effective policy is the sole wildcard `*`); a changed resolver answer is revalidated on reconnect. This policy is separate from the incoming HTTP client-IP policy.
- **Network HTTP needs all three gates.** `network_enabled = true`, both TLS files, and verified resource-server OAuth. Host and Origin are checked independently; TLS, OAuth and the IP allowlist are additive, never alternatives.
- **`/health` is the only IP-allowlist bypass.** It returns exactly `{"status":"ok"}` and exposes no configuration, identity, target, credential or backend state. The OAuth protected-resource metadata is Bearer-exempt but stays IP-filtered. OAuth-public paths are not an IP bypass list.
- **Peer identity comes from the socket.** `client_ip_allowlist` tests the actual `RemoteAddr`; `Forwarded`, `X-Forwarded-For` and `X-Real-IP` never change it. IPv4-mapped IPv6 entries are unmapped and masked deterministically, and a mapped prefix shorter than `/96` is rejected with guidance instead of being widened.
- **The controller opens no listener in stdio mode.** The in-session agent is pushed inside the authenticated RDP session and speaks over an RDPVC virtual channel; it runs in the user's interactive desktop session, never as SYSTEM.
- **RDP transport trust is explicit.** TLS/NLA is negotiated with the target and `trust.certificate_sha256` pins the server certificate. There is no per-call insecure switch: `tls_skip_verify` and `allow_insecure_remote` are removed legacy keys, and any remaining presence of either is a startup error.
- **Nothing is replayed.** A reconnect re-establishes transport and keeps retained jobs in order; it never re-executes a command whose outcome is unknown. `ssh_jobs_resume` resumes tracking only.
- **Input arrives staged and bounded.** Uploads are reserved, chunked at fixed offsets with idempotent receipts, capped by `max_upload_bytes` and `max_staging_bytes`, and usable only after `commit`. An aborted upload is discarded.
- **Output leaves paged and bounded.** A large result becomes an opaque reference with an explicit page size; the retained copy expires after its idle TTL. The JSON-RPC response budget is never exceeded by a single reply.
- **Cancellation is explicit.** `ssh_job_cancel`, `rdp_operation_cancel` and `rdp_cancel_task` report the state they actually reached: a task or operation that is already terminal is reported as such instead of pretending a second cancellation, and SSH work whose outcome cannot be confirmed becomes `interrupted` with an `outcome_unknown` fault instead of success.
- **Diagnostics redact.** Logs carry identifiers and outcomes, not commands, typed text, clipboard contents, file bodies, tokens, passwords or key material.

## 🖥 Platforms

Three different facts are easy to conflate, and this project keeps them apart: a target **compiles**, its **test binaries compile**, and the result **executes** on that operating system and architecture. A cross-build is not execution evidence.

**The matrix lives in [docs/platforms.md](docs/platforms.md), and that document is the sole authority.** It is a separate workstream with its own evidence log, so it is not restated here; the summary that matters for reading this README is:

- The product builds for eight targets: **3 executed natively** (`linux/amd64`, `windows/amd64`, `windows/386`) and **5 compiled only** (`linux/arm64`, `linux/arm`, `darwin/amd64`, `darwin/arm64`, `windows/arm64`). The test-only `linux/386` frame test executes natively on this host. Four sets of 29 = **116 test binaries** compile; the Windows amd64 and 386 sets were executed and the arm64 set was not. Windows arm64 remains compiled only.
- Native Windows evidence is measured on a disposable Windows 11 Enterprise Evaluation 24H2 (`10.0.26100`) x86_64 guest: **G9 SATISFIED** — all eleven elements are proven natively, each on the tree its own run built (elements 1–7, 9 and 10 on `be930b3`/`e470b4e`; element 8 re-proved on `9405ae4` after PR #43; element 11 by the run-8 fixture cleanup and the controller's teardown and disk-return measurement). That verdict covers the stock build (`vcs.modified=false`), the certificate-pin-enforced path, both agent shapes (RDPVC and stdio) and the torn-down guest; it does not extend to native Windows arm64, Windows Server 26100 or the refusal branches.
- Not proven, and therefore not claimed: elements 1–7, 9 and 10 were not re-executed after PR #43; the DACL/ACL refusal branches, reparse-point rejection and the `ReplaceFileW` failure policy; the detached agent's own exit code in scenario 08; the channel teardown race, which now has a code fix that retires the agent with the protocol bye before teardown and is proven by Linux tests, but has not been re-run on a native Windows guest; and the unpinned control's third step (`rdp_connections`). The evidence and the full unexecuted list are in [docs/platforms.md](docs/platforms.md).

Nothing in this README upgrades a compiled-only cell into a runtime claim.

## 🔁 Migration from the legacy configuration

The legacy application accepted `[target]`, `[server]`, `[security]` and `[tools]`, per-run CLI flags, and — for the standalone agent — environment overrides. The unified application accepts one strict file: `[server]`, `[output]`, `[input]`, `[ssh]`, `[rdp]`, `[logging]`, `[targets.<id>]`, `[credentials.<ref>]` and `[access]`.

A removed leaf never enters runtime configuration: startup fails on the first legacy key it finds and reports that key with migration guidance, including value-aware advice for the removed security switches. A legacy value is never silently ignored, never interpreted as runtime policy, and never echoed when it is a secret. Because startup fails, a clean start is the proof that no legacy key remains.

| # | Legacy key | Unified key or disposition | Detail |
| --: | :-- | :-- | :-- |
| 1 | `[target].host` | `targets.<id>.host` | [migration.md:43](docs/migration.md#L43) |
| 2 | `[target].user` | `targets.<id>.username` | [migration.md:44](docs/migration.md#L44) |
| 3 | `[target].domain` | `targets.<id>.domain` | [migration.md:45](docs/migration.md#L45) |
| 4 | `[target].password` | `credentials.<ref>.password_file` | [migration.md:46](docs/migration.md#L46) |
| 5 | `[target].pass_file` | `credentials.<ref>.password_file` | [migration.md:47](docs/migration.md#L47) |
| 6 | `[target].width` | `targets.<id>.session.width` | [migration.md:48](docs/migration.md#L48) |
| 7 | `[target].height` | `targets.<id>.session.height` | [migration.md:49](docs/migration.md#L49) |
| 8 | `[target].agent_exe` | `targets.<id>.agent.binary` | [migration.md:50](docs/migration.md#L50) |
| 9 | `[target].no_agent` | `targets.<id>.agent.disabled` | [migration.md:51](docs/migration.md#L51) |
| 10 | `[target].tls_cert_sha256` | `targets.<id>.trust.certificate_sha256` | [migration.md:52](docs/migration.md#L52) |
| 11 | `[target].tls_skip_verify` | **removed** (validation only) | [migration.md:53](docs/migration.md#L53) |
| 12 | `[server].host` | `server.http.address` | [migration.md:54](docs/migration.md#L54) |
| 13 | `[server].port` | `server.http.address` | [migration.md:55](docs/migration.md#L55) |
| 14 | `[server].allow_insecure_remote` | **removed** | [migration.md:56](docs/migration.md#L56) |
| 15 | `[server].auth_key` | **removed** | [migration.md:57](docs/migration.md#L57) |
| 16 | `[server].ssl_certfile` | `server.http.certificate_file` | [migration.md:58](docs/migration.md#L58) |
| 17 | `[server].ssl_keyfile` | `server.http.key_file` | [migration.md:59](docs/migration.md#L59) |
| 18 | `[security].ip_allowlist` | `server.http.client_ip_allowlist` | [migration.md:60](docs/migration.md#L60) |
| 19 | `[security].enable_tier3` | `rdp.tools.tier3_enabled` | [migration.md:61](docs/migration.md#L61) |
| 20 | `[security].disable_tier2` | `rdp.tools.tier2_enabled` (inverted) | [migration.md:62](docs/migration.md#L62) |
| 21 | `[security].oauth_client_id` | **removed** | [migration.md:63](docs/migration.md#L63) |
| 22 | `[security].oauth_client_secret` | **removed** | [migration.md:64](docs/migration.md#L64) |
| 23 | `[security].oauth_redirect_uris` | **removed** | [migration.md:65](docs/migration.md#L65) |
| 24 | `[tools].enable` | `rdp.tools.enabled` | [migration.md:66](docs/migration.md#L66) |
| 25 | `[tools].exclude` | `rdp.tools.disabled` | [migration.md:67](docs/migration.md#L67) |

The removed CLI flags are listed in [migration.md § Removed CLI flags](docs/migration.md#removed-cli-flags) and the removed environment variables in [migration.md § Removed environment variables](docs/migration.md#removed-environment-variables); the timeout mapping and the two different OAuth roles each have their own section. Cutover in short:

1. Inventory the old file, flags and environment; every setting you actually used must be resolved, not dropped.
2. Move the single `[target]` identity into a named `[targets.<id>]` profile and define an explicit `[credentials.<ref>]` record to link with `credential_ref`.
3. Create protected files for secrets yourself — the loader never copies an inline secret into a new file, and a `password`/`pass_file` pair rejects.
4. Invert `disable_tier2`, map `enable_tier3`, `[tools].enable` and `[tools].exclude` onto `[rdp.tools]`.
5. Start the new binary: a clean start proves the inventory was migrated. Then remove the old discovery, precedence and environment layers, and restart to apply the new generation.

## 🧾 Provenance and licensing

Sallyport is **GPL-3.0-only**. The GPLv3 text is retained verbatim in `LICENSE`; `NOTICE` records upstream attribution and the bootstrap modifications; `LICENSES/ssh-mcp-MIT.txt` retains the MIT notice of the reference snapshot, which is **not** shipped code.

Every tracked file is mapped in `provenance.json` to a pinned upstream commit, a source path, and source/destination SHA-256 digests, or is classified as new. The pins:

| Source | Commit | Role |
| :-- | :-- | :-- |
| `stubbedev/win-rdp-mcp` | `bf2faaf5a7001b420f19259e17f9c627eea0c723` | Imported RDP foundation: 142 derived records |
| `denysvitali/ssh-mcp` | `672cb2971c470b8ecfc7a7148b9b80261b7b2469` | Reference only: one record, the retained MIT notice |

At this tree the verifier reports:

```text
tracked=525 records=525 non-self=524 destination-hashed=524 sources=143: PASS
classes: imported-modified=106 imported-verbatim=37 new=381
pins: ssh-mcp=672cb2971c470b8ecfc7a7148b9b80261b7b2469 win-rdp-mcp=bf2faaf5a7001b420f19259e17f9c627eea0c723
```

```bash
go run ./cmd/provenance verify \
  --source win-rdp-mcp=/path/to/win-rdp-mcp \
  --source ssh-mcp=/path/to/ssh-mcp
```

The SSH implementation is new code, not imported source; the manifest records that boundary explicitly as `not_imported.ssh_source`. Maintainer workflow:

1. **New tracked file:** `git add` it, then `go run ./cmd/provenance add --path <file> --classification <class> --reason <text>`.
2. **Changed file:** `go run ./cmd/provenance refresh --note "<text>" --date YYYY-MM-DD`. Refresh is append-only and validates the prospective manifest before writing; on failure it refuses to save (exit 1) and `provenance.json` is unchanged.
3. **Re-run `verify`.** Exit codes are `0` pass, `1` verification or operation failure, `2` usage.

The gate rejects stale hashes, duplicate or unsorted records, a source checkout that does not contain the pinned commit, a missing notice, and a class that contradicts the bytes: `imported-verbatim` requires equal source and destination digests, `imported-modified` requires different ones. The detailed evidence — classification method, modification marks, retained notices, dependency-license inventory, binary-to-commit mapping and the source-archive check — lives in [docs/provenance/README.md](docs/provenance/README.md).

## 🧪 Testing and acceptance

The gate runner is fail-closed: every stage runs in order, the first failure stops the run, and no step is warn-only.

```bash
./scripts/gates/all.sh            # all 13 stages
./scripts/gates/all.sh provenance # one stage
```

| # | Stage | What it pins |
| --: | :-- | :-- |
| 1 | `format` | `gofmt` cleanliness |
| 2 | `whitespace` | trailing whitespace and `git diff --check` |
| 3 | `vet` | `go vet ./...` |
| 4 | `lint` | `golangci-lint` at zero findings |
| 5 | `imports` | the import-boundary rules |
| 6 | `unit` | the unit suite |
| 7 | `integration` | the real-process suite |
| 8 | `race` | the race detector |
| 9 | `fuzz` | bounded fuzz seeds |
| 10 | `security` | the security suites |
| 11 | `crossplatform` | the eight build targets and the native 386 frame test |
| 12 | `provenance` | the manifest verifier against both pinned checkouts |
| 13 | `sshlive` | the real-local-sshd harness, with a loud skip when no server is available |

The acceptance ledger is the end-to-end proof. `scripts/verify/acceptance.sh` builds the artifact under test and executes one row per requirement: 64 inventory rows, one health probe and the 13 gate rows — **78 records**, each `PASS`, `FAIL` or `BLOCKED`, with nothing downgraded to a warning.

| Fact | Value |
| :-- | :-- |
| Inventory | `testdata/acceptance/rows.tsv` — 64 rows (`wc -l < testdata/acceptance/rows.tsv`) |
| Records in the accepted run | 78 = 64 rows + 1 health probe + 13 gates |
| Verdict on the merged tree | **78 PASS, 0 FAIL, 0 BLOCKED**, including three live SSH rows |
| Artifact identity | accepted run built fresh (`build mode: built now`) at `78e38eeb86b4a4f7758c96aecbbccde3f0cde207`; binary SHA-256 `057d8c1b53ab72faf58d6fc8923e30861d7f1cfaecac9f153ce910aad54759cb`, 23526076 bytes; embedded `vcs.revision=78e38eeb86b4a4f7758c96aecbbccde3f0cde207`, `vcs.modified=false`; toolchain `go1.27.5-X:nodwarf5` |
| Accepted ledger | `testdata/acceptance/summary.md` SHA-256 `ccfb1cbb7767f63b48d6dd9586a126b20e1648e3b10e11ff13770519bdb0e241`; `ledger.tsv` SHA-256 `eb662defd323566d7658ffac1f5472d600e4b3dfb36bcf92255866f787143d8f` (both runner outputs, gitignored) |
| Reproduce | `scripts/verify/acceptance.sh` (builds fresh; add `--gates-only`, `--rows-only`, `--no-build`, `--match <section\|row>`) |

Two properties make the ledger hard to fake: a `test` or `product` row whose log contains `--- SKIP:` or `no tests to run` is a FAIL even when the command exits 0, and a selector that matches nothing is recorded as a `SEL` failure — a run that executes no row never reports PASS. The runner exits non-zero unless every selected row and gate passes. The live SSH rows exercise a persistent shell (cwd, environment, exact PTY dimensions, byte-exact binary streams), a staged command upload that executes exactly once, and TOFU trust from pending to approval to a changed key being rejected.

Not proven by this suite, and therefore not claimed here: native Windows execution, WTS virtual channels, RDPVC against a live Windows desktop, and any performance characteristic — Windows runtime evidence is a separate workstream recorded in [docs/platforms.md](docs/platforms.md), with its own scope and unexecuted list. The performance harness under `tests/performance` exists to measure, not to publish.

## 🗺 Status

| Area | State |
| :-- | :-- |
| Unified application, one strict TOML, one 75-tool registry | merged |
| SSH facade: connections, jobs, ordered resume, staged command uploads, TOFU trust, paged output | merged and live-tested |
| RDP facade: preserved 45 capabilities, in-session agent push, staged uploads, retained results | merged |
| MCP adapters: stdio and streamable HTTP, receipts, progress, response budget | merged |
| Full acceptance ledger, 78 records | green on the merged tree |
| Platform matrix and provenance evidence | merged; matrix in [docs/platforms.md](docs/platforms.md), native Windows at G9 SATISFIED scope |
| Performance profiling and measurement reuse | merged; no figures published in this document |

Open, and deliberately not dressed up:

- **Unproven surfaces remain inside a proven Windows path.** G9 is satisfied at the scope recorded in [docs/platforms.md](docs/platforms.md): not claimed are Windows arm64 native execution, Windows Server 26100 / issue 27, the DACL/ACL refusal branches, reparse-point rejection and the `ReplaceFileW` failure policy, the detached agent's own exit code in scenario 08, the channel teardown race (code-fixed and Linux-tested, not re-run natively), and the unpinned control's third step (`rdp_connections`); elements 1–7, 9 and 10 were not re-executed after PR #43.
- **`tier2_enabled` / `tier3_enabled` are accepted but not applied** by the unified surface; the per-target `tools` list is the authority.

Release `v0.1.2` exists and ships the eight product binaries with `SHA256SUMS`; release binaries report the release version stamped at link time, while a source build's `health` reports `version: 0.3.1` from embedded upstream metadata. There is still no deployment and no production-readiness claim.

## 🧭 Selected exclusions

- **No hot reload.** Configuration is immutable for the process generation; a change requires a restart, and old handles do not survive it.
- **No configuration fallback chain.** One file, one parser, no `HOME` search, no environment override, no flag precedence.
- **No insecure switch.** `tls_skip_verify`, `allow_insecure_remote` and a legacy bearer key are removed, not reimplemented behind a flag.
- **No credential discovery.** No agent → key → password chain, no `SSH_AUTH_SOCK` probe, no environment-supplied secret.
- **No dynamic OAuth client registration.** The server is a resource server; clients are registered at your issuer.
- **No silent replay.** Reconnect restores transport and tracking, never an uncertain command.
- **No unbounded responses.** Output is paged; a reply that cannot fit the budget carries a reference instead.
- **No performance claims.** This document publishes no benchmark results, latency figures or throughput numbers.

## 📚 Documentation

| Document | What it covers |
| :-- | :-- |
| [docs/configuration.md](docs/configuration.md) | key-by-key configuration authority |
| [docs/migration.md](docs/migration.md) | the 25 removed legacy leaves, flags and environment variables |
| [docs/platforms.md](docs/platforms.md) | platform matrix and execution evidence — the sole authority |
| [docs/provenance/README.md](docs/provenance/README.md) | provenance verdict, notices and dependency inventory |
| [scripts/smoke/README.md](scripts/smoke/README.md) | the disposable Windows 11 guest smoke harness |
| [NOTICE](NOTICE) | upstream attribution and bootstrap modification notes |
| [LICENSES/ssh-mcp-MIT.txt](LICENSES/ssh-mcp-MIT.txt) | retained MIT notice for the reference snapshot (no SSH source is shipped) |

## 📄 License

[GPL-3.0-only](LICENSE) © 2026 4q4r. Upstream RDP attribution and dependency notices are in [NOTICE](NOTICE); the retained SSH MIT notice is in [LICENSES/ssh-mcp-MIT.txt](LICENSES/ssh-mcp-MIT.txt).
