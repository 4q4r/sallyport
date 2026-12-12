<div align="center">

<h1>🚪 Sallyport</h1>

**A tiered MCP bridge to a Windows desktop, carried inside the RDP session it controls.**

Sallyport gives an MCP client a controlled door into a Windows machine: a Go controller speaks stdio MCP on your side, opens an RDP session to the target, and pushes a small in-session agent through a virtual channel, so screenshots, input, files, registry, services, and scheduled tasks arrive as 45 tiered tools. The same binary can run standalone on the target as a Streamable HTTP server, loopback by default. Read-only observation is the default surface; interactive desktop control is one tier up; the fifteen mutating tools stay off until you ask for them. Screenshots are bounded on request via `max_width` (the default keeps native resolution), clipboard and OCR return text instead of pixels, and redirected-drive file transfer keeps file bytes out of MCP arguments. This repository is the RDP foundation: SSH composition, one strict TOML, output spooling, and the unified adapter are later waves, not current features.

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![MCP SDK](https://img.shields.io/badge/MCP%20Go%20SDK-v1.9.0-6f42c1?style=for-the-badge)](https://github.com/modelcontextprotocol/go-sdk)
[![Transport](https://img.shields.io/badge/transport-stdio%20%C2%B7%20Streamable%20HTTP-2ea44f?style=for-the-badge)](https://modelcontextprotocol.io/)
[![Target](https://img.shields.io/badge/target-Windows-0078D4?style=for-the-badge&logo=windows&logoColor=white)](https://www.microsoft.com/windows/)
[![Tools](https://img.shields.io/badge/tools-45%20tiered-8957e5?style=for-the-badge)](#-mcp-tool-surface)

[![License](https://img.shields.io/badge/license-GPL--3.0--only-blue?style=for-the-badge)](LICENSE)
[![Stage](https://img.shields.io/badge/stage-RDP%20foundation-orange?style=for-the-badge)](#-status-and-roadmap)
[![Tests](https://img.shields.io/badge/tests-1%2C735%20incl.%20subtests-success?style=for-the-badge)](#-testing-and-gates)
[![Provenance](https://img.shields.io/badge/provenance-212%20files%20mapped-6e7781?style=for-the-badge)](#-provenance-and-licensing)

[What is Sallyport](#-what-is-sallyport) · [Architecture](#-system-architecture) · [Quick Start](#-quick-start) · [MCP tools](#-mcp-tool-surface) · [Benchmarks](#-benchmarks) · [Security](#-security-model) · [Testing](#-testing-and-gates)

</div>

---

## 📑 Table of Contents

- [What is Sallyport](#-what-is-sallyport)
- [System architecture](#-system-architecture)
- [Project tree](#-project-tree)
- [Quick Start](#-quick-start)
- [MCP tool surface](#-mcp-tool-surface)
- [Benchmarks](#-benchmarks)
- [Context and token footprint](#-context-and-token-footprint)
- [Security model](#-security-model)
- [Provenance and licensing](#-provenance-and-licensing)
- [Testing and gates](#-testing-and-gates)
- [Status and roadmap](#-status-and-roadmap)
- [License](#-license)

---

## 🚪 What is Sallyport

A *sallyport* is the narrow, guarded gate through which a garrison leaves and re-enters a fortified place. This project applies the name to the one controlled opening an AI client gets into a Windows desktop: every call passes through an explicit tool tier, an authenticated RDP session, or a loopback-first HTTP listener — never an open remote shell.

Sallyport is a Go MCP server with three roles. The **controller** (`sallyport control`) runs on the operator machine, speaks stdio MCP to the client, connects to the target over RDP, and pushes a small **in-session agent** into the authenticated desktop through a virtual channel. The **standalone server** is the same binary running on the Windows target over Streamable HTTP. The agent and the standalone server expose the same tool surface: 20 read-only tools, 10 interactive tools, and 15 mutating tools that are disabled unless the operator opts in.

The design optimizes for what a model actually pays to see. `Snapshot` can return UI elements without an image, image captures accept `max_width` and `quality`, `OCR` runs the Windows engine on the guest and returns text, `GetClipboard` returns text rather than a bitmap, and `FileUpload` / `FileDownload` with `local_path` copy through the redirected drive so file bytes never travel as MCP arguments or results.

**Scope, stated plainly.** This repository is the RDP foundation. SSH composition, one strict TOML configuration (`sallyport.toml`), asynchronous output spooling, input staging, and the unified MCP adapter are the next implementation waves and are **not shipped**. The retained `win-rdp-mcp.toml` name is legacy naming, not the future unified configuration. Nothing here connects to an SSH host today; the SSH snapshot is a provenance reference only, with its MIT notice retained for the future import.

## 🏗 System architecture

```mermaid
flowchart TB
    subgraph Operator["Operator machine"]
        Client["MCP client<br/>stdio JSON-RPC"]
        Ctl["sallyport control<br/>stdio MCP server"]
        Local["desktop-local tools<br/>snapshot · pointer · keyboard"]
        RDP["RDP client<br/>grdp · TLS/NLA · certificate pin"]
        Client -->|"MCP"| Ctl
        Ctl --> Local
        Local --> RDP
        Ctl -->|"agent-routed tools"| RDP
    end

    subgraph Target["Windows target"]
        Agent["in-session agent<br/>RDPVC virtual channel"]
        Tools["tool handlers<br/>files · registry · services · tasks<br/>PowerShell · UI Automation"]
        Desk["interactive desktop session"]
        Agent --> Tools --> Desk
    end

    RDP -->|"authenticated RDP session<br/>agent push + RDPVC"| Agent
    RDP -.->|"redirected drive<br/>local_path copy, both directions"| Desk

    subgraph Standalone["Standalone mode — same binary on the target"]
        HClient["MCP client<br/>HTTP /mcp"] --> HTTP["Streamable HTTP server<br/>127.0.0.1:8090 by default"]
        HTTP --> Tools
    end
```

Request flows:

1. **Controller startup and the first tool call.** The MCP client spawns `sallyport control` and talks JSON-RPC over stdin/stdout; the controller registers only the enabled tools and opens no network listener. The RDP connection is lazy: the first tool call negotiates RDP with TLS/NLA, verifies the pinned server certificate when `--tls-cert-sha256` is set, exposes the redirected drive, copies the agent binary into the session, and launches it with the controller-supplied build ID. The agent then joins an RDPVC virtual channel. If the agent cannot start, the desktop-local tools keep working and every agent-backed call returns a named failure instead of a fabricated result.
2. **Desktop observation and input.** `Snapshot` captures the RDP desktop, the window list, and the interactive element list; `use_vision=false` returns the element text without the JPEG, and `max_width` / `quality` bound the image when one is requested. The encoded image is delivered exactly once, as MCP image content, and is scaled further to fit the response budget when required. `Click` accepts a screen coordinate or an element number from the latest snapshot. `Type` clicks a target first when asked, uses paste for long single-line text, and key events for short text, so a long paste does not turn into thousands of individual input events. `AnnotatedSnapshot` draws numbered boxes over elements when a visual click target is easier to name than to describe.
3. **Agent-routed calls and file transfer.** Everything that is not a desktop-local operation — PowerShell, files, registry, services, tasks, event logs, scraping, notifications — is sent to the in-session agent over the RDPVC channel and executed in the target's interactive session. The agent applies per-category concurrency limits (desktop 1, shell 3, file 5, query 10, network 5), tracks long calls as tasks, and answers `GetTaskStatus` / `CancelTask`. A `FileUpload` or `FileDownload` with `local_path` becomes a redirected-drive copy between the controller filesystem and the target filesystem; the file body never enters MCP arguments or results. The base64 path remains available when no shared drive exists: uploads are capped at 100 MiB of encoded input (roughly 75 MiB decoded), and downloads return the file as base64.
4. **Standalone HTTP exposure.** Run without a subcommand, the binary serves the target-side role directly: `/mcp` is the Streamable HTTP endpoint and `/health` returns `{"status":"ok","version":…}`. The default bind is `127.0.0.1:8090`. A non-loopback bind must carry a bearer key or a pre-provisioned OAuth client; tier 3 on an unauthenticated non-loopback bind is refused at startup, and `--allow-insecure-remote` only ever covers the read/interact tiers on a trusted LAN. TLS, the incoming IP allowlist, and OAuth are independent additive gates, not alternatives.

## 📦 Project tree

The tracked tree is 212 files: 184 Go files, 55,400 lines of Go, plus the contract fixtures, retained notices, and the provenance manifest.

```text
sallyport/
├── cmd/sallyport/                 the product command — a thin wrapper over rdp.Main
├── cmd/provenance/                provenance verifier and manifest maintainer
├── internal/
│   ├── rdp/                       MCP server, controller, in-session agent, 45 tools, desktop I/O
│   ├── grdp/                      retained RDP protocol: TPKT, X.224, MCS, TLS/NLA, codecs, DVC, RDPGFX
│   ├── rdpdr/                     retained redirected-drive (RDPDR) implementation
│   ├── contract/                  IF-1 receipts, serialization, and schema fixtures
│   ├── toolargs/                  strict tool-argument decoding and schema conformance
│   └── provenance/                manifest model, SHA-256 hashing, verify/add/refresh
├── testdata/contracts/            IF-1 input/output schemas, inventories, and fixtures
├── LICENSES/ssh-mcp-MIT.txt       retained MIT notice for the future SSH import
├── LICENSE                        GPL-3.0-only, retained upstream text
├── NOTICE                         upstream attribution and dependency notices
├── provenance.json                per-file source mapping, hashes, and classifications
├── go.mod / go.sum                Go 1.27, MCP Go SDK v1.9.0, x/crypto v0.59.0, x/image v0.48.0
└── README.md
```

## 🚀 Quick Start

### 1. Build

Go 1.27 is required; `go.mod` pins the `go1.27.4` toolchain. Build the operator-side binary and the provenance tool:

```bash
go build ./cmd/sallyport
go build ./cmd/provenance
```

Build the Windows agent from the same command package. `control` expects the agent file to be named `win-rdp-mcp.exe` next to the controller unless `--agent-exe` points somewhere else:

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o win-rdp-mcp.exe ./cmd/sallyport
# a differently named build works too:
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o sallyport.exe ./cmd/sallyport
```

### 2. Health check

```bash
./sallyport health
# {"status":"ok","version":"0.3.1"}
```

The version string comes from the embedded package metadata. It is retained upstream release metadata, not a Sallyport release tag; no release exists yet.

### 3. Pick a role

| Role | Runs on | Command | Transport |
| :-- | :-- | :-- | :-- |
| Controller | Operator machine | `sallyport control --target … --user …` | stdio MCP; RDP to the target; RDPVC to the agent |
| In-session agent | Windows target, inside the RDP session | launched by the controller with `--transport rdpvc` | RDPVC virtual channel |
| Standalone server | Windows target | `sallyport --transport streamable-http …` | Streamable HTTP at `/mcp` |

### 4. Run the controller

```bash
./sallyport control \
  --target 192.0.2.10 \
  --user sallyport \
  --pass-file /home/you/.config/sallyport/rdp.pass \
  --agent-exe ./win-rdp-mcp.exe
```

The controller is an stdio MCP server: your MCP client launches it and owns its stdin/stdout. It opens the RDP connection on the first tool call, not at process start. The default session is 1280×800; `--width` and `--height` change it. `--no-agent` skips the agent push; only the desktop-local tools work, and agent-backed calls return a named failure. For a self-signed or private-CA RDP listener, pin the certificate with `--tls-cert-sha256`; `--tls-skip-verify` accepts any certificate and is explicitly insecure.

Settings can live in `win-rdp-mcp.toml` instead of flags. Discovery checks `./win-rdp-mcp.toml`, then `~/.config/win-rdp-mcp/win-rdp-mcp.toml`, unless `--config` names a file; an explicit flag wins over the file. Tier 3 tools are off by default and are enabled with `--enable-tier3` (or `--enable-all`), or named explicitly with `--tools`; `--exclude-tools` is subtracted last.

### 5. Run the standalone server on the target

```bash
./sallyport.exe --transport streamable-http --host 127.0.0.1 --port 8090
```

The MCP endpoint is `/mcp` (both `/mcp` and `/mcp/` are routed), and `/health` returns the status JSON. The default bind is loopback. To expose it beyond loopback, add `--auth-key` or configure OAuth, and add TLS with `--ssl-certfile` + `--ssl-keyfile`. A non-loopback bind without authentication is refused unless `--allow-insecure-remote` is given, and that flag never unlocks tier 3.

### 6. Start the target-side server at logon

```powershell
.\sallyport.exe install
.\sallyport.exe uninstall
```

`install` creates the `WinRdpMCP` scheduled task. It is triggered at Windows startup but registered with an interactive-token logon type, so it runs only in an existing interactive user session: the user must already be logged on, and a target sitting at the login screen does not start the server. It does not run as SYSTEM, because a SYSTEM session has no interactive desktop to capture. `uninstall` removes the task. The task runs the server with its default standalone HTTP settings; use the controller role when you want the in-session agent instead.

### 7. Point an MCP client at it

For the controller, use a stdio server entry (client schemas differ; the command and args are the portable part):

```json
{
  "mcpServers": {
    "sallyport": {
      "command": "/opt/sallyport/sallyport",
      "args": [
        "control",
        "--target", "192.0.2.10",
        "--user", "sallyport",
        "--pass-file", "/home/you/.config/sallyport/rdp.pass",
        "--agent-exe", "/opt/sallyport/win-rdp-mcp.exe"
      ]
    }
  }
}
```

For the standalone server, point the client at the HTTP endpoint and send the bearer key when one is configured:

```json
{
  "mcpServers": {
    "sallyport-target": {
      "url": "http://127.0.0.1:8090/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_API_KEY"
      }
    }
  }
}
```

Some clients require `"type": "http"` or name the header field differently; the stable parts are the `/mcp` URL and the `Authorization: Bearer` header.

## 🧰 MCP tool surface

The surface is 45 tools in three tiers. Tier 1 is read-only; tier 2 drives the desktop; tier 3 can change or destroy state and requires an explicit opt-in. Tier 1 and tier 2 are enabled by default; start a server with `--enable-tier3` or `--enable-all` to add tier 3, and use `--tools` / `--exclude-tools` for an exact set. In controller mode, eight tools execute in the controller over RDP — `Snapshot`, `Click`, `Type`, `Move`, `Scroll`, `Shortcut`, `Wait`, and `ReconnectSession`; every other tool routes to the in-session agent.

### Tier 1 — read-only · 20 tools

| Tool | Tier | Purpose |
| :-- | :-- | :-- |
| `Snapshot` | T1 | Capture the desktop plus windows and interactive elements; `use_vision=false` omits the image. |
| `AnnotatedSnapshot` | T1 | Screenshot with numbered red boxes on each interactive element. |
| `GetClipboard` | T1 | Read the clipboard text content; images are not returned. |
| `GetSystemInfo` | T1 | CPU, memory, disk, network counters, and uptime. |
| `ListProcesses` | T1 | Running processes with CPU and memory usage. |
| `FileList` | T1 | Directory contents with size and modification time. |
| `FileSearch` | T1 | Find files by glob name pattern. |
| `RegRead` | T1 | Read a Windows registry value. |
| `ServiceList` | T1 | List Windows services. |
| `TaskList` | T1 | List Windows scheduled tasks. |
| `EventLog` | T1 | Read Windows Event Log entries. |
| `Ping` | T1 | Send ICMP echo requests to a host. |
| `PortCheck` | T1 | Check whether a TCP port accepts connections. |
| `NetConnections` | T1 | Network connections with local/remote address, state, and owning PID. |
| `OCR` | T1 | Run the Windows OCR engine on the screen and return text only. |
| `ScreenRecord` | T1 | Record the screen and return an animated GIF. |
| `Notification` | T1 | Show a Windows toast notification. |
| `Wait` | T1 | Pause for a number of seconds between UI actions. |
| `GetTaskStatus` | T1 | Status of one task, or recent task history when the ID is empty. |
| `GetRunningTasks` | T1 | List all running and pending tasks. |

### Tier 2 — interactive · 10 tools

| Tool | Tier | Purpose |
| :-- | :-- | :-- |
| `Click` | T2 | Click at coordinates, or on an element number from the latest `Snapshot`. |
| `Type` | T2 | Type text, optionally clicking a position first; long single-line text uses paste. |
| `Move` | T2 | Move the pointer, or drag from one position to another. |
| `Scroll` | T2 | Scroll at a position. |
| `Shortcut` | T2 | Send a keyboard shortcut such as `ctrl+c`, `alt+tab`, or `win+e`. |
| `FocusWindow` | T2 | Bring a window forward by fuzzy title or exact handle. |
| `MinimizeAll` | T2 | Show the desktop (Win+D). |
| `Scrape` | T2 | Fetch a URL and return readable markdown. |
| `CancelTask` | T2 | Cancel a running or pending task by ID. |
| `ReconnectSession` | T2 | Re-establish RDP in controller mode, or the desktop session in standalone mode. |

### Tier 3 — mutating · 15 tools · disabled by default

| Tool | Tier | Purpose |
| :-- | :-- | :-- |
| `Shell` | T3 | Execute a PowerShell command on the target. |
| `App` | T3 | Launch, switch to, or resize an application window. |
| `PlaySound` | T3 | Play an audio file from a local path or URL. |
| `FileRead` | T3 | Read a file; `encoding=binary` returns base64. |
| `FileWrite` | T3 | Write text to a file, creating parent directories. |
| `FileDownload` | T3 | Copy a target file to the controller via `local_path`, or return base64. |
| `FileUpload` | T3 | Copy a controller file to the target via `local_path`, or accept base64. |
| `KillProcess` | T3 | Kill a process by PID or name. |
| `RegWrite` | T3 | Write a registry value, creating the key when needed. |
| `ServiceStart` | T3 | Start a Windows service. |
| `ServiceStop` | T3 | Stop a Windows service. |
| `TaskCreate` | T3 | Create a Windows scheduled task. |
| `TaskDelete` | T3 | Delete a Windows scheduled task. |
| `SetClipboard` | T3 | Set the clipboard text content. |
| `LockScreen` | T3 | Lock the Windows workstation. |

## 📊 Benchmarks

All runtime numbers below are from one host: AMD Ryzen 5 PRO 4650U, Linux controller, loopback RDP to a Windows guest. They are evidence for this build on this hardware, not a cross-machine benchmark. Reports: `sallyport-r4b-live-e2e-load-report.md` (2026-12-10), `sallyport-r7-hot-paths-report.md` and `sallyport-r7-review.md` (2026-12-11).

### Live end-to-end

Windows 11 Pro 10.0.26200 (`dockurr/windows:latest` container), loopback RDP, TLS certificate pin, one controller-spawned agent, one MCP session. `14/14` assertions passed in **24.80 s**:

| # | Assertion | Result |
| --: | :-- | :-- |
| 01 | `Snapshot` returns a non-empty image | PASS |
| 02 | `GetSystemInfo` carries controller and agent version lines | PASS |
| 03 | `Shell` evaluates `e2e 42` | PASS |
| 04 | `Shell` preserves non-ASCII output | PASS |
| 05 | `App` launches `notepad.exe` | PASS |
| 06 | `Wait` succeeds | PASS |
| 07 | `Shortcut ctrl+n` succeeds | PASS |
| 08 | `Snapshot use_vision=false` lists clickable elements | PASS |
| 09 | Long single-line `Type` uses paste | PASS |
| 10 | Short `Type` uses key events | PASS |
| 11 | `Click` on a missing element returns an error | PASS |
| 12 | 5 MiB `FileUpload` + `FileDownload` round trip is byte-identical | PASS |
| 13 | `ReconnectSession force` succeeds | PASS |
| 14 | `Shell` works after the forced reconnect | PASS |

The VM was torn down after the wave. There is no live Windows target attached now; Windows is compile/vet/test-compile only until a new authorized runtime gate.

### Live load

360/360 calls succeeded, 0 errors, one MCP session, 40 calls per tool per level, loopback. Percentiles are nearest-rank over successful calls:

| Tool | Workers | p50 (ms) | p95 (ms) | p99 (ms) | Success/s |
| :-- | --: | --: | --: | --: | --: |
| `GetSystemInfo` | 1 | 505.9 | 509.0 | 571.2 | 1.97 |
| `Shell` | 1 | 897.4 | 1067.0 | 1129.2 | 1.08 |
| `Snapshot` | 1 | 65.5 | 93.8 | 115.5 | 14.33 |
| `GetSystemInfo` | 4 | 508.1 | 511.9 | 514.0 | 7.87 |
| `Shell` | 4 | 2960.9 | 4112.2 | 4656.1 | 1.26 |
| `Snapshot` | 4 | 303.6 | 385.6 | 388.0 | 13.24 |
| `GetSystemInfo` | 8 | 513.1 | 521.6 | 528.5 | 15.51 |
| `Shell` | 8 | 6347.2 | 7030.0 | 7090.8 | 1.26 |
| `Snapshot` | 8 | 503.6 | 534.8 | 537.8 | 15.60 |

What the numbers say:

- **The MCP session is not globally serialized.** `GetSystemInfo` keeps a ~506–513 ms p50 while throughput scales 1.97 → 7.87 → 15.51 ops/s; query concurrency is 10, above the maximum level of 8.
- **`Shell` is queue-limited at 3.** p50 rises 0.90 → 2.96 → 6.35 s and throughput saturates near 1.26 ops/s from level 4 onward. That is agent-side queuing, not JSON-RPC serialization.
- **`Snapshot` is serialized by the desktop limit of 1.** p50 rises 65.5 → 303.6 → 503.6 ms while throughput stays roughly 13–16 ops/s.
- **p99 at n=40 is a tail indicator,** not a stable quantile.

### File transfer

A separate 6 MiB deterministic payload through `FileUpload` + `FileDownload` on the same session:

| Metric | Value |
| :-- | :-- |
| Payload | 6,291,456 bytes (6 MiB) |
| Upload | 0.263 s → 22.813 MiB/s |
| Download | 0.347 s → 17.299 MiB/s |
| Combined | 19.677 MiB/s |
| Integrity | SHA-256 identical: `aa70ac3ebe31ddcc453101a3e6e17f6d283a1793910cf4bd43e13c9526aa2bbb` |
| Remote cleanup | test file removed |

### Hot paths

R7 changes, measured before and after on the same host:

| Path | Before | After | Result |
| :-- | :-- | :-- | :-- |
| Clipboard UTF-16LE decode, 1 MiB | 12.21 ms · 12.16 MB · 29 allocs | 3.40–3.74 ms · 1.57 MB · 1 alloc | ~3.2–3.4× faster, 7.7× less memory, 29× fewer allocs |
| Pure resize, 1920×1080 → 1280 | 149–153 ms · 48.20 MB | 6.0–6.6 ms · 3.72 MB · 4 allocs | ~23–25× faster, ~13× less memory |
| JPEG q75, `max_width=1280` | 168–179 ms · 48.5 MB | 23–26 ms · 3.85 MB · 17 allocs | ~7× faster end-to-end |
| JPEG q75, native 1920×1080 | 35.9–38.9 ms | 35.6–36.5 ms | unchanged |

The clipboard decoder under reviewer load measured 4.26–5.02 ms, still about 2.4–2.9× faster than the 12.21 ms baseline. The resize change uses an area-average box filter for RGBA captures and a bilinear fallback for other color models; the review assessed the documented visual-legibility record (log 193 and its erratum), and the full-frame OCR comparison it replaced was explicitly documented as non-reproducible.

## 🧮 Context and token footprint

Tool schemas are part of the request context in most MCP clients. Measured from the embedded `internal/rdp/tools.json` as compact JSON:

| Enabled surface | Schema bytes | ≈ tokens at 4 chars/token |
| :-- | --: | --: |
| Tier 1 only (20 tools) | 7,390 | 1.8k |
| Tier 1 + 2 (30 tools) | 11,484 | 2.9k |
| All 45 tools | 17,229 | 4.3k |

The 4-chars-per-token figure is a heuristic; provider tokenizers differ, and some count JSON punctuation differently. The relative sizes are the useful part: dropping tier 3 removes roughly a third of the all-tools surface.

Screenshot payloads dominate image context. Measured locally with the product's own `jpegBytes` on a stored 1920×1080 PNG source (no live RDP session):

| Capture | JPEG bytes | Base64 characters | Dimensions |
| :-- | --: | --: | :-- |
| q75, native | 543,172 | 724,232 | 1920×1080 |
| q75, `max_width=1280` | 290,731 | 387,644 | 1280×720 |
| q50, native | 400,501 | 534,004 | 1920×1080 |
| q50, `max_width=1280` | 206,277 | 275,036 | 1280×720 |

Base64 figures exclude MCP/JSON framing, and image tokenization is provider-specific; these are payload sizes, not token counts. The levers that matter:

| Lever | Effect |
| :-- | :-- |
| `Snapshot use_vision=false` | Returns UI elements and window text without any image. |
| `max_width` + `quality` | Bounds the JPEG before it is base64-encoded; q75 at 1280 cuts payload bytes about 1.9× versus native q75. The reply carries one base64 copy and is scaled further when required to fit the response budget. |
| `OCR` | Runs the guest's Windows OCR engine and returns text only. |
| `GetClipboard` | Returns text, not a clipboard image. |
| `FileUpload` / `FileDownload` `local_path` | Copies through the redirected drive; file bytes never appear in MCP arguments or results. |
| Explicit `--tools` list | Removes unused schemas from the context entirely. |

## 🔒 Security model

- **Tiers are the first boundary.** Read-only tools are the default surface; interactive tools are one tier up; the fifteen mutating tools require `--enable-tier3` or `--enable-all`. An explicit `--tools` list wins over the tier toggles, and `--exclude-tools` is subtracted last, so a typo in either list is rejected rather than silently shrinking the surface.
- **The controller has no network listener.** It is stdio-only MCP. The agent binary is pushed inside the authenticated RDP session and speaks over an RDPVC virtual channel; there is no HTTP MCP endpoint in the controller role.
- **The agent lives in the user's desktop session.** The controller launches it with a build ID inside the authenticated session; it is not a SYSTEM service. The installed scheduled task belongs to the standalone server; it is triggered at startup but uses an interactive-token logon type, so it runs only when the user is already logged on and not while the target sits at the login screen. SYSTEM has no desktop to capture.
- **RDP transport trust is explicit.** TLS/NLA is negotiated with the target. `--tls-cert-sha256` pins the server certificate fingerprint; `--tls-skip-verify` accepts any certificate and is documented as insecure because it exposes the credential to a man in the middle. Passwords come from `--pass-file`, the `WIN_RDP_TARGET_PASS` environment variable, or `[target].password` / `pass_file` in the config; a plaintext `password` in a non-Windows config file is refused if other users can read the file.
- **The standalone server is loopback-first.** The default `127.0.0.1:8090` bind needs no authentication. A non-loopback bind needs a bearer key or a pre-provisioned OAuth client; without either it is refused unless `--allow-insecure-remote` is given, and that flag never permits tier 3.
- **Tier 3 cannot be published unauthenticated.** A non-loopback, unauthenticated bind with tier 3 enabled is rejected at startup, before the listener opens. The error lists up to five of the enabled tier-3 tool names and the ways out: auth key, OAuth, loopback, or drop the tier.
- **TLS, OAuth, and the allowlist are additive.** HTTPS requires both `--ssl-certfile` and `--ssl-keyfile`. Bearer auth uses a constant-time comparison. OAuth is an authorization-code flow with PKCE S256, a pre-provisioned client, and loopback redirect URIs.
- **The IP allowlist matches the socket, not headers.** `--ip-allowlist` / `[security].ip_allowlist` tests `RemoteAddr`; forwarded headers are never consulted. An empty list adds no IP restriction.
- **`/health` is the only allowlist bypass.** It returns `{"status":"ok","version":…}` and stays reachable for probes. The OAuth discovery, registration, authorization, and token endpoints are bearer-exempt because a client needs them before it holds a token, but they remain inside the IP allowlist. Dynamic client registration is deliberately disabled: `POST /oauth/register` returns 403, and only a pre-provisioned client is supported.
- **No implicit replay after reconnect.** A reconnect re-establishes transport; it does not replay a tool call whose execution outcome is uncertain. The caller must re-issue the call deliberately.
- **File bytes can stay out of the MCP channel.** With `local_path`, uploads and downloads are redirected-drive copies; the base64 path is explicit and visible in the request, and uploads are capped at 100 MiB of encoded input. Scraped web content and OCR text are data returned to the model, not instructions the server executes.

## 🧾 Provenance and licensing

Sallyport is **GPL-3.0-only**. The GPLv3 text is retained verbatim in `LICENSE`; `NOTICE` records the upstream attribution and the bootstrap modifications; `LICENSES/ssh-mcp-MIT.txt` retains the MIT notice for the future SSH import, which is a provenance reference and not shipped code.

Every tracked file is mapped in `provenance.json` to a pinned upstream commit, a source path, and source/destination SHA-256 digests, or is classified as new. The upstream pins are:

| Source | Commit | Role |
| :-- | :-- | :-- |
| `stubbedev/win-rdp-mcp` | `bf2faaf5a7001b420f19259e17f9c627eea0c723` | Imported RDP foundation |
| `denysvitali/ssh-mcp` | `672cb2971c470b8ecfc7a7148b9b80261b7b2469` | Reference only; MIT notice retained |

At R7 HEAD the verifier reports `tracked=212 records=212 non-self=211 destination-hashed=211 sources=143`, with 106 `imported-modified`, 37 `imported-verbatim`, and 69 `new` records (the self record included). The gate rejects stale hashes, duplicate or unsorted records, a source checkout that does not contain the pinned commit, a missing notice, and a class that contradicts the bytes: `imported-verbatim` requires equal source and destination digests, `imported-modified` requires different ones.

```bash
go run ./cmd/provenance verify \
  --source win-rdp-mcp=/path/to/win-rdp-mcp \
  --source ssh-mcp=/path/to/ssh-mcp
```

Maintainer workflow:

1. New tracked file: `git add` it, then `go run ./cmd/provenance add --path <file> --classification <class> --reason <text>`.
2. Changed file: `go run ./cmd/provenance refresh --date YYYY-MM-DD --note <text>`. Refresh is append-only and idempotent and validates the prospective manifest before writing. On failure it refuses to save with exit 1 — the human output says the prospective manifest fails verification and `provenance.json` is unchanged (`--json` reports `saved:false`) — rather than writing a manifest that `verify` would reject.
3. Re-run `verify`. Exit codes are `0` (pass), `1` (verification or operation failure), and `2` (usage).

## 🧪 Testing and gates

```bash
gofmt -l cmd internal
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
go build ./...
```

R7 HEAD gate results:

| Gate | Result |
| :-- | :-- |
| `gofmt -l cmd internal` | clean, no output |
| `go vet ./...` | pass |
| `go test -count=1 ./...` | pass — 435 top-level tests pass (3 skipped), 1,735 including subtests, 0 failures |
| `go test -race -count=1 ./...` | pass |
| `go build ./...` | pass |
| Windows amd64/386 build + vet + test-compile | pass |
| `provenance verify` | PASS — 212 tracked / 212 records, 0 mismatches |

The e2e-tagged tests build the command as a Windows agent and require an explicitly authorized live Windows target with credentials. They are excluded from the default run, as are load, benchmark, and profiling passes. Windows compilation is not Windows runtime evidence: after the R6 teardown the Windows claim is compile/vet/test-compile only, and no live target is attached.

Benchmarks are single-host and synthetic where noted. The R4b load run used one MCP session and loopback; multi-session and WAN scaling are out of scope. The Windows agent exposes no pprof endpoint, so guest-side CPU, Windows API cost, RDPDR/SMB translation, and wire encryption are not attributed by the profiles.

## 🗺 Status and roadmap

Implemented and merged on `main`:

| Wave | Scope | State |
| :-- | :-- | :-- |
| RDP foundation (R1–R4) | Controller, in-session agent, standalone server, 45 tools, redirected-drive transfer | merged |
| Provenance (R5) | Manifest verifier with verify/add/refresh | merged |
| Hot paths (R7) | One-pass UTF-16LE clipboard decode; area-average screenshot downscale | merged 2026-12-11 |

Not shipped, and not implied by anything in this README:

| Next wave | What it adds |
| :-- | :-- |
| SSH composition | A second protocol behind one MCP surface, with its own trust-on-first-use and job model. No SSH code path exists today. |
| Unified strict TOML | One `sallyport.toml` for both protocols. `win-rdp-mcp.toml` is the retained legacy name for the current RDP-only settings. |
| Output spool and input staging | A bounded FIFO spool for large output and chunked stdin for large command input. |
| Unified MCP adapter | One registry and namespace across protocols, replacing the retained per-role tool registration. |

There is no release, no deployment, and no production-readiness claim. The repository is private; the plan is to keep the RDP foundation honest and testable while the next waves land, not to present it as a finished remote-access product.

## 📄 License

[GPL-3.0-only](LICENSE) © 2026 4q4r. Upstream RDP attribution and dependency notices are in [NOTICE](NOTICE); the retained SSH MIT notice is in [LICENSES/ssh-mcp-MIT.txt](LICENSES/ssh-mcp-MIT.txt).
