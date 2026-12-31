# Configuration

Sallyport reads exactly one strict TOML file. The operator selects it explicitly; there is no
working-directory search, `HOME` fallback, alternate-file chain, environment override or CLI
precedence. Unknown keys, duplicate keys, wrong value types, explicit zero/negative values where a
positive value is required, and an unreadable or missing file are startup errors.

```sh
sallyport serve -transport <stdio|streamable-http> -config <file>
sallyport agent -transport <stdio|streamable-http|rdpvc> -config <file> [-build <16-hex>]
```

A relative `--config` path is resolved against the process working directory once. Relative
operator paths *inside* the file (certificates, keys, credential files, trust files, spool and
staging directories, the log file) are resolved once against the directory of the configuration
file. `~/` is the only home expansion; no environment substitution is performed.

Configuration is immutable for the life of the process. Changing any value requires a restart.
A restart never retargets an existing target ID: if `targets.win` pointed at host A before the
restart, handles created under that generation are invalid and must not be reused for host B.

## Process mode and transport

`ModeOptions` validates the selected launch pair. One schema serves every mode.

| Mode | Transport | Allowed |
| --- | --- | --- |
| `serve` | `stdio` | yes |
| `serve` | `streamable-http` | yes |
| `serve` | `rdpvc` | no (agent only) |
| `agent` | `stdio` | yes |
| `agent` | `streamable-http` | yes |
| `agent` | `rdpvc` | yes |

`serve` (controller) rejects any `mode = "local"` target profile. `agent` accepts local and remote
profiles. HTTP options are projected only for `streamable-http`; a `stdio` projection carries no
incoming HTTP policy. Every HTTP projection requires nonempty `allowed_hosts` and
`allowed_origins`; this requirement is checked when the HTTP mode is selected, so a stdio-only
process may leave them absent.

## Global keys and defaults

Byte values are exact bytes. Time values are positive integer seconds (milliseconds for reconnect
delays); fractional values and numeric strings are rejected.

### `[server.http]`

| Key | Default | Rules |
| --- | --- | --- |
| `address` | `"127.0.0.1:8090"` | Literal `host:port`; port 1–65535; no empty host; no name resolution. |
| `network_enabled` | `false` | Opts into non-loopback/protected HTTP. A non-loopback address requires `true`. |
| `allowed_hosts` | `[]` | Host or `host:port` entries without a scheme, userinfo, path or query. Required for HTTP mode. |
| `allowed_origins` | `[]` | Absolute `http(s)://host[:port]` origins without path/query/fragment. Required for HTTP mode. |
| `client_ip_allowlist` | `[]` | Literal IP or CIDR only. Empty adds no incoming-address restriction. See below. |
| `max_request_body_bytes` | `4194304` | Positive; whole serialized HTTP body. |
| `certificate_file` | `""` | TLS certificate. Must be set together with `key_file`. |
| `key_file` | `""` | TLS private key. Must be set together with `certificate_file`. |

`network_enabled = true` requires both TLS files and verified OAuth. A loopback address may run
without `network_enabled`, TLS or OAuth under the explicit trusted-local process policy; it may not
silently widen to a non-loopback bind. Empty `client_ip_allowlist` never relaxes TLS/OAuth or
Host/Origin checks.

### `[server.http.oauth]`

| Key | Default | Rules |
| --- | --- | --- |
| `enabled` | `false` | Requires `network_enabled = true`. Disabled forbids every other key in this table. |
| `issuer` | `""` | Absolute `http(s)` URL; plaintext HTTP only for loopback. |
| `audience` | `""` | Nonempty resource audience without surrounding whitespace or control characters. |
| `required_scopes` | `[]` | Nonempty scope tokens without spaces or control characters; duplicates removed. |
| `metadata_path` | `"/.well-known/oauth-protected-resource"` | Absolute path; no query or fragment. |
| `jwks_url` | `""` | Absolute `http(s)` URL; plaintext HTTP only for loopback. |
| `principal_mappings` | `[]` | Array of `{issuer, subject, principal}` tables. |

Each principal mapping requires a valid issuer URL, a nonempty subject, and a non-reserved principal
identifier. Duplicate normalized `issuer`/`subject` pairs reject. `local` is reserved for the process
trust principal and cannot be mapped.

This is MCP **resource-server** OAuth: the server validates externally issued access tokens. It is
not the removed standalone-agent OAuth *client* configuration (client ID/secret/redirect URIs).

### `[server.stdio]`, `[server.timeouts]`, `[server.limits]`

| Key | Default | Rules |
| --- | --- | --- |
| `stdio.max_request_bytes` | `4194304` | Positive; whole newline-delimited JSON message excluding the delimiter. |
| `timeouts.request_read_seconds` | `30` | Positive; read/decode deadline, not remote execution time. |
| `timeouts.request_seconds` | `660` | Positive; whole decoded request lifetime. |
| `timeouts.queue_wait_seconds` | `30` | Positive; eligible queue budget. |
| `timeouts.shutdown_grace_seconds` | `10` | Positive; stop admission, join work, clean private files. |
| `limits.list_items_max` | `1000` | Positive int32, at most `1000` (the fixed access-layer page ceiling); larger values are rejected rather than silently clamped. It bounds tool argument list sizes; the access target listing keeps its own fixed 100/1000 page limits and is not configured by this key. |

`request_seconds` must accommodate queue wait + RDP establishment + the largest advertised RDP run
+ shutdown grace. With defaults that is `30 + 20 + 600 + 10 = 660` seconds. A shorter request
lifetime is rejected instead of silently truncating a 600-second maximum run.

### `[output]`

| Key | Default | Rules |
| --- | --- | --- |
| `max_response_bytes` | `3145728` | Positive; whole serialized JSON-RPC response. |
| `page_bytes_default` | `1048576` | Positive; must not exceed `page_bytes_max`. |
| `page_bytes_max` | `1048576` | Positive; two copies of the worst-case base64 encoding (structured content plus duplicated JSON text) plus 4096-byte envelope reserve must fit `max_response_bytes`. |
| `max_unread_bytes` | `67108864` | Positive aggregate unread spool quota. |
| `max_unread_bytes_per_result` | `8388608` | Positive; must not exceed `max_unread_bytes`. |
| `initial_bytes_per_stream` | `65536` | Positive; must not exceed `max_unread_bytes_per_result`. |
| `max_results` | `384` | Positive uint32. |
| `max_blocks` | `128` | Positive uint32. |
| `result_idle_ttl_seconds` | `600` | Positive; terminal retention. |
| `spool_directory` | `""` | Absent selects one private per-process directory beneath the OS temporary root. |

### `[input]`

| Key | Default | Rules |
| --- | --- | --- |
| `chunk_bytes` | `65536` | Positive; base64 encoding plus envelope reserve must fit `MaxArgumentBytes`. |
| `max_upload_bytes` | `268435456` | Positive; must not exceed `max_staging_bytes`. |
| `max_staging_bytes` | `1073741824` | Positive aggregate staging quota. |
| `max_uploads` | `16` | Positive uint32. |
| `upload_idle_ttl_seconds` | `600` | Positive. |
| `staging_directory` | `""` | Absent selects one private per-process directory beneath the OS temporary root. |

### `[ssh]`

| Key | Default | Rules |
| --- | --- | --- |
| `allowed_hosts` | `[]` | Required nonempty when SSH is enabled. Whole-host globs: `*` spans dots, `?` is one character. `[]`, `{}`, escapes, schemes, userinfo, ports, slashes and CIDR syntax are rejected. |
| `allowed_resolved_ips` | `[]` | Required nonempty when SSH is enabled. Exact IP literals only, or the sole entry `*` to permit any resolved address; no CIDR, zones or names. `*` must be the only entry. |
| `allow_raw_targets` | `false` | Operator switch for raw SSH. Also requires at least one registered SSH credential. |
| `known_hosts_file` | `""` | Raw-endpoint trust pair: known_hosts file for raw endpoints. Empty leaves raw endpoints failing closed with `trust_required`. Operator path rules apply (`~/` expansion, relative to the config file directory). |
| `pending_trust_file` | `""` | Raw-endpoint trust pair: pending-trust file where first-seen raw host keys park for local `sallyport trust approve`. Optional. |
| `max_connections` | `16` | Positive uint32. |
| `max_jobs` | `256` | Positive uint32. |
| `max_jobs_per_connection` | `50` | Positive; must not exceed `max_jobs`. |
| `max_queued_per_connection` | `32` | Positive; must not exceed `max_jobs_per_connection`. |
| `connect_timeout_seconds` | `10` | Positive; DNS/dial/auth/session setup per attempt. |
| `command_timeout_seconds` | `30` | Positive; must not exceed `command_timeout_max_seconds`. |
| `command_timeout_max_seconds` | `600` | Positive. |
| `reconnect.retries` | `2` | Nonnegative uint32. |
| `reconnect.initial_delay_ms` | `250` | Nonnegative. |
| `reconnect.max_delay_ms` | `4000` | Nonnegative; at least `initial_delay_ms`. |

SSH is enabled by `allow_raw_targets`, any SSH profile, or any SSH host/resolved-IP policy. When
enabled, both `allowed_hosts` and `allowed_resolved_ips` are mandatory. `allowed_resolved_ips` is
either a list of exact IP literals or the sole wildcard entry `*`, which permits any resolved
address; mixing `*` with exact addresses is rejected. A hostname profile must match a host glob; an
IP-literal profile must be listed in `allowed_resolved_ips` unless the global policy is `*`. A
profile's `allowed_resolved_ips` must be a nonempty subset of the global set, or the sole entry `*`
only when the global policy is `*`; under a global `*` a profile may omit the key (inherits `*`),
use `["*"]`, or narrow to exact IPs. The effective set is the only set the dialer may use. A
profile that sets the key must list at least one address; an explicitly empty list is rejected,
while omitting the key inherits the global set. This outbound policy is separate from the incoming
HTTP client-IP policy.

### `[rdp]`

| Key | Default | Rules |
| --- | --- | --- |
| `inline_result_bytes` | `32768` | Positive; the encoded wire allowance for one inline result. The worst legal case expands nineteen copies (one raw `<`, `>`, or `&` byte costs six bytes in the HTML-escaped structured copy, seven in the re-escaped duplicated JSON text, and six more when an image block's MIME is emitted a third time as `mcp.ImageContent.mimeType`) plus the 4096-byte envelope reserve, which must fit `output.max_response_bytes`: `19 × inline_result_bytes + 4096 ≤ output.max_response_bytes`. Quotes and backslashes cost at most four times, U+2028/U+2029 at most 6.33 times, and base64 data twice. |
| `connect_timeout_seconds` | `20` | Positive; establishment attempt. |
| `shell_timeout_seconds` | `30` | Positive; must not exceed `shell_timeout_max_seconds`. |
| `shell_timeout_max_seconds` | `600` | Positive; reaches the full advertised Shell run. |
| `tool_timeout_seconds` | `180` | Positive; must not exceed `tool_timeout_max_seconds`. |
| `tool_timeout_max_seconds` | `600` | Positive. |
| `transfers.max_active` | `16` | Positive uint32. |
| `transfers.window_chunks` | `1` | Positive uint32. |
| `transfers.chunk_bytes` | `65536` | Positive; at most 64 MiB per RDPVC JSON frame. |
| `limits.max_connections` | `8` | Positive uint32. |
| `limits.max_operations` | `128` | Positive uint32. |
| `limits.max_pending_tasks` | `32` | Positive; must not exceed `max_task_records`. |
| `limits.max_task_records` | `256` | Positive uint32. |
| `limits.max_task_history` | `100` | Positive; must not exceed `max_task_records`. |
| `limits.max_elements` | `500` | Positive int32. |
| `limits.max_image_width` | `16384` | Positive int32. |
| `limits.max_image_pixels` | `16777216` | Positive. |
| `reconnect.*` | same as SSH | Retry/backoff bounds. |

#### `[rdp.tools]`

| Key | Default | Rules |
| --- | --- | --- |
| `tier2_enabled` | `true` | Positive replacement for legacy `security.disable_tier2` (inverted). |
| `tier3_enabled` | `false` | Explicit destructive-tool opt-in. |
| `enabled` | `[]` | Explicit `rdp_*` selection; empty means no global allowlist narrowing. |
| `disabled` | `[]` | Explicit `rdp_*` exclusion. A tool in both lists rejects. |

Profile tool lists intersect this selection and the principal grant. A profile can never re-enable
a globally disabled tool.

### `[logging]`

| Key | Default | Rules |
| --- | --- | --- |
| `level` | `"info"` | `debug`, `info`, `warn` or `error`. |
| `destination` | `"stderr"` | `stderr` or `file`; never stdout. |
| `file_path` | `""` | Required for `file`, rejected for `stderr`. |
| `max_file_bytes` | `10485760` | Positive. |
| `max_files` | `3` | Positive uint32; includes the active file. |

Diagnostics never include raw commands, typed text, payload/file/clipboard contents, tokens,
passwords, private keys/passphrases or unredacted underlying errors.

## Target profiles

```toml
[targets.win]
protocol = "rdp"          # "rdp" or "ssh"
mode = "remote"           # "remote" or "local"
host = "192.0.2.20"
port = 3389               # default 3389 for rdp, 22 for ssh
username = "administrator"
domain = "LAB"            # RDP only; blank means a local account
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
certificate_sha256 = "…64 lowercase hex…"

[targets.win.limits]
max_operations = 64
page_bytes_default = 32768
shell_timeout_seconds = 20
```

Rules:

- Target and credential IDs are 1–128 ASCII letters, digits, `_` or `-`.
- A remote profile requires `protocol`, `mode = "remote"`, `host`, `username` and
  `credential_ref`; the credential kind must authenticate that protocol (`rdp_password` for RDP;
  `ssh_password`, `ssh_key` or `ssh_agent` for SSH).
- SSH profiles reject RDP-only `domain`, `session`, `agent` and `trust.certificate_sha256`.
  RDP profiles reject SSH-only `trust.known_hosts_file`, `trust.pending_trust_file` and outbound
  `allowed_resolved_ips`.
- Profile limits may only narrow global values. A profile default may not exceed the global
  default even when it remains under the global maximum. Protocol-inapplicable limit keys reject.
  After narrowing, the complete cross-field feasibility suite is revalidated, so a profile cannot
  lower `max_jobs` below the inherited `max_jobs_per_connection`, or `max_task_records` below the
  inherited `max_pending_tasks` or `max_task_history`.
- A local profile requires `protocol = "rdp"`, `mode = "local"` and rejects host, port, username,
  domain, credential, outbound resolved IPs, session bootstrap, agent and trust settings. It never
  dials and never reads a remote credential. `serve` rejects it; `agent` accepts it.
- Every target choice is explicit. There is no default profile, implicit single-profile selection
  or raw/profile mixing.

## Credentials

```toml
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
```

| Kind | Required | Forbidden |
| --- | --- | --- |
| `ssh_password` | `password_file` | key/passphrase/agent fields |
| `ssh_key` | `key_file` | password/agent fields; `passphrase_file` optional |
| `ssh_agent` | `agent_endpoint` | password/key/passphrase fields |
| `rdp_password` | `password_file` | key/passphrase/agent fields |

There is no fallback chain: no agent → key → password discovery, no `SSH_AUTH_SOCK` probe and no
environment binding. Loading configuration never opens a credential file; a missing file is carried
as a path and fails only when an authorized operation actually needs it. No credential value or
file content is logged or echoed.

## Grants and authorization

```toml
[[access.grants]]
principal = "alice"
targets = ["win", "linux"]
tools = ["rdp_snapshot", "rdp_click", "ssh_execute"]
credentials = ["win-password", "ssh-key"]
raw_ssh = true
```

- One grant per principal; duplicate principals reject.
- `tools` is required and nonempty; `targets` is required unless `raw_ssh = true`.
- Every target/credential reference must exist.
- `raw_ssh = true` requires both `ssh.allow_raw_targets = true` and at least one granted SSH
  credential. Raw SSH therefore needs operator enablement *and* a grant for protected principals.
- `principal = "local"` is reserved and rejected. The process-trust principal (`local`, used by
  stdio and explicit trusted-loopback mode) is authorized for every configured profile and tool;
  its access is narrowed only by profile tool lists and protocol consistency. It does not need a
  synthetic grant.
- Effective access is the intersection of global tool policy, profile tool list, and principal
  grant. Credentials are read only after target, tool and credential authorization; the `access`
  package performs no file, DNS, dial or backend I/O.
- Authorization checks every handle again on use. Foreign, unknown, revoked or stale handles share
  one bounded `not_found` surface. Revocation blocks new and continued privileged access until a
  new policy generation is constructed.

For a local process-trust principal, raw SSH is gated only by `ssh.allow_raw_targets`, the global
host/resolved-IP policy, and the existence of the selected registered SSH credential; the caller
still selects an explicit `credential_ref` and cannot supply a secret value or arbitrary path.
Raw endpoints take their host-key trust files from `[ssh] known_hosts_file` and
`pending_trust_file` (named profiles keep `targets.<id>.trust`): without `known_hosts_file` a raw
connect fails closed with `trust_required`, and with `pending_trust_file` set an unknown raw host
key parks pending for `sallyport trust approve`.

## Incoming HTTP client IP policy (C1)

`server.http.client_ip_allowlist` is the sole incoming client-IP policy for integrated and
standalone HTTP. It is separate from outbound SSH `allowed_resolved_ips`, from Host/Origin checks,
and from OAuth identity. W10 checks only the actual request `RemoteAddr`; `Forwarded`,
`X-Forwarded-For` and `X-Real-IP` never change peer identity.

Accepted entries are literal IPv4/IPv6 addresses or CIDR prefixes:

- Blank entries, surrounding whitespace, malformed values, duplicate normalized entries and IPv6
  zones reject. No DNS lookup occurs.
- A bare address becomes `/32` or `/128`.
- Host bits are masked deterministically (`192.0.2.7/24` → `192.0.2.0/24`).
- An IPv4-mapped IPv6 address unmaps to IPv4. A mapped CIDR `/96`–`/128` becomes IPv4
  `/(bits−96)` before masking (`::ffff:192.0.2.7/120` → `192.0.2.0/24`). A mapped prefix shorter
  than `/96` rejects with migration guidance rather than being widened or truncated.
- Ordinary IPv6 prefixes remain IPv6.

`config.HTTPOptions.ClientIPPrefixes` is a normalized, independently owned slice. Each
`ModeOptions` projection returns its own copy; caller mutation cannot change the running snapshot
or another projection.

Empty prefixes add no incoming-address restriction after a valid peer is parsed. Nonempty prefixes
require membership. Malformed or zone-bearing peers are denied. Only the exact `/health` path
bypasses the IP restriction; it exposes no configuration, identity, target, credential or backend
state. PRM at `oauth.metadata_path` is exempt from Bearer authentication but remains IP-filtered.
OAuth-public paths are not an IP bypass list. Denial precedes token processing, SDK dispatch and
every protected effect, and the error never echoes arbitrary peer/header text.

## Aggregate feasibility

Startup rejects a configuration whose bounds cannot be honored together. The same suite runs
again after every profile narrows its limits, so a derived ordering can never be widened through a
combination of narrowed fields. Arithmetic that would overflow an `int64` byte or duration sum is
rejected as infeasible rather than wrapping:

- `page_bytes_default ≤ page_bytes_max`; two encoded copies of `page_bytes_max` + 4096 ≤ `max_response_bytes`.
- `max_unread_bytes_per_result ≤ max_unread_bytes`; `initial_bytes_per_stream ≤` per-result quota.
- `chunk_bytes ≤ max_upload_bytes ≤ max_staging_bytes`; encoded chunk + 4096 ≤ `MaxArgumentBytes`.
- nineteen copies of `rdp.inline_result_bytes` (the encoded wire allowance for one inline result; the HTML-escaped structured copy plus the duplicated JSON text cost six plus seven bytes for each raw `<`, `>`, or `&`, and an image block's MIME is emitted a third time as `mcp.ImageContent.mimeType` for six more; quotes and backslashes cost at most four times, U+2028/U+2029 at most 6.33 times, base64 data twice) + 4096 ≤ `max_response_bytes`.
- `transfer chunk_bytes ≤ 64 MiB`.
- `max_jobs_per_connection ≤ max_jobs`; `max_queued_per_connection ≤ max_jobs_per_connection`.
- `max_pending_tasks ≤ max_task_records`; `max_task_history ≤ max_task_records`.
- Default run timeouts ≤ their maxima; reconnect `max_delay_ms ≥ initial_delay_ms`.
- `request_seconds ≥ queue_wait + rdp.connect_timeout + max(shell_timeout_max, tool_timeout_max)
  + shutdown_grace`.

`MaxArgumentBytes = min(4 MiB, server.http.max_request_body_bytes, server.stdio.max_request_bytes)`.
No tool argument can raise any cap.

## Minimal example

```toml
# Empty apart from this comment: every value uses its documented default.
```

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

See `testdata/config/integrated.toml` for a full integrated controller/agent example and
`testdata/config/standalone-local.toml` for a standalone local-target example.

## Removed controls

There is no hot reload, no second parser, no fallback configuration file and no per-call insecure
TLS/host-key/allowlist switch. Removed legacy keys, flags and environment variables are listed with
their dispositions in [migration.md](migration.md).
