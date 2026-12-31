# Migration from the legacy configuration

The legacy application accepted a TOML file with `[target]`, `[server]`, `[security]` and
`[tools]`, plus per-run CLI flags and, for the standalone agent, environment overrides. The unified
application accepts **one** strict TOML file: `[server]`, `[output]`, `[input]`, `[ssh]`, `[rdp]`,
`[logging]`, `[targets.<id>]`, `[credentials.<ref>]` and `[access]`.

Every removed legacy leaf is detected and reported with migration guidance. A legacy value is
**never** silently ignored, never interpreted as runtime policy and never echoed if it is a secret.
Unknown keys, duplicate keys and wrong value types fail startup.

## Procedure

1. **Inventory** the old configuration file, the launch flags and the environment. The migration
   maps every used setting below; unsupported values must be resolved, not dropped.
2. **Author one unified file.** Move the old single `[target]` identity into an explicit
   `[targets.<id>]` profile. Define an explicit `[credentials.<ref>]` record and link it with
   `credential_ref`. Add `[[access.grants]]` only for non-local network principals.
3. **Move inline secrets.** Create protected files for passwords/keys/passphrases yourself; the
   loader never copies a legacy inline secret into a new file. Reference the files through
   `credentials.<ref>`. Conflicting `[target].password` and `[target].pass_file` values reject.
4. **Resolve insecure legacy values.** An enabled `tls_skip_verify` or `allow_insecure_remote` is
   incompatible with the unified policy and rejects. The unified application always verifies TLS,
   and network HTTP always requires TLS plus verified OAuth.
5. **Convert tool/tier settings.** Invert `disable_tier2`; map `enable_tier3`, `[tools].enable` and
   `[tools].exclude` to the explicit `[rdp.tools]` keys. Profile tool lists may only intersect the
   global selection.
6. **Validate** the single file with the new binary before cutover. Startup fails on any remaining
   legacy key, so a successful start proves the inventory was migrated.
7. **Remove the old layers** — old config discovery, flag precedence, environment overrides and the
   legacy implicit tier selection. Do not leave a silent-ignore or second-fallback path.
8. **Restart.** There is no hot reload. Configuration is immutable for the process lifetime, and an
   existing target ID is never retargeted to a new endpoint; old handles, jobs, operations, tasks,
   results, cursors and uploads belong to the previous generation and are rejected after restart.

## The 25 legacy TOML leaves

Row numbers follow the upstream source audit. “Unified key” is the implemented location, not a
proposal, except where the disposition is “removed”.

| # | Legacy key | Disposition / unified key | Migration note |
| ---: | --- | --- | --- |
| 1 | `[target].host` | `targets.<id>.host` | Explicit named profile; selection is always explicit. |
| 2 | `[target].user` | `targets.<id>.username` | Profile account. |
| 3 | `[target].domain` | `targets.<id>.domain` | RDP only; blank keeps “local account” meaning. |
| 4 | `[target].password` | `credentials.<ref>.password_file` | Move the secret into an operator-created protected file and link it with `targets.<id>.credential_ref`. Never copied or echoed by the loader. |
| 5 | `[target].pass_file` | `credentials.<ref>.password_file` | Register the existing protected file as a credential source. A password/pass_file pair rejects as conflicting. |
| 6 | `[target].width` | `targets.<id>.session.width` | RDP session width. |
| 7 | `[target].height` | `targets.<id>.session.height` | RDP session height. |
| 8 | `[target].agent_exe` | `targets.<id>.agent.binary` | In-session agent binary. |
| 9 | `[target].no_agent` | `targets.<id>.agent.disabled` | Same meaning; the unified key is positive. |
| 10 | `[target].tls_cert_sha256` | `targets.<id>.trust.certificate_sha256` | Operator-configured pin; never a per-call override. |
| 11 | `[target].tls_skip_verify` | **removed** (validation only) | `false` is obsolete and must be removed; `true` (or a non-boolean) is incompatible because the unified policy always verifies TLS. Configure an explicit certificate pin/trusted store instead. |
| 12 | `[server].host` | `server.http.address` | One `host:port` for every HTTP role; per-run listener flags are removed. |
| 13 | `[server].port` | `server.http.address` | Same listener key; the address carries the port. |
| 14 | `[server].allow_insecure_remote` | **removed** | `false` is obsolete; `true` (or a non-boolean) is incompatible with mandatory TLS + verified OAuth for network HTTP. |
| 15 | `[server].auth_key` | **removed** | Legacy standalone-agent bearer key. Integrated and standalone HTTP are MCP resource servers using OAuth. Delete it without copying the value. |
| 16 | `[server].ssl_certfile` | `server.http.certificate_file` | Must be set together with the key file. |
| 17 | `[server].ssl_keyfile` | `server.http.key_file` | Must be set together with the certificate file. |
| 18 | `[security].ip_allowlist` | `server.http.client_ip_allowlist` | Sole incoming client-IP policy for integrated and standalone HTTP. Literal IP/CIDR only; normalized as described below. |
| 19 | `[security].enable_tier3` | `rdp.tools.tier3_enabled` | Explicit destructive-tool selection. |
| 20 | `[security].disable_tier2` | `rdp.tools.tier2_enabled` | **Inverted**: `disable_tier2 = true` → `tier2_enabled = false`; `false` → `true`. A non-boolean is reported without inventing a value. |
| 21 | `[security].oauth_client_id` | **removed** | Legacy standalone-agent OAuth *client* setting. Not the MCP resource server; configure `server.http.oauth` issuer/audience/JWKS. |
| 22 | `[security].oauth_client_secret` | **removed** | Never copied. The resource server validates tokens and needs no client secret. |
| 23 | `[security].oauth_redirect_uris` | **removed** | Redirect URIs belong to an OAuth client, which this resource server is not. |
| 24 | `[tools].enable` | `rdp.tools.enabled` | Explicit `rdp_*` selection; CLI tool flags have no precedence. |
| 25 | `[tools].exclude` | `rdp.tools.disabled` | Explicit exclusion; a tool in both lists rejects. |

## Incoming IP allowlist (row 18)

`security.ip_allowlist` migrates to `server.http.client_ip_allowlist`. It is one policy for both
HTTP roles; there is no duplicate agent-specific runtime source.

- Entries are literal IPv4/IPv6 addresses or CIDR prefixes. Names are not resolved.
- Blanks, surrounding whitespace, malformed values, duplicates after normalization and IPv6 zones
  reject.
- Host bits are masked (`192.0.2.7/24` → `192.0.2.0/24`). A bare address becomes `/32` or `/128`.
- IPv4-mapped IPv6 addresses unmap to IPv4. Mapped CIDRs `/96`–`/128` become the equivalent IPv4
  `/(bits−96)` prefix before masking. A mapped prefix shorter than `/96` rejects with guidance;
  it is never widened or truncated.
- An empty list adds no incoming-address restriction. A nonempty list requires the actual peer
  address to match.
- Enforcement uses the actual request `RemoteAddr`, ignoring `Forwarded`, `X-Forwarded-For` and
  `X-Real-IP`. Only exact `/health` bypasses the IP restriction; PRM remains IP-filtered even
  though it does not require a Bearer token. OAuth-public paths are not an IP bypass list.
- This policy is separate from outbound SSH `ssh.allowed_resolved_ips` (exact addresses or the sole
  wildcard `*`) and from TLS, Host/Origin and OAuth identity.

## Removed CLI flags

Only two operator CLI inputs remain: the process mode/transport selector and `--config` as the
config-path selector. Everything else belongs in the single TOML file.

| Old flag | Disposition |
| --- | --- |
| `-c, --config` | Retained; selects exactly one file. No CWD/home fallback chain. |
| `-t, --target`, `-u, --user`, `-D, --domain` | `targets.<id>` identity. |
| `-p, --pass-file` | `credentials.<ref>.password_file` plus `credential_ref`. |
| `-W, --width`, `-H, --height` | `targets.<id>.session`. |
| `--agent-exe`, `--no-agent` | `targets.<id>.agent.binary` / `.disabled`. |
| `--tls-cert-sha256`, `--tls-skip-verify` | `targets.<id>.trust.certificate_sha256`; skip-verify is removed. |
| `-d, --debug` | `logging.level` / `logging.destination`. |
| `-a, --enable-all`, `-3, --enable-tier3`, `-2, --disable-tier2` | `rdp.tools` (with the tier-2 inversion). |
| `-H, --host`, `-p, --port` (agent listener) | `server.http.address`. |
| `-k, --auth-key` | Removed; see row 15. |
| `--allow-insecure-remote` | Removed; an enabled value fails validation. |
| `--ssl-certfile`, `--ssl-keyfile` | `server.http.certificate_file` / `.key_file`. |
| `--oauth-client-id`, `--oauth-client-secret`, `--oauth-redirect-uris` | Removed; see rows 21–23 and the OAuth distinction below. |
| `--tools`, `-x, --exclude-tools` | `rdp.tools.enabled` / `.disabled`. |
| `--ip-allowlist` | `server.http.client_ip_allowlist`. |
| `--build <16-hex>` | Internal RDPVC bootstrap argument injected by the controller; not operator configuration. |

## Removed environment variables

None of these participate in configuration resolution any more:

| Variable | Disposition |
| --- | --- |
| `WIN_RDP_TARGET_PASS` | Removed; use a protected credential file. |
| `WIN_RDP_MCP_AUTH_KEY` | Removed; no plaintext-network exception. |
| `WIN_RDP_MCP_OAUTH_CLIENT_ID` | Removed; legacy agent OAuth client, not the resource server. |
| `WIN_RDP_MCP_OAUTH_CLIENT_SECRET` | Removed; legacy agent OAuth client secret. |
| `WIN_RDP_MCP_SMOKE_SERVER`, `WIN_RDP_E2E_*` | Test-harness selectors only; never application configuration. |
| `WIN_RDP_MCP_SKIP_DOWNLOAD` | npm wrapper install control; not application configuration. |

## Timeout migration

The legacy RDP path was internally contradictory: an outer three-minute context wrapped a Shell
inner timeout that accepted up to ten minutes (30 seconds by default). The unified configuration
makes the advertised run reachable and validates the whole envelope.

| Legacy setting | Unified key | Unified default / maximum |
| --- | --- | --- |
| RDP Shell inner `Shell.timeout` | `rdp.shell_timeout_seconds` / `rdp.shell_timeout_max_seconds` | 30 s / 600 s |
| RDP other-tool run | `rdp.tool_timeout_seconds` / `rdp.tool_timeout_max_seconds` | 180 s / 600 s |
| RDP `PortCheck` socket timeout | `rdp.connect_timeout_seconds` | 20 s |
| SSH command run | `ssh.command_timeout_seconds` / `ssh.command_timeout_max_seconds` | 30 s / 600 s |
| SSH dial/auth/setup | `ssh.connect_timeout_seconds` | 10 s |
| HTTP read/decode | `server.timeouts.request_read_seconds` | 30 s |
| Eligible queue wait | `server.timeouts.queue_wait_seconds` | 30 s |
| Whole request | `server.timeouts.request_seconds` | 660 s |
| Shutdown grace | `server.timeouts.shutdown_grace_seconds` | 10 s |

Timeout values are positive integers; zero, negatives, fractions and numeric strings reject.
There is no silent clamping. `request_seconds` must cover queue wait + RDP establishment + the
largest maximum run + shutdown grace (`30 + 20 + 600 + 10 = 660` at defaults), so a 600-second Shell
run is not truncated by an unrelated outer deadline. `PortCheck`'s socket timeout is its own
`connect_timeout_seconds`, not the enclosing tool run budget.

## Two different OAuth roles

The legacy `[security].oauth_client_*` fields configured a standalone-agent OAuth **client**
(client ID, secret, redirect URIs). The unified HTTP server is an MCP **resource server**:

- It publishes Protected Resource Metadata and validates access tokens against a trusted issuer,
  resource audience and JWKS.
- It has no client secret and no redirect URIs.
- Verified issuer/subject pairs map to local principals through
  `[[server.http.oauth.principal_mappings]]`; target/tool/credential grants are then enforced.
- A loopback trusted-local process may omit OAuth; network HTTP cannot.

Do not migrate a client secret into `server.http.oauth`. It has no such field.

## Profile cutover and restart

- Profiles are explicit; there is no default profile and no raw/profile mixing.
- `serve` (controller) rejects `mode = "local"`; the standalone agent can use explicit local
  profiles that carry no remote identity or credential and never dial.
- Raw SSH is disabled by default. Enabling it requires `ssh.allow_raw_targets = true`; protected
  network principals additionally need `raw_ssh = true` and an SSH credential in their grant. The
  local process-trust principal needs only operator enablement, the global host/resolved-IP policy
  and a registered SSH credential.
- A configuration change requires a restart. Handles, jobs, operations, tasks, results, cursors and
  uploads from the previous generation are invalid, and a target ID is never rebound to a new
  endpoint.
