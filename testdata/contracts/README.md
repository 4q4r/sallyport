# IF-1 contract fixtures

These are W1 contract artifacts, not a running backend or MCP server.

- `source-inventory.json` records all 45 immutable RDP capabilities and all 110
  source-property occurrences. Each property retains its schema and source-handler
  references. `Shell.timeout` becomes `timeout_seconds`; `PortCheck.timeout`
  becomes `connect_timeout_seconds`. Neither legacy spelling is accepted.
- `namespace-inventory.json` records the additional 30 IF-1 tool names. Together
  with the 45 preserved capabilities, the registry has exactly 75 unique names.
- `if1-*.go.txt` are declaration fixtures extracted from the reviewed IF-1. The
  AST test compares every declared type and field against the materialized types.
- `input-schemas.json` publishes closed flat input schemas, starting defaults,
  ranges and selector alternatives. They use the campaign's starting policy;
  consumers must apply the actual narrowed effective limits. Handle maximum is
  native-architecture dependent (uint64 on 64-bit, uint32 on 32-bit).
- `output-schemas.json` and `output-fixtures.json` freeze closed public DTO shapes,
  explicit seconds, UTC timestamps, base64 bytes, derived decoded byte counts and
  safe error/ACK receipts. These are starting-policy schema artifacts; final
  serializers still enforce actual whole-envelope budgets before effects.

`OperationInfo.task_id` is omitted when a controller-local producer has no agent
task. When present it must contain exactly 32 lowercase hexadecimal characters;
empty strings and null are invalid. The same rule applies inside operation pages
and RDP replies. Actual `TaskInfo.id` and other issued handles/generations remain
required. Fixture keys with a dot suffix name a mode of the schema before the dot.
Operation fixtures cover controller-local and agent-backed producers, including
a mixed page and both RDP reply operation modes; their IDs are synthetic tests.

`TaskInfo.result_ref` is omitted for an inline/non-streamed task. A present value
must still be exactly 32 lowercase hexadecimal characters; empty strings and null
reject. Task fixtures cover inline and streamed metadata, a mixed task page, an
inline reply with content and a managed reply. Task IDs and operation IDs remain
required; an absent result association does not fabricate a streamed result.

Runtime decoding and direct Go validation use the same private field and
cross-field rules. Optional values retain their `Present` bit and their effective
default `Value`; callers must not substitute a zero value for an absent default.
SSH dimensions normalize absent/zero to 80/24 during decoding. Validation is pure
and does not mutate directly constructed requests.

Monitor existence, actual desktop geometry, element-map membership, registered
cursor/handle ownership, resolved network policy, local versus controller process
mode, target path grants, and current generations require the authorized runtime
snapshot. W1 checks representability, syntax, selector completeness and declared
limits; W6/W7/W8/W9 enforce those state-dependent predicates before effects.

FileRead supports `utf-8` and `binary`; FileWrite writes UTF-8 and rejects other
encoding labels, rather than silently ignoring them as the source does. Meaningful
empty clipboard/type text, file content, default registry value names, registry
string data and zero-byte base64 uploads are preserved. `RegWrite.reg_type`
accepts ASCII case variants and normalizes to uppercase before validation;
non-ASCII lookalikes are rejected by both decoding and direct validation. An
omitted type retains the `REG_SZ` default.
Local-path copy arguments require a controller and reject local-target endpoints.

Regenerate golden schema/DTO files only deliberately with
`go test ./internal/contract ./internal/toolargs -update-fixtures` using the
campaign's absolute cache and task-temporary environment. The generator writes
every golden and then exits 1 by design; follow it with a normal run, which
compares without rewriting. No runtime dependency was introduced.
