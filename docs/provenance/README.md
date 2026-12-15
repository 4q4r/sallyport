# Provenance evidence — classification, notices, dependencies

This directory records the machine-checkable G10 provenance evidence for the
RDP foundation. It is evidence, not a release approval. No publication, remote
creation, deployment or upstream mutation is part of this record.

## Verdict

The manifest verifier passes against the two immutable source checkouts:

```text
tracked=508 records=508 non-self=507 destination-hashed=507 sources=143: PASS
classes: imported-modified=106 imported-verbatim=37 new=365
pins: ssh-mcp=672cb2971c470b8ecfc7a7148b9b80261b7b2469 win-rdp-mcp=bf2faaf5a7001b420f19259e17f9c627eea0c723
```

Command (run from the repository root):

```sh
go run ./cmd/provenance verify \
  --source win-rdp-mcp=/home/whoami/projects/remote-any-mcp/win-rdp-mcp \
  --source ssh-mcp=/home/whoami/projects/remote-any-mcp/ssh-mcp
```

Exit status `0`. The same check is the `provenance` gate stage
(`scripts/gates/provenance.sh:31`), which resolves the two source directories
and fails closed if either is unavailable.

## Pinned sources

| Source | Manifest pin | Live checkout `git rev-parse HEAD` | Match |
| :-- | :-- | :-- | :-- |
| `stubbedev/win-rdp-mcp` | `bf2faaf5a7001b420f19259e17f9c627eea0c723` | `bf2faaf5a7001b420f19259e17f9c627eea0c723` | yes |
| `denysvitali/ssh-mcp` | `672cb2971c470b8ecfc7a7148b9b80261b7b2469` | `672cb2971c470b8ecfc7a7148b9b80261b7b2469` | yes |

Both checkouts reported an empty `git status --porcelain`. They are reference
snapshots and were not modified by this pass. The pins are also stored in
`provenance.json` under `snapshots`.

The manifest contains 143 upstream-derived records:

- 142 from `win-rdp-mcp` (36 imported-verbatim, 106 imported-modified);
- 1 from `ssh-mcp` (imported-verbatim: the retained MIT notice).

The single SSH record is `LICENSES/ssh-mcp-MIT.txt`; no SSH source code is
shipped at this stage. `provenance.json` records `not_imported.ssh_source` to
make that boundary explicit.

## Classification method and counts

The tool defines three classes (`go run ./cmd/provenance add --help`):

- `new` — authored for this repository; carries no source fields;
- `imported-verbatim` — copied unchanged from a pinned snapshot; source and
  destination SHA-256 must be equal;
- `imported-modified` — imported with local modifications; source and
  destination SHA-256 must differ and the modifications array explains why.

Current distribution over 500 records (the manifest self-record included):

| Classification | Records | Check performed | Result |
| :-- | --: | :-- | :-- |
| `imported-verbatim` | 37 | every record has source repository, commit, path and digest; source digest equals destination digest | 37/37 equal; 0 missing fields |
| `imported-modified` | 106 | every record has source fields; source and destination digests differ | 106/106 differ; 0 missing fields |
| `new` | 357 | no source fields present | 357/357 have no source fields |
| **Total** | **500** | verifier reports no duplicate paths, no stale destination hashes, no missing record for a tracked file | PASS |

The verifier hashes complete destination file bytes; `provenance.json` excludes
only its own self-record from the destination hash map (`hash_scope`). A
tracked file without a record is a hard failure, which is why adding this
document requires an explicit `provenance add` record rather than a hand edit.

## Modification marks

Per-file modification reasons are stored in `provenance.json` and are never
rewritten, removed or reordered by `refresh`; a refresh appends one dated note
to each changed record.

| Fact | Value |
| :-- | :-- |
| Files carrying at least one modification note | 254 of 500 (the manifest self-record included; 253 non-self) |
| — of those, `imported-modified` | 106 |
| — of those, `new` | 148 |
| Total modification notes | 667 |
| Notes containing a date | 578 |
| Notes without an embedded date (legacy/bootstrap wording) | 89 |
| Dated note distribution | 2026-12-06: 64; 2026-12-08: 44; 2026-12-09: 11; 2026-12-10: 77; 2026-12-11: 137; 2026-12-12: 127; 2026-12-13: 67; 2026-12-14: 51 |
| Notes beginning with the `W0-Q` wave prefix | 119 |

Each evidence refresh appends one dated note to every changed record and to
the manifest self-record; the table counts the manifest as of the last refresh.
Earlier notes are untouched and remain append-only.

## Windows smoke coverage (W14)

The 32 records under `scripts/smoke/` are `new`: the disposable-guest control
(`compose.yaml`, `oem/`, `agent/`), the evidence drivers (`smoke.sh`, `ctl.py`,
`mcp_client.py`), the job files and the eleven scenarios. This round adds
`scenarios/03-agent-bootstrap.json`, `scenarios/09-cancel.json`,
`scenarios/10-install-task.json` and `jobs/48-install-task.cmd`, and extends
`04-large-file-read.json`, `07-reconnect.json`, the target tool grants and the
cleanup job. They drive the built product on a Windows 11 guest; the guest
disk, ISO, credentials and evidence stay outside the repository
(`scripts/smoke/README.md`).

The executed native evidence is recorded in `docs/platforms.md`, section
"Native Windows execution (W14 smoke)". The second authorized run on the same
preserved guest is recorded there as well: forced reconnect, close/join, the
stock install task and the managed-path wire-probe defect; the guest was kept
intact until the fix retest and has since been torn down (`docs/platforms.md`,
section "Element 11 — teardown and disk-return, measured by the controller").
The `windows/amd64` and `windows/386` target rows and the G9 status
(`docs/platforms.md`, section "G9 status") state exactly which elements ran and
which remain unexecuted. No binary, archive, notice or dependency figure in
this document changed in this round: the smoke added harness files and the
agent's loopback `server.http` boundary only.

The top-level `NOTICE` summarizes the bootstrap and quality-wave changes in
narrative form; `provenance.json` is the per-file authority. The `README.md`
section "Provenance and licensing" states "At R7 HEAD" numbers
(212 tracked, 69 new) — those are explicitly historical R7 figures, not the
current manifest counts. This document does not edit that README.

## Retained notices

| Path | Manifest class | Bytes | SHA-256 | What it retains |
| :-- | :-- | --: | :-- | :-- |
| `LICENSE` | `imported-verbatim` | 35146 | `c53a65c2fd561c87eaabf1072ef5dcab8653042bc15308465f52413585eb6271` | GNU GPL version 3 text, byte-identical to `win-rdp-mcp` at the pinned commit |
| `internal/grdp/LICENSE` | `imported-verbatim` | 35146 | `c53a65c2fd561c87eaabf1072ef5dcab8653042bc15308465f52413585eb6271` | Nested GPLv3 text retained with the imported `grdp` tree, byte-identical to upstream |
| `LICENSES/ssh-mcp-MIT.txt` | `imported-verbatim` | 1062 | `3e2b52932b39d31d9cd062d4ece3310b6e2edb0e919ee142678f2941e34887f3` | Complete MIT copyright/permission notice for `denysvitali/ssh-mcp` (Copyright © 2025 Denys Vitali), byte-identical to the pinned source `LICENSE` |
| `NOTICE` | `new` | 3493 | `d78e7042ef9aa7d491e51e6f2e1c87e17e84f3a13121507d9b3618bf7a25d468` | Upstream attribution, snapshot pins, GPL-3.0-only statement, bootstrap/quality modification summary, SSH notice reference, and the explicit statement that the historical grdp attribution chain is not independently cleared |

Byte-equality was checked directly, not inferred:

```sh
sha256sum LICENSE internal/grdp/LICENSE LICENSES/ssh-mcp-MIT.txt
git -C <win-rdp-mcp> show bf2faaf:LICENSE | sha256sum
git -C <win-rdp-mcp> show bf2faaf:internal/grdp/LICENSE | sha256sum
git -C <ssh-mcp> show 672cb29:LICENSE | sha256sum
```

The three upstream hashes equal the corresponding destination hashes above.

The repository declares `GPL-3.0-only` in `README.md` and `NOTICE`. The import
retains the upstream GPL text and the MIT notice for the future SSH
composition. This record makes no claim of independent legal clearance for the
historical attribution comments inside the imported `grdp` tree; `NOTICE`
states that limitation.

## Dependency-license inventory

Method:

```sh
go mod download -json all        # 44 dependency modules, all cache dirs present
go mod verify                    # all modules verified, exit 0
```

`go.mod` declares 11 direct and 13 indirect requirements. The remaining 20
modules are in the test/transitive module graph. Every one of the 44 modules
has at least one license file in the module cache; there are zero modules with
no license file. License families were identified from the retained text (MIT,
BSD-2-Clause, BSD-3-Clause, Apache-2.0); the `go.yaml.in/yaml/v3` module carries
a dual MIT + Apache-2.0 `LICENSE` (the file states "covered by two different
licenses: MIT and Apache" and contains both texts) plus an Apache-2.0
`NOTICE`.

| Module | Version | Declared | License file | Family | SHA-256 prefix | Bytes |
| :-- | :-- | :-- | :-- | :-- | :-- | --: |
| `cloud.google.com/go/compute/metadata` | `v0.3.0` | transitive/test graph | `LICENSE` | Apache-2.0 | `cfc7749b96f63bd3` | 11358 |
| `github.com/BurntSushi/toml` | `v1.6.0` | direct | `COPYING` | MIT | `d21cb1c60785d6d3` | 1079 |
| `github.com/JohannesKaufmann/dom` | `v0.3.1` | indirect | `LICENSE` | MIT | `329c3caefdc1531b` | 1074 |
| `github.com/JohannesKaufmann/html-to-markdown/v2` | `v2.5.2` | direct | `LICENSE` | MIT | `fc004fdf94e3bce8` | 1074 |
| `github.com/agnivade/levenshtein` | `v1.2.1` | transitive/test graph | `License.txt` | MIT | `911d0fb30ff3345e` | 1083 |
| `github.com/andybalholm/cascadia` | `v1.3.4` | transitive/test graph | `LICENSE` | BSD-2-Clause | `04a8e475337d6b99` | 1293 |
| `github.com/aymanbagabas/go-osc52/v2` | `v2.0.1` | transitive/test graph | `LICENSE` | MIT | `11319e34d9dac2f4` | 1070 |
| `github.com/bmatcuk/doublestar/v4` | `v4.10.0` | transitive/test graph | `LICENSE` | MIT | `2391eb152e1f7000` | 1078 |
| `github.com/ebitengine/purego` | `v0.11.3` | indirect | `LICENSE` | Apache-2.0 | `b40930bbcf80744c` | 11357 |
| `github.com/go-ole/go-ole` | `v1.3.0` | direct | `LICENSE` | MIT | `d883dbca28769ff2` | 1119 |
| `github.com/golang-jwt/jwt/v5` | `v5.3.1` | transitive/test graph | `LICENSE` | MIT | `fe26ca41577b9b2b` | 1100 |
| `github.com/google/go-cmp` | `v0.7.0` | transitive/test graph | `LICENSE` | BSD-3-Clause | `17b5d209ba8f9684` | 1479 |
| `github.com/google/jsonschema-go` | `v0.4.3` | direct | `LICENSE` | MIT | `2d56c53449691d85` | 1087 |
| `github.com/lucasb-eyer/go-colorful` | `v1.4.0` | transitive/test graph | `LICENSE` | MIT | `1e4cf2a117516ec1` | 1055 |
| `github.com/lufia/plan9stats` | `v0.0.0-20261101121723-be84dd9509a0` | indirect | `LICENSE` | BSD-3-Clause | `879acfe02d3790e0` | 1522 |
| `github.com/lunixbochs/struc` | `v0.0.0-20241101090106-8d528fa2c543` | direct | `LICENSE` | MIT | `227d1c689dac801b` | 1056 |
| `github.com/mattn/go-isatty` | `v0.0.22` | transitive/test graph | `LICENSE` | MIT | `08eab1118c80885f` | 1099 |
| `github.com/modelcontextprotocol/go-sdk` | `v1.9.0` | direct | `LICENSE` | Apache-2.0 | `af679003d933f045` | 12223 |
| `github.com/muesli/termenv` | `v0.16.0` | transitive/test graph | `LICENSE` | MIT | `233e8cf9a812999c` | 1079 |
| `github.com/pmezard/go-difflib` | `v1.0.0` | transitive/test graph | `LICENSE` | BSD-2-Clause | `2eb550be6801c1ea` | 1445 |
| `github.com/power-devops/perfstat` | `v0.0.0-20260916203055-22a1a467d9f0` | indirect | `LICENSE` | MIT | `d2568033889c7eb3` | 1071 |
| `github.com/rivo/uniseg` | `v0.4.7` | transitive/test graph | `LICENSE.txt` | MIT | `a59885f5f0f3b3c0` | 1072 |
| `github.com/sebdah/goldie/v2` | `v2.8.0` | transitive/test graph | `LICENSE` | MIT | `620aab9715e3ed9d` | 1094 |
| `github.com/segmentio/asm` | `v1.2.1` | indirect | `LICENSE` | MIT | `cca993712df289a5` | 902 |
| `github.com/segmentio/encoding` | `v0.5.4` | indirect | `LICENSE` | MIT | `d6d71a1f7dc6539e` | 1073 |
| `github.com/sergi/go-diff` | `v1.4.0` | transitive/test graph | `LICENSE` | MIT | `27d7f7a027a2ba48` | 1091 |
| `github.com/shirou/gopsutil/v4` | `v4.26.11` | direct | `LICENSE` | BSD-3-Clause | `ad1e64b82c04fb2e` | 3147 |
| `github.com/stretchr/testify` | `v1.12.1` | transitive/test graph | `LICENSE` | MIT | `f8e536c1c7b69581` | 1103 |
| `github.com/tklauser/go-sysconf` | `v0.4.0` | indirect | `LICENSE` | BSD-3-Clause | `fdaaa923d83d44f8` | 1519 |
| `github.com/tklauser/numcpus` | `v0.12.0` | indirect | `LICENSE` | Apache-2.0 | `cfc7749b96f63bd3` | 11358 |
| `github.com/yosida95/uritemplate/v3` | `v3.0.2` | indirect | `LICENSE` | BSD-3-Clause | `0761aadfb1921103` | 1546 |
| `github.com/yuin/goldmark` | `v1.8.2` | transitive/test graph | `LICENSE` | MIT | `c1d6f653c38c8029` | 1071 |
| `github.com/yusufpapurcu/wmi` | `v1.2.4` | indirect | `LICENSE` | MIT | `66e24ffb77bdafac` | 1081 |
| `go.yaml.in/yaml/v3` | `v3.0.5` | transitive/test graph | `LICENSE` MIT + Apache-2.0; `NOTICE` Apache-2.0 | mixed | `d18f6323b71b0b76; f6c2dd3a67b576ea` | 2711 |
| `golang.org/x/crypto` | `v0.59.0` | direct | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |
| `golang.org/x/image` | `v0.48.0` | direct | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |
| `golang.org/x/net` | `v0.63.0` | direct | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |
| `golang.org/x/oauth2` | `v0.38.0` | indirect | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |
| `golang.org/x/sync` | `v0.25.0` | indirect | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |
| `golang.org/x/sys` | `v0.50.0` | direct | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |
| `golang.org/x/term` | `v0.48.0` | transitive/test graph | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |
| `golang.org/x/text` | `v0.44.0` | transitive/test graph | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |
| `golang.org/x/time` | `v0.16.0` | indirect | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |
| `golang.org/x/tools` | `v0.42.0` | transitive/test graph | `LICENSE` | BSD-3-Clause | `911f8f5782931320` | 1453 |

This is an inventory of what the module cache contains, not a legal opinion.
The GPL-3.0-only product distribution must still satisfy the notices of the
actual distributed work; the retained texts above are the ones this repository
ships.

## Binary → commit mapping

DONE for the two gate runs tabulated in `docs/platforms.md`. The gate built all
eight product artifacts at `9cf3c2f` and again at `dbe1a3a`, and every one of
those sixteen artifacts reports `vcs.revision` equal to the commit it was
built from, `vcs.modified=false` and `-trimpath=true`; none reported a
modified VCS state. Per-artifact SHA-256 tables for all eight artifacts of
each run, one `go version -m` sample per run and the gate `meta.txt` are in
`docs/platforms.md`, section "Binary → commit mapping" (`:137-217`).

Two later gate runs — at `d8d92b8` and at the final commit `1e11fdf` — also
built the eight artifacts, but this document holds no per-artifact table for
them. Each was checked by sampling one artifact's VCS stamp and reading the
gate's `SHA256SUMS`. Each crossplatform run wipes and rebuilds the cache
directory (`scripts/gates/crossplatform.sh:14`), so a set survives only until
the next run; the record of those two checks is in the W14 implementation
report and the PR body, not in this document.

## Source-archive check

DONE for the two archives tabulated in `docs/platforms.md`. Archives were
produced with `git archive` at `9cf3c2f` and at `dbe1a3a` and checked against
the manifest of the same commit:

- the archive path set matches the manifest 1:1 — no untracked or cache files,
  0 missing and 0 extra paths on either run;
- every archived file's SHA-256 equals its `destination_sha256` record (the
  manifest self-record excepted): 466 files checked per archive, 0 mismatches
  on either run, so the release inputs tracked in the manifest (`go.mod`,
  `go.sum`, `LICENSE`, `LICENSES/ssh-mcp-MIT.txt`, `NOTICE`,
  `cmd/sallyport/main.go`, `cmd/provenance/main.go`) are all present;
- archive SHA-256, sizes, entry counts and per-run results are recorded in
  `docs/platforms.md`, section "Source archive correspondence" (`:362-409`).

Two further archives were taken and checked the same way — at `d8d92b8` and
at the final commit `1e11fdf` — with the same 1:1 path set, 466 files hashed
and 0 mismatches on each. Those two checks are not tabulated in
`docs/platforms.md`; they are recorded in the W14 implementation report and
the PR body.

No network publication is involved.
