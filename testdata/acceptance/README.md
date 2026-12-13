# W12 acceptance evidence

`rows.tsv` maps every CP checkbox (and the inventory, migration, C1 and fault
sub-rows) to one executable command and one honest result. The runner builds
the artifact under test and writes:

- `ledger.tsv` — one row per requirement with section, row id, requirement,
  kind, exact command, result, note, artifact path, artifact SHA-256, base
  commit and head commit. The note of the artifact row carries the
  working-tree state, the build mode, the toolchain and the inventory path.
- `summary.md` — verdict, artifact identity, working-tree state, build mode,
  toolchain, inventory, per-section counts and every non-pass row.
- `$SALLYPORT_ACCEPTANCE_CACHE/logs/` — raw per-row and per-gate logs. These
  stay outside the source tree so no repository commit carries megabytes of
  test output.

Run it from the repository root:

```sh
scripts/verify/acceptance.sh
scripts/verify/acceptance.sh --no-build
scripts/verify/acceptance.sh --match CP-P2 --rows-only
scripts/verify/acceptance.sh --gates-only
```

Results are `PASS`, `FAIL` or `BLOCKED`. Nothing is downgraded to a warning:
a missing scanner, an unavailable platform, a red test and a product gap each
keep their real result and are routed to the owning task in the wave report.
The runner exits non-zero unless every selected row and gate passes.

`--match` takes one selector and compares it, with exact string equality,
against a row's section and row id. It is not a substring or prefix search:
`--match CP-P2` selects that section, `--match CP5-05` selects that one row,
and `--match CP1` selects nothing instead of also selecting `CP10-10` through
`CP19-19`. A selector that matches nothing and an inventory that holds no data
row are failures recorded as a `SEL` row: a run that executes no row proves
nothing and never reports PASS. An inventory line without its six tab-separated
fields, or with an empty command, fails the same way and names the row id.

A `test` or `product` row whose command exits 0 is still `FAIL` when its log
contains `--- SKIP:` or `no tests to run`. `go test` exits 0 both when a
`-run` filter matches nothing and when every matching test self-skips, so rows
run with verbose test output (`GOFLAGS=-v`) and an unavailable check is never
dressed as a pass.

`SALLYPORT_ACCEPTANCE_ROWS` points the runner at another row inventory (the
runner's own guard checks use it); the default is `rows.tsv`, and the path
actually used is recorded in the ledger and the summary.

`kind` values:

- `test` — W12-owned real-process integration/security test in
  `tests/integration` or `tests/security`.
- `product` — an existing owning-package test that pins the invariant at a
  lower boundary; used when the CP checks an internal state machine rather
  than transport-observable behavior.
- `process` — the CP's red → implement → green process step; the acceptance
  rerun re-executes the focused suite, under race where the CP requires it.
- `gate` — a strict project gate script under `scripts/gates/`.
- `select` — the runner's own selection and inventory guard; the row records
  why no row was executed.
- `blocked` — the environment cannot produce the required evidence; the note
  names the missing input.
