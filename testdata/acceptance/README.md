# W12 acceptance evidence

`rows.tsv` maps every CP checkbox (and the inventory, migration, C1 and fault
sub-rows) to one executable command and one honest result. The runner builds
the artifact under test and writes:

- `ledger.tsv` — one row per requirement with section, row id, requirement,
  kind, exact command, result, note, artifact path, artifact SHA-256, base
  commit and head commit.
- `summary.md` — verdict, artifact identity, per-section counts and every
  non-pass row.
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

`kind` values:

- `test` — W12-owned real-process integration/security test in
  `tests/integration` or `tests/security`.
- `product` — an existing owning-package test that pins the invariant at a
  lower boundary; used when the CP checks an internal state machine rather
  than transport-observable behavior.
- `process` — the CP's red → implement → green process step; the acceptance
  rerun re-executes the focused suite, under race where the CP requires it.
- `gate` — a strict project gate script under `scripts/gates/`.
- `blocked` — the environment cannot produce the required evidence; the note
  names the missing input.
