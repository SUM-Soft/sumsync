# SumSync — Memory & Scale Budget Verification Harness (`docs/SPEC.md` §13, issue #48)

This document describes the empirical verification harness for the `v0.2`
**Memory & Scale Budgets** acceptance criterion ([`docs/SPEC.md`](SPEC.md) §13):

> Streaming I/O with bounded chunk buffers (`<= 10 MiB` per worker) and bounded
> concurrency semaphore; file contents never buffered whole in RAM; `run_audit_events`
> omits `UnchangedBothSides` and plain `ExcludedBySystemRule` rows by default
> (summary count stored in `sync_runs.unchanged_count`, and `DiffPlan.decisions`
> omits unchanged and system-excluded rows unless verbose diagnostics are requested)
> to keep 500k-entry jobs fast and bounded on disk and RAM. Target baseline:
> `>= 500,000` entries per job.

---

## 1. Fast default regression tests (standard `cargo test --workspace --locked`)

These run in every CI gate — no flags required:

| Test | Crate / file | Verifies |
|---|---|---|
| `bounded_chunk_buffers_copy_synthetic_33mib_stream_via_memory_endpoint` | `sumsync-storage` — `tests/stream_budget.rs` | A synthetic `> 32 MiB` stream (generated from a 4 KiB pattern, never materialized whole) is copied into `MemoryEndpoint` with every observed transfer buffer `<= 10 MiB` (the §13 per-worker budget), the source retains only the 4 KiB pattern, and the committed content digest matches. |
| `bounded_chunk_readback_of_33mib_file_from_memory_endpoint` | `sumsync-storage` — `tests/stream_budget.rs` | A `> 32 MiB` file is read back through a 1 MiB worker buffer with no single read exceeding the buffer, and the streaming hash reproduces the stored content digest. |
| `unchanged_rows_omitted_from_plan_decisions_and_audit_by_default` | `sumsync-runner` — `tests/scale_budget.rs` | `DiffPlan.decisions` omits `UnchangedBothSides` rows by default, `sync_runs.unchanged_count` records the exact summary, `run_audit_events` persists no unchanged rows, and verbose diagnostics (`SyncOptions::verbose_decisions`) materialize them. |

Related existing coverage: `sumsync-engine` `large_plan_summarizes_unchanged_without_materializing_decisions`,
`sumsync-engine` `step0_plain_system_excluded_decisions_omitted_unless_verbose`,
`sumsync-runner` `audit_events_omit_system_excluded_decisions_unless_verbose`,
and `sumsync-state` default audit-omission tests.

## 2. Opt-in 500,000-entry scale harnesses (`#[ignore]`)

Run locally or via manual/nightly CI (never in the default gate — each takes several
minutes and multiple GiB of RAM):

```text
# End-to-end runner harness (MemoryEndpoint pair + in-memory StateStore):
cargo test -p sumsync-runner --test scale_budget -- --ignored --nocapture

# SQLite 500k-row query/index harness (file-backed WAL store):
cargo test -p sumsync-state --test scale_budget -- --ignored --nocapture
```

Both print phase timings via `eprintln!` (visible with `--nocapture`) and fail on any
budget breach (generous wall-clock tripwires that catch quadratic blowups, not
CI-precise timings).

### 2.1 Runner harness — `scale_500k_entries_steady_state_and_incremental_sync`

Populates a `500,000`-entry paired `MemoryEndpoint` fixture + `baseline_entries`
StateStore rows, then verifies:

1. **Steady state:** a fresh 500k-entry plan emits `0` actions and summarizes all
   `500,000` entries via `DiffPlan.unchanged_count` with zero materialized
   `UnchangedBothSides` decisions.
2. **Incremental sync:** 100 mutations (34 left edits, 33 left adds, 33 right deletes
   over disjoint path ranges) execute as exactly `100` actions;
   `sync_runs.unchanged_count == 499,933` (500,000 − 34 edited − 33 deleted);
   `run_audit_events` stays proportional to changed entries (never 500k rows) and
   contains no `UnchangedBothSides` rows; `baseline_entries` converges back to exactly
   `500,000` rows; mutated entries converge on both endpoints.
3. **I1 idempotency at scale:** an immediate replan emits `0` actions and summarizes
   every remaining entry as unchanged.

### 2.2 State harness — `sqlite_500k_baseline_and_audit_query_scale`

Verifies `baseline_entries` load/upsert/prune and `run_audit_events` default filtering
at 500k rows on a file-backed WAL store:

- Bulk fenced insert of `500,000` baseline rows (batched transactions).
- `load_baseline`, fenced single-row `upsert_baseline_entry`, and batched
  `prune_baseline_paths` timings.
- `record_audit_events` over 500k events persists only the `100` non-unchanged rows
  (`omitted_unchanged == 499,900`) and `list_audit_events` over 500k verbose rows.
- DB/WAL size reporting with a sanity ceiling.
- **Linear-scaling check:** per-row `load_baseline` time on a `100k`-row store vs the
  `500k`-row store must stay within a `4.0x` ratio (linear ≈ 1.0; quadratic ≈ 5.0).

## 3. Recorded baseline results

Reference machine: Windows 11 dev workstation, Rust `stable` (MSVC), **debug** build
(`cargo test` default profile — release builds are several times faster), 2026-12-10.
Peak RSS sampled externally (per-process `WorkingSet64` every 400 ms).

### 3.1 Runner 500k harness (debug)

| Phase | Result |
|---|---|
| Seed 500,000 entries per side | `9.3 s` (~53,600 entries/s) |
| Load + persist 500,000 `baseline_entries` rows | `114.7 s` |
| Steady-state plan (500k entries, 0 actions) | `77.9 s` |
| Incremental sync (100 changes: 67 Copy + 33 Delete) | `80.8 s` |
| `run_audit_events` rows persisted | proportional to changes (`<= 200`), 0 unchanged rows |
| `sync_runs.unchanged_count` | `499,933` (exact) |
| I1 replan (500k entries, 0 actions) | `79.3 s` |
| **Total** | **~367 s** |
| **Peak RSS** | **~3,040 MiB (3.0 GiB)** — paired in-memory endpoints + baseline + scan snapshots for 1M live entries |

### 3.2 State 500k SQLite harness (debug, `synchronous = FULL`)

| Operation | Result |
|---|---|
| Insert 500,000 `baseline_entries` rows (fenced batches) | `93.1 s` (~5,400 rows/s) |
| `load_baseline` of 500,000 rows | `14.7 s` (~29 µs/row) |
| 1,000 fenced single-row upserts | `299 ms` (~3,300 upserts/s) |
| Prune 100,000 baseline rows | `2.5 s` |
| Filter 500k audit events (persist 100 / omit 499,900) | `21 ms` |
| List 500,000 persisted audit rows | `11.1 s` |
| `state.db` size | `135 MiB` |
| `state.db-wal` size (bounded by auto-checkpoint reuse) | `61 MiB` |
| Per-row `load_baseline` ratio (500k vs 100k store) | `1.02` — linear, no quadratic blowup |

## 4. Bottlenecks found & fixed during benchmarking

- **`MemoryEndpoint` NFC sibling resolution was O(children) per operation.**
  `find_nfc_matches` full-scanned (and NFC-normalized) every raw child key on each
  seed/stat/write, making 500k-entry fixtures quadratic (a flat 500k directory never
  finished seeding after 1+ hour of CPU). Fixed with a monotonic
  `has_non_nfc_raw_names` flag: while an endpoint has never seen a non-canonical-NFC
  raw basename, a byte-exact `contains_key` lookup is complete and correct (distinct
  NFC strings never normalize equal), keeping per-operation sibling resolution O(1)
  for large trees. The flag is set conservatively by every raw-name injection API
  (`seed_raw_*`, `rename_raw_external`, `replace_raw_external`,
  `simulate_normalization_collision*`), so NFC-collision chaos tests keep the full-scan
  semantics. Post-fix: 500k-entry seeding runs at ~54,000 entries/s per side.
- No SQLite quadratic blowups were found: `baseline_entries` load/upsert/prune and
  `run_audit_events` filtering all scale linearly at 500k rows (per-row ratio 1.02).

## 5. `v0.2` release sign-off

To empirically confirm the §13 target at release time, run both harnesses on the
release candidate machine and record timings/RSS/DB sizes above (plus peak RSS for
the state harness if desired). The fast regression tests in §1 must pass unchanged in
the standard CI gate.
