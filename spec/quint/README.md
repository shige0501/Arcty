# Quint models for Arcty extraction jobs and ZIP ranges

These models support the verification plan in `archive-design.md` sections 4, 5, 6
(J01, Z01, job state model) and 9. They are checked by deterministic tests,
seeded simulation, **and exhaustive bounded model checking with Apalache** for
the finite job/range models. They are still not machine-checked proofs, not
unbounded inductive proofs, and not yet connected to the Rust implementation.

All commands below were run from the repository root with **Quint 0.35.0**.
The simulation backend for the recorded runs was `--backend=typescript`; the
`rust` backend was also tried where noted. Exhaustive runs use Quint's default
Apalache backend (`--backend=apalache`, Apalache 0.62.4 via Quint's server).

## Files

| File | Role |
| --- | --- |
| `job_phases.qnt` | Stage 1: appendix single-entry model with explicit algebraic types and named guards; phases, visibility, atomic publish/cancel. |
| `job.qnt` | Stage 2, the safe product model: adds observable cancellation outcome (`NoCancel`/`Accepted`/`TooLate`), separates output budget from exact expected size, named invariants, five Apalache reachability observations, and 11 deterministic `run ...Test` regressions. |
| `job_control_bad.qnt` | Intentionally broken control experiment: only `canPublish` is weakened from `job.phase == Ready` to `job.phase == Writing`. Same state, transitions and `safe` invariant as `job.qnt`. |
| `ranges.qnt` | Optional companion: abstract ZIP half-open data ranges `[start, end)`, data-region/management-region exclusion, pairwise non-overlap, subtraction-form checked bounds, 6 deterministic tests. |

## Staged job model

1. **Appendix** (`archive-design-examples/extraction.qnt`): `str` phase, `written`
   counter, `checked`, `visible`, `cancelled` flag; write, checkOk, publish,
   cancel, abortJob, stay.
2. **Stage 1 (`job_phases.qnt`)**: same reduction (`limit = 2`), but `Phase` and
   `Job` are explicit types and guards are named (`canWrite`, `canCheckOk`,
   `canPublish`, `canCancel`, `canAbort`). `publish` and `cancel` are each one
   atomic transition, so a race has one winner. Terminal phases only `stay`.
3. **Stage 2 (`job.qnt`)**: extends stage 1 with `cancelOutcome`. A cancel in
   `writing`/`ready` is accepted (`cancelled`, invisible). A cancel in `done`
   records `TooLate` and leaves the visible success intact. `expected` (exact
   entry output size) and `limit` (resource ceiling) are separate constants,
   both abstracted to 2 units in the recorded runs. Additional invariants and
   tests cover the outcome, exact-size check, absorbing states, and both race
   orders.

### Safe model summary (`job.qnt`)

State: `phase : Phase`, `written : int`, `checked : bool`, `visible : bool`,
`cancelOutcome : CancelOutcome`.

| From | Action | Guard | To |
| --- | --- | --- | --- |
| `writing` | `write` | `written < limit` | `writing`, `written + 1` |
| `writing` | `checkOk` | `written == expected` | `ready`, `checked = true` |
| `ready` | `publish` | phase is `ready` | `done`, `visible = true` |
| `writing`, `ready` | `cancel` | active | `cancelled`, `cancelOutcome = Accepted` |
| `done` | `cancel` | phase is `done` | `done`, `cancelOutcome = TooLate` (no revocation) |
| `writing`, `ready` | `abortJob` | active | `failed` |
| `done`, `cancelled`, `failed` | `stay` | terminal | unchanged |

Named invariants: `inv_budget` (`0 <= written <= limit`), `inv_visibility`
(`visible == (phase == Done)`; visible implies checked and `written == expected`;
`done` implies visible/checked/exact; `cancelled`/`failed` never visible),
`inv_checked` (checked implies exact size and not `writing`), `inv_cancel`
(`Accepted` implies cancelled and invisible; `TooLate` implies done and visible;
cancelled implies accepted; failed implies `NoCancel`; never accepted-and-visible).
`safe` is their conjunction.

## Exact commands and observed results

### Typecheck (all clean, exit 0)

```sh
quint typecheck spec/quint/job_phases.qnt
quint typecheck spec/quint/job.qnt
quint typecheck spec/quint/job_control_bad.qnt
quint typecheck spec/quint/ranges.qnt
```

### Required safe job simulation (no violation, exit 0)

```sh
quint run spec/quint/job.qnt --backend=typescript --seed=42 \
  --max-samples=1000 --max-steps=8 --invariant=safe
```

Observed: `[ok] No violation found`, `Checked invariants: safe`,
`Trace length statistics: max=9, min=9, average=9.00` (state 0 plus 8 steps).
This explores 1,000 randomized traces of up to 8 steps, not all executions.

Outcome counts from the same run with witnesses (exit 0; counts are traces in
which the predicate was ever observed; the final-phase counts sum to 1,000):

```sh
quint run spec/quint/job.qnt --backend=typescript --seed=42 \
  --max-samples=1000 --max-steps=8 --invariant=safe \
  --witnesses "job.phase == Done" "job.phase == Cancelled" \
  "job.phase == Failed" "job.cancelOutcome == TooLate" \
  "job.cancelOutcome == Accepted" "job.visible"
```

Observed:

| Witness | Traces / 1000 |
| --- | ---: |
| `job.phase == Done` | 13 (1.30%) |
| `job.phase == Cancelled` | 472 (47.20%) |
| `job.phase == Failed` | 515 (51.50%) |
| `job.cancelOutcome == TooLate` | 12 (1.20%) |
| `job.cancelOutcome == Accepted` | 472 (47.20%) |
| `job.visible` | 13 (1.30%) |

Both race outcomes are reached: cancel accepted before publish (472 traces) and
publish first with a later `TooLate` cancel (12 traces; one done trace had no
late cancel).

The same command with `--backend=rust` (otherwise identical seed/bounds) also
reported `[ok] No violation found`, exit 0, same trace-length statistics.

### Stage 1 simulation (no violation, exit 0)

```sh
quint run spec/quint/job_phases.qnt --backend=typescript --seed=42 \
  --max-samples=1000 --max-steps=8 --invariant=safe
```

Observed: no violation, exit 0, trace lengths `max=9, min=9, average=9.00`.
With `--witnesses "job.phase == Done" "job.phase == Cancelled" "job.phase == Failed" "job.visible"`
(exit 0): Done 12 (1.20%), Cancelled 491 (49.10%), Failed 497 (49.70%),
visible 12 (1.20%). These match the appendix's recorded 12/491/497 counts.

### Deterministic job tests (11 passing, exit 0)

```sh
quint test spec/quint/job.qnt --backend=typescript --seed=42
```

Observed: 11 passing:
`publishThenCancelTest`, `cancelBeforePublishTest`, `cancelInReadyTest`,
`publishWinsInReadyTest`, `checkOkRequiresExactSizeTest`,
`writeStopsAtBudgetTest`, `abortFromWritingTest`, `abortFromReadyTest`,
`doneIsAbsorbingTest`, `cancelledIsAbsorbingTest`, `failedIsAbsorbingTest`.

These are deterministic reachability/guard regressions: e.g. cancel in `ready`
leaves `checked = true`, `written = expected`, `visible = false`, and disables
publish; publish then cancel ends `done`, visible, `TooLate`; `checkOk` is
disabled at 0 and 1 written units and enabled at 2; `write` is disabled at
`written == limit`.

### Exhaustive verification with Apalache (Q01)

The earlier `quint run` checks are randomized simulations. For Q01 the model is
also checked with Apalache's symbolic bounded model checker, which explores
**all executions** up to the step bound instead of sampling traces:

```sh
# Q01 safe job model: all executions up to 8 steps, all state invariants in `safe`
quint verify spec/quint/job.qnt --invariant=safe --max-steps=8

# Stage 1 and the abstract range model
quint verify spec/quint/job_phases.qnt --invariant=safe --max-steps=8
quint verify spec/quint/ranges.qnt --invariant=safe --max-steps=8

# Reachability observations (each must be found; a missing one is an error)
for obs in reachesDone reachesCancelled reachesFailed reachesAccepted reachesTooLate; do
  quint verify spec/quint/job.qnt --max-steps=8 --observation "$obs"
done
```

Observed with Apalache (server startup time omitted; timings are machine-dependent):

- `job.qnt`: `[ok] No violation found` (exit 0).
- `job_phases.qnt`: `[ok] No violation found` (exit 0).
- `ranges.qnt`: `[ok] No violation found` (exit 0).
- All five observations were reported as `[observed] Observed ...`: `reachesDone`,
  `reachesCancelled`, `reachesFailed`, `reachesAccepted`, `reachesTooLate`.
- The intentionally broken `job_control_bad.qnt` is checked at `--max-steps=1`
  and reports `[violation] Found an issue` / `error: found a counterexample`
  (exit 1), confirming the exhaustive checker is not vacuously passing.

**Why the step bound is exhaustive for Q01 safety.** `job.qnt` has only the
following state-changing transitions: `write` (at most twice, because
`limit = expected = 2`), `checkOk` (at most once, `Writing -> Ready`), `publish`
(at most once, `Ready -> Done`), `cancel` (at most once while active, or once
after `Done` to record `TooLate`), and `abortJob` (at most once while active).
Once `Done`, `Cancelled`, or `Failed`, `stay` and repeated `TooLate`/terminal
cancellations leave the state unchanged. The longest state-changing path is
therefore `write, write, checkOk, publish, cancel(TooLate)` = **5 transitions**;
every reachable state is reached within 5 steps. Apalache checks all executions
up to 8 steps (a safety margin), including the stuttering extensions, so every
reachable state of this finite model is checked against `safe`. This is a
complete reachable-state safety check for the model as written, not an
unbounded temporal/liveness proof and not a proof about Rust.

### Intentional bad control: weakened publish guard

`job_control_bad.qnt` changes only `canPublish` to `job.phase == Writing`.
The invariant `safe` is unchanged.

```sh
quint typecheck spec/quint/job_control_bad.qnt
quint test spec/quint/job_control_bad.qnt --backend=typescript --seed=42
```

Observed: typecheck exit 0; `uncheckedVisibilityReachableTest` passes (1
passing). That test executes the one-step trace `init.then(publish)` and asserts
the resulting state has `phase == Done`, `visible == true`, `checked == false`,
`written == 0`, `uncheckedVisible == true`, `safe == false` (only
`inv_visibility` is false; budget, checked-flag and cancel invariants still hold).

Random simulation finds the violation (exit 1, `[violation] Found an issue`,
`error: Invariant violated`):

```sh
quint run spec/quint/job_control_bad.qnt --backend=typescript --seed=42 \
  --max-samples=1000 --max-steps=8 --invariant=safe
```

Observed for that command: a 2-step counterexample `writing/written=0/checked=false`
-> `write` (`written=1`) -> `publish` (`phase=Done`, `visible=true`, still
`checked=false`), violating `safe`. The simulator is free to return a longer
violating trace first, so to force the shortest one-step witness use
`--max-steps=1`:

```sh
quint run spec/quint/job_control_bad.qnt --backend=typescript --seed=42 \
  --max-samples=1000 --max-steps=1 --invariant=safe
```

Observed: exit 1, one-step trace from initial state directly to
`{ phase: Done, written: 0, checked: false, visible: true, cancelOutcome: NoCancel }`,
violating `safe`. The Rust backend with the seed-42 / 8-step command also
reported a violation (exit 1). This demonstrates the visibility invariant is
non-vacuous and depends on the publish guard; it is a control experiment, not
a product model.

### Optional ranges model (`ranges.qnt`)

Fixed abstract input `[0, 8)`, data region `[0, 6)`, management region `[6, 8)`.
`accepted : List[Range]` holds half-open `[start, end)` ranges. `fitsData` uses
the subtraction-form guard `start >= 0 && len >= 0 && start <= dataEnd &&
len <= dataEnd - start` before forming `end = start + len`. `offer(start, len)`
is total over `[0, 8]^2`: it appends when `canAccept` holds and otherwise is a
stuttering explicit rejection. `canAccept` requires the bounded domain, fits
in the data region, is not already accepted, and overlaps no accepted range.

```sh
quint typecheck spec/quint/ranges.qnt
quint test spec/quint/ranges.qnt --backend=typescript --seed=42
quint run spec/quint/ranges.qnt --backend=typescript --seed=42 \
  --max-samples=1000 --max-steps=8 --invariant=safe \
  --witnesses "accepted.length() >= 1" "accepted.length() >= 2" "accepted.length() >= 3"
```

Observed: typecheck exit 0; 6 tests passing (`acceptDisjointRangesTest`,
`rejectOverlapTest`, `rejectManagementRegionTest`, `rejectOutsideInputTest`,
`rejectDuplicateTest`, `boundaryAcceptedTest`); simulation exit 0 with
`[ok] No violation found`, trace lengths `max=9, min=9, average=9.00`, and
witness counts: at least 1 accepted range in 974/1000 traces (97.40%), at least
2 in 639 (63.90%), at least 3 in 232 (23.20%). Invariant `safe` is the
conjunction of `inv_inInput` (well-formed and inside input),
`inv_outsideManagement` (`end <= mgmtStart`, so no management byte is covered),
and `inv_noOverlap` (pairwise non-overlap). Adjacent ranges such as `[0,3)` and
`[3,5)` are accepted; overlapping, management-region, out-of-input and duplicate
proposals are rejected; zero-length ranges contain no bytes and never overlap.

## What is and is not proven

- **Done:** all four files typecheck under Quint 0.35.0; 18 deterministic tests
  pass (11 job + 1 bad control + 6 ranges); the safe job and ranges models show
  no `safe` violation in the recorded seeded simulations; the bad control
  violates `safe` in a one-step deterministic test and in seeded simulation.
  Apalache (`quint verify`) reports no violation for `job.qnt`,
  `job_phases.qnt`, and `ranges.qnt` up to 8 steps, finds all five Q01
  reachability observations, and reports a violation for the bad control.
- **Not done:** unbounded induction or a temporal/liveness proof (the Apalache
  result is a bounded exhaustive check; the Q01 bound is complete for reachable
  states by the transition argument above, while the range model's completeness
  is only relative to its fixed finite domain); no machine-checked proof in Lean
  for these Quint models; no refinement/correspondence theorem linking these
  transitions to the Rust functions; no Quint Connect replay or conformance
  testing against Rust.
- **Scope limits:** one selected entry; abstract output units (`limit =
  expected = 2`) rather than bytes or CRC computation; `abortJob` summarizes all
  failures; no real deletion of cancelled/failed temporary output, no
  concurrency/interleaving of threads (serialization is modeled by atomic
  transitions), no multiple entries, export, crash recovery, or I/O errors.
  `ranges.qnt` uses a fixed tiny input and mathematical `int`s: the subtraction
  guard mirrors the intended checked-u64 shape, but machine overflow semantics
  are not modeled and no ZIP parsing/decompression is represented. The job model
  and ranges model are independent; their composition is not modeled.
- **Simulation caveat:** `quint run` draws randomized traces up to the step
  bound; passing with seed 42 and 1,000 traces is evidence, not a guarantee for
  all seeds or unbounded runs. Timings printed by Quint are machine-dependent
  and omitted from the results above.
