// Arcty CLI batch scheduler model -- finite abstraction for multi-input jobs.
//
// Three archive slots are fixed (IDs 0,1,2); two workers share a global job
// limit. Each slot moves Pending -> Running -> Done|Failed and never back.
// Output directory names are a pure function of the slot ID, so the model's
// distinct running slots also mean distinct output namespaces. A worker owns
// at most one Running slot. This is a finite model for the single-command
// worker pool; multi-process safety is represented by the output-namespace
// invariant (different archive IDs never share a directory) plus the
// idempotent non-overwriting export behavior tested in Rust.
//
// Scope: abstract slots/workers, no filesystem, no threads, no cancellation
// timing. Safety is checked exhaustively by Apalache up to max-steps.

module batch {
  type SlotState = Pending | Running | Done | Failed
  type Slot = { state: SlotState, owner: int }

  pure val total: int = 3
  pure val jobs: int = 2

  var s0: Slot
  var s1: Slot
  var s2: Slot
  var active: int

  pure def pendingSlot: Slot = { state: Pending, owner: -1 }

  pure def runningCount: int =
    (if (s0.state == Running) 1 else 0) +
    (if (s1.state == Running) 1 else 0) +
    (if (s2.state == Running) 1 else 0)

  def workerBusy(w: int): int =
    (if (s0.state == Running and s0.owner == w) 1 else 0) +
    (if (s1.state == Running and s1.owner == w) 1 else 0) +
    (if (s2.state == Running and s2.owner == w) 1 else 0)

  pure def ownerValid(s: Slot): bool =
    if (s.state == Pending) s.owner == -1
    else s.owner >= 0 and s.owner < jobs

  def canStart0(w: int): bool =
    s0.state == Pending and active < jobs and workerBusy(w) == 0
  def canStart1(w: int): bool =
    s1.state == Pending and active < jobs and workerBusy(w) == 0
  def canStart2(w: int): bool =
    s2.state == Pending and active < jobs and workerBusy(w) == 0

  def canFinish0(w: int): bool = s0.state == Running and s0.owner == w
  def canFinish1(w: int): bool = s1.state == Running and s1.owner == w
  def canFinish2(w: int): bool = s2.state == Running and s2.owner == w

  action init = all {
    s0' = pendingSlot,
    s1' = pendingSlot,
    s2' = pendingSlot,
    active' = 0,
  }

  action start0(w: int): bool = all {
    canStart0(w),
    s0' = { state: Running, owner: w },
    s1' = s1,
    s2' = s2,
    active' = active + 1,
  }

  action start1(w: int): bool = all {
    canStart1(w),
    s0' = s0,
    s1' = { state: Running, owner: w },
    s2' = s2,
    active' = active + 1,
  }

  action start2(w: int): bool = all {
    canStart2(w),
    s0' = s0,
    s1' = s1,
    s2' = { state: Running, owner: w },
    active' = active + 1,
  }

  action finish0(w: int): bool = all {
    canFinish0(w),
    s0' = { state: Done, owner: w },
    s1' = s1,
    s2' = s2,
    active' = active - 1,
  }

  action finish1(w: int): bool = all {
    canFinish1(w),
    s0' = s0,
    s1' = { state: Done, owner: w },
    s2' = s2,
    active' = active - 1,
  }

  action finish2(w: int): bool = all {
    canFinish2(w),
    s0' = s0,
    s1' = s1,
    s2' = { state: Done, owner: w },
    active' = active - 1,
  }

  action fail0(w: int): bool = all {
    canFinish0(w),
    s0' = { state: Failed, owner: w },
    s1' = s1,
    s2' = s2,
    active' = active - 1,
  }

  action fail1(w: int): bool = all {
    canFinish1(w),
    s0' = s0,
    s1' = { state: Failed, owner: w },
    s2' = s2,
    active' = active - 1,
  }

  action fail2(w: int): bool = all {
    canFinish2(w),
    s0' = s0,
    s1' = s1,
    s2' = { state: Failed, owner: w },
    active' = active - 1,
  }

  action stutter: bool = all {
    active' = active,
    s0' = s0,
    s1' = s1,
    s2' = s2,
  }

  action step: bool = any {
    start0(0), start0(1), start1(0), start1(1), start2(0), start2(1),
    finish0(0), finish0(1), finish1(0), finish1(1), finish2(0), finish2(1),
    fail0(0), fail0(1), fail1(0), fail1(1), fail2(0), fail2(1),
    stutter,
  }

  // Safety: bounded workers, one running job per worker, valid ownership,
  // and pairwise-distinct output namespaces for concurrently running jobs.
  val safe: bool = and {
    active >= 0,
    active <= jobs,
    active == runningCount,
    runningCount <= jobs,
    workerBusy(0) <= 1,
    workerBusy(1) <= 1,
    ownerValid(s0),
    ownerValid(s1),
    ownerValid(s2),
    (s0.state == Running and s1.state == Running) implies (s0.owner != s1.owner),
    (s0.state == Running and s2.state == Running) implies (s0.owner != s2.owner),
    (s1.state == Running and s2.state == Running) implies (s1.owner != s2.owner),
  }

  run twoWorkersThenReuseTest = {
    init
      .then(start0(0))
      .expect(all { safe, active == 1, s0.state == Running, s0.owner == 0 })
      .then(start1(1))
      .expect(all {
        safe, active == 2, workerBusy(0) == 1, workerBusy(1) == 1,
        not(canStart2(0)), not(canStart2(1)),
      })
      .then(finish0(0))
      .expect(all { safe, active == 1, s0.state == Done, s0.owner == 0 })
      .then(start2(0))
      .expect(all { safe, active == 2, s2.state == Running, s2.owner == 0 })
      .then(fail1(1))
      .expect(all { safe, active == 1, s1.state == Failed, s1.owner == 1 })
      .then(finish2(0))
      .expect(all {
        safe, active == 0, runningCount == 0,
        s0.state == Done, s1.state == Failed, s2.state == Done,
        not(canStart0(0)), not(canStart1(0)), not(canStart2(0)),
      })
  }

  run workerLimitTest = {
    init
      .then(start0(0))
      .expect(all { safe, not(canStart1(0)), canStart1(1) })
      .then(start1(1))
      .expect(all { safe, not(canStart2(0)), not(canStart2(1)) })
  }
}
