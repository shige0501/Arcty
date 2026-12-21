// Arcty extraction job model -- Stage 2 (safe product model).
//
// One selected entry, bounded abstract output, check-then-publish, and
// cancellation that is serialized with publication at a single atomic commit
// point. This is the model intended to correspond to the implementation's
// sequential decision core (archive-design.md sections 4, 6 "job state model",
// and 9):
//
//   * `write` adds one abstract output unit while writing and below budget.
//   * `checkOk` is enabled only after the written amount equals the entry's
//     exact expected output size; it moves writing -> ready and marks checked.
//   * `publish` is enabled only in ready and is the only transition that makes
//     a result visible (ready -> done, visible = true).
//   * `cancel` is atomic. In an active phase (writing, ready) it is accepted
//     and moves to cancelled. In done it is too late: the outcome is recorded
//     as TooLate and the successful visible result is left untouched.
//   * `abortJob` fails/aborts from any active state; nothing becomes visible.
//   * done, cancelled and failed are absorbing for the phase.
//
// Because publish and cancel are each a single atomic transition over the same
// state, every interleaving of a publish request and a cancel request has
// exactly one winner: either publish happens first (done, visible, a later
// cancel yields TooLate) or cancel happens first (cancelled, never visible, and
// publish is no longer enabled). There is no state where both win.
//
// Scope and abstractions: one selected entry; output counted in 2 abstract
// units (limit = expected = 2) rather than bytes; CRC/size verification is
// summarized by checkOk succeeding only at the exact expected size; failure is
// one abstract abortJob; no I/O, threads, real deletion/GC of unpublished
// output, multiple entries, export, or crash recovery. See README.md.

module job {
  // Phase of the extraction job. done/cancelled/failed are terminal.
  type Phase = Writing | Ready | Done | Cancelled | Failed

  // Observable outcome of cancellation requests (implementation return value).
  //   NoCancel : no accepted or too-late cancellation has been recorded
  //   Accepted : cancellation was accepted before publication
  //   TooLate  : publication already won; the success is not revoked
  type CancelOutcome = NoCancel | Accepted | TooLate

  type Job = {
    phase: Phase,
    written: int,            // abstract output units produced so far
    checked: bool,           // checkOk succeeded on the temporary output
    visible: bool,           // completed result handle is visible to the caller
    cancelOutcome: CancelOutcome,
  }

  var job: Job

  // Output budget: the job may never produce more than this many units.
  pure val limit: int = 2

  // Exact expected output size of the selected entry. checkOk requires the
  // written amount to equal this exactly; in the appendix's reduction both are
  // 2, but they are separate concepts: budget is a resource ceiling, expected
  // is a property of the entry.
  pure val expected: int = 2

  // ---- initial state ---------------------------------------------------------
  action init = job' = {
    phase: Writing,
    written: 0,
    checked: false,
    visible: false,
    cancelOutcome: NoCancel,
  }

  // ---- guards (pure state predicates) ----------------------------------------
  // Active states may still be cancelled, aborted, or (if ready) published.
  val active: bool = job.phase == Writing or job.phase == Ready

  // Terminal phases never leave their phase.
  val terminal: bool = job.phase == Done or job.phase == Cancelled or job.phase == Failed

  // One more output unit may be produced only while writing and below budget.
  val canWrite: bool = job.phase == Writing and job.written < limit

  // Check succeeds only at the exact expected size, and only while writing.
  val canCheckOk: bool = job.phase == Writing and job.written == expected

  // Publication is possible only after a successful check moved the job to
  // ready. It is deliberately guarded by phase alone; ready is established
  // exclusively by checkOk (and checkOk requires exact size).
  val canPublish: bool = job.phase == Ready

  // Cancellation is accepted in active phases; in done it is too late.
  val canCancelAccept: bool = active
  val canCancelTooLate: bool = job.phase == Done

  // Abort/failure is possible only from active phases.
  val canAbort: bool = active

  // ---- transitions -----------------------------------------------------------
  // Produce one more unit. Guard is checked before writing, so written+1 can
  // never exceed limit.
  action write = all {
    canWrite,
    job' = job.with("written", job.written + 1),
  }

  // Verify temporary output. Only exact expected size may pass. No result is
  // visible yet: phase becomes ready, not done.
  action checkOk = all {
    canCheckOk,
    job' = job.with("phase", Ready).with("checked", true),
  }

  // Commit the checked temporary output as the visible completed result.
  action publish = all {
    canPublish,
    job' = job.with("phase", Done).with("visible", true),
  }

  // Cancellation request. Atomic with respect to publish:
  //   * accepted before publication -> cancelled, never visible;
  //   * after publication          -> TooLate, done stays done and visible.
  // A request in an already-cancelled or failed job is a no-op handled by
  // `stay` (nothing becomes visible and no success is revoked).
  action cancel = any {
    all {
      canCancelAccept,
      job' = job.with("phase", Cancelled).with("cancelOutcome", Accepted),
    },
    all {
      canCancelTooLate,
      job' = job.with("cancelOutcome", TooLate),
    },
  }

  // Fail/abort from any active state: checksum mismatch, decode error, I/O
  // error, resource error, etc. Never publishes.
  action abortJob = all {
    canAbort,
    job' = job.with("phase", Failed),
  }

  // Terminal phases are absorbing: done/cancelled/failed stay in their phase.
  // (A too-late cancel in done may still record its outcome above.)
  action stay = all {
    terminal,
    job' = job,
  }

  // One atomic step. The environment chooses any enabled transition.
  action step = any { write, checkOk, publish, cancel, abortJob, stay }

  // ---- safety invariants -----------------------------------------------------
  // Budget: no negative output and never more than the limit.
  val inv_budget: bool = and {
    job.written >= 0,
    job.written <= limit,
  }

  // Visibility: only done is visible; anything visible has been checked and
  // has exactly the expected output size; cancelled/failed are never visible.
  val inv_visibility: bool = and {
    job.visible == (job.phase == Done),
    job.visible implies (job.checked and job.written == expected),
    job.phase == Done implies (job.visible and job.checked and job.written == expected),
    job.phase == Cancelled implies not(job.visible),
    job.phase == Failed implies not(job.visible),
  }

  // Check flag: checked means checkOk succeeded at exact expected size and the
  // job has left writing.
  val inv_checked: bool = and {
    job.checked implies job.written == expected,
    job.checked implies job.phase != Writing,
  }

  // Cancellation serialization: an accepted cancellation means cancelled and
  // invisible; TooLate means done and still visible; cancelled can only arise
  // from an accepted cancellation; failed/cancelled never carry a too-late
  // success. Thus publish and accepted cancel can never both win.
  val inv_cancel: bool = and {
    job.cancelOutcome == Accepted implies (job.phase == Cancelled and not(job.visible)),
    job.cancelOutcome == TooLate implies (job.phase == Done and job.visible),
    job.phase == Cancelled implies job.cancelOutcome == Accepted,
    job.phase == Failed implies job.cancelOutcome == NoCancel,
    not(job.cancelOutcome == Accepted and job.visible),
  }

  // Combined invariant checked by `quint run --invariant=safe`.
  val safe: bool = and { inv_budget, inv_visibility, inv_checked, inv_cancel }

  // Reachability observations for exhaustive Apalache verification. Each key
  // outcome must be reachable in some trace; a typo or over-strong guard that
  // made a branch dead would be reported when its observation is not found.
  observation reachesDone = job.phase == Done
  observation reachesCancelled = job.phase == Cancelled
  observation reachesFailed = job.phase == Failed
  observation reachesAccepted = job.cancelOutcome == Accepted
  observation reachesTooLate = job.cancelOutcome == TooLate

  // ---- deterministic reachability / regression tests (quint test) ------------
  // Default test-name filter is names ending in "Test".

  // A full successful path: 2 writes, checkOk, publish, then a too-late cancel.
  run publishThenCancelTest = {
    init
      .then(write)
      .then(write)
      .then(checkOk)
      .then(publish)
      .then(cancel)
      .expect(all {
        job.phase == Done,
        job.visible,
        job.checked,
        job.written == expected,
        job.cancelOutcome == TooLate,
        not(canPublish),
        not(canCancelAccept),
        safe,
      })
  }

  // Cancel wins in writing: publication is no longer possible, nothing visible.
  run cancelBeforePublishTest = {
    init
      .then(write)
      .then(cancel)
      .expect(all {
        job.phase == Cancelled,
        job.cancelOutcome == Accepted,
        not(job.visible),
        not(job.checked),
        not(canPublish),
        not(canWrite),
        not(canCancelAccept),
        safe,
      })
  }

  // Cancel wins in ready (after a successful check, before publication): the
  // checked temporary output is still not visible and publish is disabled.
  run cancelInReadyTest = {
    init
      .then(write)
      .then(write)
      .then(checkOk)
      .expect(all { job.phase == Ready, job.checked, not(job.visible), canPublish, safe })
      .then(cancel)
      .expect(all {
        job.phase == Cancelled,
        job.cancelOutcome == Accepted,
        job.checked,
        job.written == expected,
        not(job.visible),
        not(canPublish),
        safe,
      })
  }

  // Publication wins in ready: a later cancel is TooLate and cannot revoke it.
  run publishWinsInReadyTest = {
    init
      .then(write)
      .then(write)
      .then(checkOk)
      .then(publish)
      .expect(all { job.phase == Done, job.visible, job.checked, job.written == expected, safe })
      .then(cancel)
      .expect(all {
        job.phase == Done,
        job.visible,
        job.cancelOutcome == TooLate,
        job.written == expected,
        safe,
      })
  }

  // checkOk is disabled until the written amount equals the exact expected size.
  run checkOkRequiresExactSizeTest = {
    init
      .expect(all { job.written == 0, not(canCheckOk), not(canPublish), not(job.checked), safe })
      .then(write)
      .expect(all { job.written == 1, not(canCheckOk), not(canPublish), not(job.checked), safe })
      .then(write)
      .expect(all { job.written == expected, canCheckOk, not(canPublish), not(job.checked), safe })
      .then(checkOk)
      .expect(all { job.phase == Ready, job.checked, not(job.visible), safe })
  }

  // The budget stops output: no write is enabled at the limit.
  run writeStopsAtBudgetTest = {
    init
      .then(write)
      .expect(all { job.written == 1, canWrite, safe })
      .then(write)
      .expect(all { job.written == limit, not(canWrite), safe })
  }

  // Abort from writing fails without any visible output.
  run abortFromWritingTest = {
    init
      .then(write)
      .then(abortJob)
      .expect(all {
        job.phase == Failed,
        not(job.visible),
        not(job.checked),
        not(canWrite),
        not(canPublish),
        not(canCancelAccept),
        safe,
      })
  }

  // Abort from ready fails without publishing the checked temporary output.
  run abortFromReadyTest = {
    init
      .then(write)
      .then(write)
      .then(checkOk)
      .then(abortJob)
      .expect(all {
        job.phase == Failed,
        not(job.visible),
        job.checked,
        job.written == expected,
        not(canPublish),
        safe,
      })
  }

  // done is absorbing for the phase, even when a late cancel is recorded.
  run doneIsAbsorbingTest = {
    init
      .then(write)
      .then(write)
      .then(checkOk)
      .then(publish)
      .then(stay)
      .expect(all { job.phase == Done, job.visible, job.cancelOutcome == NoCancel, safe })
      .then(cancel)
      .then(stay)
      .expect(all {
        job.phase == Done,
        job.visible,
        job.checked,
        job.written == expected,
        job.cancelOutcome == TooLate,
        safe,
      })
  }

  // cancelled is absorbing.
  run cancelledIsAbsorbingTest = {
    init
      .then(cancel)
      .then(stay)
      .then(stay)
      .expect(all {
        job.phase == Cancelled,
        job.cancelOutcome == Accepted,
        not(job.visible),
        job.written == 0,
        safe,
      })
  }

  // failed is absorbing.
  run failedIsAbsorbingTest = {
    init
      .then(write)
      .then(abortJob)
      .then(stay)
      .then(stay)
      .expect(all {
        job.phase == Failed,
        not(job.visible),
        job.written == 1,
        job.cancelOutcome == NoCancel,
        safe,
      })
  }
}
