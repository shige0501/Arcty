// Arcty extraction job model -- INTENTIONALLY BROKEN control experiment.
//
// DO NOT use this as the product model. The only change from job.qnt is the
// weakened publication guard in `canPublish`: publication is allowed while
// the job is still Writing instead of only when it is Ready. Everything else
// (types, state, budget, checkOk, cancel, abortJob, invariant `safe`, tests)
// is the safe model's.
//
// Purpose: show that the visibility invariant is not vacuous. With this single
// weakened guard, `init.then(publish)` publishes an unchecked, zero-unit result
// in one step:
//
//   phase = Done, visible = true, checked = false, written = 0
//
// `quint run spec/quint/job_control_bad.qnt --invariant=safe ...` reports the
// violation, and `quint test spec/quint/job_control_bad.qnt` passes
// `uncheckedVisibilityReachableTest`, which asserts that this bad state is
// reachable and violates `safe`. See README.md for exact commands/results.

module job_control_bad {
  type Phase = Writing | Ready | Done | Cancelled | Failed
  type CancelOutcome = NoCancel | Accepted | TooLate

  type Job = {
    phase: Phase,
    written: int,
    checked: bool,
    visible: bool,
    cancelOutcome: CancelOutcome,
  }

  var job: Job

  pure val limit: int = 2
  pure val expected: int = 2

  action init = job' = {
    phase: Writing,
    written: 0,
    checked: false,
    visible: false,
    cancelOutcome: NoCancel,
  }

  val active: bool = job.phase == Writing or job.phase == Ready
  val terminal: bool = job.phase == Done or job.phase == Cancelled or job.phase == Failed
  val canWrite: bool = job.phase == Writing and job.written < limit
  val canCheckOk: bool = job.phase == Writing and job.written == expected
  val canCancelAccept: bool = active
  val canCancelTooLate: bool = job.phase == Done
  val canAbort: bool = active

  // *** THE DEFECT ***
  // Safe model: canPublish = job.phase == Ready.
  // Here publication is allowed directly from Writing, before checkOk.
  val canPublish: bool = job.phase == Writing

  action write = all {
    canWrite,
    job' = job.with("written", job.written + 1),
  }

  action checkOk = all {
    canCheckOk,
    job' = job.with("phase", Ready).with("checked", true),
  }

  action publish = all {
    canPublish,
    job' = job.with("phase", Done).with("visible", true),
  }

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

  action abortJob = all {
    canAbort,
    job' = job.with("phase", Failed),
  }

  action stay = all {
    terminal,
    job' = job,
  }

  action step = any { write, checkOk, publish, cancel, abortJob, stay }

  // ---- the SAME safety invariant as job.qnt ----------------------------------
  val inv_budget: bool = and {
    job.written >= 0,
    job.written <= limit,
  }

  val inv_visibility: bool = and {
    job.visible == (job.phase == Done),
    job.visible implies (job.checked and job.written == expected),
    job.phase == Done implies (job.visible and job.checked and job.written == expected),
    job.phase == Cancelled implies not(job.visible),
    job.phase == Failed implies not(job.visible),
  }

  val inv_checked: bool = and {
    job.checked implies job.written == expected,
    job.checked implies job.phase != Writing,
  }

  val inv_cancel: bool = and {
    job.cancelOutcome == Accepted implies (job.phase == Cancelled and not(job.visible)),
    job.cancelOutcome == TooLate implies (job.phase == Done and job.visible),
    job.phase == Cancelled implies job.cancelOutcome == Accepted,
    job.phase == Failed implies job.cancelOutcome == NoCancel,
    not(job.cancelOutcome == Accepted and job.visible),
  }

  val safe: bool = and { inv_budget, inv_visibility, inv_checked, inv_cancel }

  // The defect, named explicitly for the test below.
  val uncheckedVisible: bool = job.visible and not(job.checked)

  // This test PASSES on the bad model: it is the reachable one-step
  // counterexample. On the safe model the same step is impossible.
  run uncheckedVisibilityReachableTest = {
    init
      .then(publish)
      .expect(all {
        job.phase == Done,
        job.visible,
        not(job.checked),
        job.written == 0,
        job.written < expected,
        uncheckedVisible,
        not(safe),
        not(inv_visibility),
        inv_budget,
        inv_checked,
        inv_cancel,
      })
  }
}
