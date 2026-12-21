// Arcty extraction job model -- Stage 1: phases, visibility, serialized commit.
//
// This is the appendix's single-entry job (archive-design-examples/
// extraction.qnt) with explicit algebraic types and named guards. It already
// separates writing -> ready -> done so that publication is its own step, and
// it makes cancel and publish atomic transitions over the same state.
//
// Stage 2 (job.qnt) adds the observable cancellation outcome (Accepted vs
// TooLate), separates the output budget from the entry's expected size, and
// adds the control experiment and runnable tests.
//
// Scope: one selected entry, abstract output units, no I/O, no threads, no
// multiple entries, no persistence/crash recovery. See README.md.

module job_phases {
  type Phase = Writing | Ready | Done | Cancelled | Failed

  type Job = {
    phase: Phase,
    written: int,   // abstract output units produced so far
    checked: bool,  // checkOk has succeeded (CRC/size verification passed)
    visible: bool,  // a completed result handle is visible to the caller
  }

  var job: Job

  // Output budget in abstract units (the appendix's 2-unit reduction).
  pure val limit: int = 2

  action init = job' = {
    phase: Writing,
    written: 0,
    checked: false,
    visible: false,
  }

  // ---- guards (pure state predicates, reusable by implementation and tests) --
  val active: bool = job.phase == Writing or job.phase == Ready
  val terminal: bool = job.phase == Done or job.phase == Cancelled or job.phase == Failed
  val canWrite: bool = job.phase == Writing and job.written < limit
  val canCheckOk: bool = job.phase == Writing and job.written == limit
  val canPublish: bool = job.phase == Ready
  val canCancel: bool = active
  val canAbort: bool = active

  // ---- transitions -----------------------------------------------------------
  // Produce one more unit while the job is still writing and under budget.
  action write = all {
    canWrite,
    job' = job.with("written", job.written + 1),
  }

  // Verify the completed temporary output. Only exact expected size may pass.
  action checkOk = all {
    canCheckOk,
    job' = job.with("phase", Ready).with("checked", true),
  }

  // Publish the checked temporary output as the visible completed result.
  action publish = all {
    canPublish,
    job' = job.with("phase", Done).with("visible", true),
  }

  // Accept cancellation while the job is active (writing or ready).
  action cancel = all {
    canCancel,
    job' = job.with("phase", Cancelled),
  }

  // Fail/abort from any active state. Never publishes anything.
  action abortJob = all {
    canAbort,
    job' = job.with("phase", Failed),
  }

  // Terminal phases are absorbing: the only move is to stay put.
  action stay = all {
    terminal,
    job' = job,
  }

  // A single atomic step; the scheduler chooses one enabled transition.
  action step = any { write, checkOk, publish, cancel, abortJob, stay }

  // ---- safety invariant ------------------------------------------------------
  val safe: bool = and {
    job.written >= 0,
    job.written <= limit,
    job.visible == (job.phase == Done),
    job.visible implies (job.checked and job.written == limit),
    job.phase == Done implies (job.visible and job.checked and job.written == limit),
    job.phase == Cancelled implies not(job.visible),
    job.phase == Failed implies not(job.visible),
    job.checked implies job.written == limit,
    job.checked implies job.phase != Writing,
  }
}
