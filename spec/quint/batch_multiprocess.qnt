// Arcty CLI batch multi-process output-namespace model.
//
// Two independent CLI processes each run at most one batch archive job at a
// time. A job's output namespace is the pair (root, slot): `root` selects the
// -o/--output directory and `slot` selects the deterministic per-archive
// subdirectory. Starting a job is guarded against another process already
// running in the same namespace. This abstracts process startup, locking and
// filesystem operations; it checks the namespace-exclusion contract that a
// cross-process lock or distinct output roots must provide.

module batch_multiprocess {
  type ProcState = Idle | Running

  pure val roots: int = 2
  pure val slots: int = 2

  var p0: ProcState
  var p1: ProcState
  var p0Root: int
  var p1Root: int
  var p0Slot: int
  var p1Slot: int

  pure def inRange(x: int, bound: int): bool = x >= 0 and x < bound

  pure def conflicts(r1: int, s1: int, r2: int, s2: int): bool =
    r1 == r2 and s1 == s2

  def canStart0(r: int, s: int): bool = and {
    p0 == Idle,
    inRange(r, roots),
    inRange(s, slots),
    not(p1 == Running and conflicts(r, s, p1Root, p1Slot)),
  }

  def canStart1(r: int, s: int): bool = and {
    p1 == Idle,
    inRange(r, roots),
    inRange(s, slots),
    not(p0 == Running and conflicts(r, s, p0Root, p0Slot)),
  }

  action init = all {
    p0' = Idle, p1' = Idle,
    p0Root' = 0, p1Root' = 0,
    p0Slot' = 0, p1Slot' = 0,
  }

  action start0(r: int, s: int): bool = all {
    canStart0(r, s),
    p0' = Running, p0Root' = r, p0Slot' = s,
    p1' = p1, p1Root' = p1Root, p1Slot' = p1Slot,
  }

  action start1(r: int, s: int): bool = all {
    canStart1(r, s),
    p1' = Running, p1Root' = r, p1Slot' = s,
    p0' = p0, p0Root' = p0Root, p0Slot' = p0Slot,
  }

  action finish0: bool = all {
    p0 == Running,
    p0' = Idle, p0Root' = p0Root, p0Slot' = p0Slot,
    p1' = p1, p1Root' = p1Root, p1Slot' = p1Slot,
  }

  action finish1: bool = all {
    p1 == Running,
    p0' = p0, p0Root' = p0Root, p0Slot' = p0Slot,
    p1' = Idle, p1Root' = p1Root, p1Slot' = p1Slot,
  }

  action stutter: bool = all {
    p0' = p0, p1' = p1,
    p0Root' = p0Root, p1Root' = p1Root,
    p0Slot' = p0Slot, p1Slot' = p1Slot,
  }

  action step: bool = any {
    start0(0, 0), start0(0, 1), start0(1, 0), start0(1, 1),
    start1(0, 0), start1(0, 1), start1(1, 0), start1(1, 1),
    finish0, finish1, stutter,
  }

  // Safety: running jobs always occupy distinct output namespaces and all
  // recorded root/slot values stay in range.
  val safe: bool = and {
    inRange(p0Root, roots), inRange(p1Root, roots),
    inRange(p0Slot, slots), inRange(p1Slot, slots),
    (p0 == Running and p1 == Running) implies
      not(conflicts(p0Root, p0Slot, p1Root, p1Slot)),
  }

  run distinctRootsRunConcurrentlyTest = {
    init
      .then(start0(0, 0))
      .expect(all { safe, p0 == Running, p0Root == 0, p0Slot == 0 })
      .then(start1(1, 0))
      .expect(all { safe, p1 == Running, p1Root == 1, p1Slot == 0 })
      .then(finish0)
      .expect(all { safe, p0 == Idle, p1 == Running })
      .then(finish1)
      .expect(all { safe, p0 == Idle, p1 == Idle })
  }

  run sameRootDistinctSlotsTest = {
    init
      .then(start0(0, 0))
      .expect(all { safe, not(canStart1(0, 0)), canStart1(0, 1) })
      .then(start1(0, 1))
      .expect(all { safe, p0 == Running, p1 == Running, p0Root == p1Root, p0Slot != p1Slot })
  }

  run conflictingStartIsBlockedTest = {
    init
      .then(start0(1, 1))
      .expect(all { safe, not(canStart1(1, 1)), canStart1(1, 0), canStart1(0, 1) })
  }
}
