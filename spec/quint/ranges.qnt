// Arcty ZIP checked-range model -- small abstract companion to job.qnt.
//
// Models the range-safety core of archive-design.md section 5 item 3:
// entry data ranges are half-open byte ranges [start, end) in a fixed abstract
// input. They must stay inside the input, stay out of the management region
// (central directory / EOCD / ZIP64 records), and not overlap each other.
//
// Abstract sizes (units stand for bytes):
//
//   input          = [0, inputSize) = [0, 8)
//   data region    = [0, mgmtStart) = [0, 6)   -- where entry data may live
//   management     = [mgmtStart, inputSize) = [6, 8)
//
// A proposal is (start, len). `fitsData` is the checked-arithmetic guard: it
// first rejects negative values and start beyond the data region, then checks
// `len <= dataEnd - start` *before* forming `end = start + len`. Therefore,
// whenever the guard holds, start + len <= dataEnd <= inputSize, so the
// addition cannot overflow a u64 (or any unsigned width that holds
// inputSize). The model uses mathematical ints, so it captures this guard's
// shape, not machine overflow; see README.md "What is and is not proven".
//
// `offer(start, len)` is total over the bounded proposal space: it accepts a
// proposal (appends the range) exactly when `canAccept` holds, and otherwise
// rejects it as a stuttering no-op. Only accepted ranges are state; rejected
// requests are not counted. Zero-length ranges contain no bytes, so they never
// overlap anything and are accepted at most once per position.
//
// Scope: one fixed tiny input, range bookkeeping only. No headers, EOCD search,
// ZIP64 arithmetic, data descriptors, decompression, or actual I/O. This is a
// simulation-checked invariant, not an exhaustive proof or a Lean theorem.

module ranges {
  type Range = { start: int, end: int }

  var accepted: List[Range]

  pure val inputSize: int = 8
  pure val mgmtStart: int = 6
  pure val dataEnd: int = mgmtStart

  action init = accepted' = List()

  // Half-open intersection is non-empty. Empty ranges never overlap.
  pure def overlaps(a: Range, b: Range): bool =
    a.start < a.end and b.start < b.end and
    a.start < b.end and b.start < a.end

  // Checked arithmetic, subtraction form. Never forms start + len before the
  // bounds are known. Precondition for candidate(): fitsData(start, len).
  pure def fitsData(start: int, len: int): bool =
    start >= 0 and len >= 0 and start <= dataEnd and len <= dataEnd - start

  pure def candidate(start: int, len: int): Range =
    { start: start, end: start + len }

  pure def listContains(rs: List[Range], r: Range): bool =
    rs.indices().exists(i => rs.nth(i) == r)

  // Bounded proposal domain used by nondeterministic `step`.
  pure def inProposalDomain(start: int, len: int): bool =
    start >= 0 and start <= inputSize and len >= 0 and len <= inputSize

  // Full acceptance predicate for a proposed (start, len).
  // Not pure: it reads the state variable `accepted`.
  def canAccept(start: int, len: int): bool = and {
    inProposalDomain(start, len),
    fitsData(start, len),
    not(listContains(accepted, candidate(start, len))),
    accepted.indices().forall(i => not(overlaps(accepted.nth(i), candidate(start, len)))),
  }

  // Offer a range. Accepted proposals append it; rejected proposals leave the
  // accepted list unchanged (an explicit refusal, not a crash).
  action offer(start: int, len: int): bool = any {
    all {
      canAccept(start, len),
      accepted' = accepted.append(candidate(start, len)),
    },
    all {
      not(canAccept(start, len)),
      accepted' = accepted,
    },
  }

  // Nondeterministically propose any (start, len) in [0, inputSize]^2.
  action step = {
    nondet start = oneOf(0.to(inputSize))
    nondet len = oneOf(0.to(inputSize))
    offer(start, len)
  }

  // ---- invariants ------------------------------------------------------------
  // Every accepted range is a well-formed half-open range inside the input.
  val inv_inInput: bool =
    accepted.indices().forall(i =>
      accepted.nth(i).start >= 0 and
      accepted.nth(i).start <= accepted.nth(i).end and
      accepted.nth(i).end <= inputSize)

  // No accepted range reaches into the management region [mgmtStart, inputSize).
  // (An empty range ending at mgmtStart contains no management byte.)
  val inv_outsideManagement: bool =
    accepted.indices().forall(i => accepted.nth(i).end <= mgmtStart)

  // No two distinct accepted entries overlap (checked pairwise).
  val inv_noOverlap: bool =
    accepted.indices().forall(i =>
      accepted.indices().forall(j =>
        i < j implies not(overlaps(accepted.nth(i), accepted.nth(j)))))

  val safe: bool = and { inv_inInput, inv_outsideManagement, inv_noOverlap }

  // ---- deterministic tests (quint test) --------------------------------------

  run acceptDisjointRangesTest = {
    init
      .then(offer(0, 3))
      .expect(all {
        accepted == List({ start: 0, end: 3 }),
        safe,
        canAccept(3, 2),
        not(canAccept(2, 2)),
        not(canAccept(0, 1)),
      })
      // Adjacent half-open ranges [0,3) and [3,5) do not overlap.
      .then(offer(3, 2))
      .expect(all {
        accepted == List({ start: 0, end: 3 }, { start: 3, end: 5 }),
        safe,
        canAccept(5, 1),
        not(canAccept(4, 1)),
        not(canAccept(2, 2)),
      })
  }

  run rejectOverlapTest = {
    init
      .then(offer(2, 3))
      .expect(all { accepted == List({ start: 2, end: 5 }), safe })
      // [1,4) overlaps [2,5): refused, state unchanged.
      .then(offer(1, 3))
      .expect(all {
        accepted == List({ start: 2, end: 5 }),
        not(canAccept(1, 3)),
        safe,
      })
      // [4,6) overlaps [2,5): refused.
      .then(offer(4, 2))
      .expect(all {
        accepted == List({ start: 2, end: 5 }),
        not(canAccept(4, 2)),
        safe,
      })
  }

  run rejectManagementRegionTest = {
    init
      // [6,8) lies entirely in the management region.
      .then(offer(6, 2))
      .expect(all { accepted == List(), not(canAccept(6, 2)), safe })
      // [5,7) straddles into the management region.
      .then(offer(5, 2))
      .expect(all { accepted == List(), not(canAccept(5, 2)), safe })
      // Starts inside management region.
      .then(offer(7, 1))
      .expect(all { accepted == List(), not(canAccept(7, 1)), safe })
  }

  run rejectOutsideInputTest = {
    init
      // len > dataEnd - start: rejected by the subtraction guard.
      .then(offer(0, 7))
      .expect(all { accepted == List(), not(canAccept(0, 7)), safe })
      .then(offer(4, 3))
      .expect(all { accepted == List(), not(canAccept(4, 3)), safe })
      // Beyond input end.
      .then(offer(0, 8))
      .expect(all { accepted == List(), not(canAccept(0, 8)), safe })
      // Negative / beyond the proposal domain are refused too.
      .then(offer(-1, 1))
      .expect(all { accepted == List(), not(canAccept(-1, 1)), safe })
      .then(offer(9, 0))
      .expect(all { accepted == List(), not(canAccept(9, 0)), safe })
  }

  run rejectDuplicateTest = {
    init
      .then(offer(1, 2))
      .expect(all { accepted == List({ start: 1, end: 3 }), safe })
      .then(offer(1, 2))
      .expect(all {
        accepted == List({ start: 1, end: 3 }),
        not(canAccept(1, 2)),
        safe,
      })
  }

  run boundaryAcceptedTest = {
    init
      // [0,6) fills the whole data region exactly, ending at mgmtStart.
      .then(offer(0, 6))
      .expect(all {
        accepted == List({ start: 0, end: 6 }),
        safe,
        not(canAccept(1, 1)),
        not(canAccept(6, 1)),
      })
      // Zero-length range at the data boundary is empty: no overlap, no
      // management byte, accepted once.
      .then(offer(6, 0))
      .expect(all {
        accepted == List({ start: 0, end: 6 }, { start: 6, end: 6 }),
        safe,
        not(canAccept(6, 0)),
      })
  }
}
