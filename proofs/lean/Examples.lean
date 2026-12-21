import Backref
import RingBuffer

set_option maxRecDepth 400000

/-! Concrete regression examples from the design document (RFC 1951 §3.2.3 and
the D01–D04 acceptance table). The small examples are checked by kernel
reduction (`decide`), not by `native_decide`, so no extra axiom is introduced.
The 32 KiB examples need a larger reduction-depth allowance. -/

namespace Arcty.Examples

open Arcty.Backref
open Arcty.RingModel

/-- RFC 1951 example: `XY` with distance 2, length 5 gives `XYXYXYX`. -/
example : decodeMatch [88, 89] 2 5 7 = some [88, 89, 88, 89, 88, 89, 88] := by decide

/-- The same result written as the periodic reference extension. -/
example : periodic [88, 89] 2 5 = [88, 89, 88, 89, 88] := by decide

/-- Output cap 6 rejects the match and produces no partial output. -/
example : decodeMatch [88, 89] 2 5 6 = none := by decide

example : applyMatch [88, 89] 2 5 6 = [88, 89] := by decide

/-- Distance 3 against the two-byte history `XY` is rejected. -/
example : decodeMatch [88, 89] 3 5 7 = none := by decide

example : applyMatch [88, 89] 3 5 7 = [88, 89] := by decide

/-- Distance 1 with length 258: every appended byte re-reads the previous one. -/
example : decodeMatch [65] 1 258 259 = some (List.replicate 259 65) := by decide

/-- Length 2 and length 259 are outside the accepted 3..258 range. -/
example : decodeMatch [65] 1 2 3 = none := by decide
example : decodeMatch [65] 1 259 260 = none := by decide

/-- Distance 0 is rejected even with a nonempty history. -/
example : decodeMatch [65] 0 3 4 = none := by decide

/-- The periodic extension of an all-equal 32 KiB window at the boundary
distance 32768 is again all-equal. -/
example : periodic (List.replicate 32768 7) 32768 3 = [7, 7, 7] := by
  have hw : windowTail (List.replicate 32768 7) 32768 = List.replicate 32768 7 := by
    unfold windowTail
    rw [List.length_replicate, Nat.sub_self, List.drop_zero]
  unfold periodic
  rw [hw]
  decide

/-- Distance 32768 boundary: a full 32 KiB history at distance 32768 appends
three bytes (each the oldest byte of the window). -/
example : decodeMatch (List.replicate 32768 7) 32768 3 32771 =
    some (List.replicate 32768 7 ++ [7, 7, 7]) := by
  rw [decodeMatch_eq_append_periodic _ _ _ _ (by decide) (by decide)
    (by rw [List.length_replicate]; decide) (by decide) (by decide)
    (by rw [List.length_replicate]; decide)]
  rw [Option.some.injEq]
  have hperiod : periodic (List.replicate 32768 7) 32768 3 = [7, 7, 7] := by
    have hw : windowTail (List.replicate 32768 7) 32768 = List.replicate 32768 7 := by
      unfold windowTail
      rw [List.length_replicate, Nat.sub_self, List.drop_zero]
    unfold periodic
    rw [hw]
    decide
  rw [hperiod]

/-- The ring model reads back the last `d` bytes in logical order. -/
example : (Ring.empty.push 88 |>.push 89).readBack 1 = some 89 := by decide

example : (Ring.empty.push 88 |>.push 89).readBack 2 = some 88 := by decide

example : (Ring.empty.push 88 |>.push 89).readBack 3 = none := by decide

/-- Ring history after two pushes is `[88, 89]`. -/
example : (Ring.empty.push 88 |>.push 89).hist = [88, 89] := by decide

/-- The ring match for the RFC example appends five bytes and keeps the full
logical history `XYXYXYX` (the ring is not yet full). -/
example : ((Ring.empty.push 88 |>.push 89).applyMatch 2 5 7).hist =
    [88, 89, 88, 89, 88, 89, 88] := by decide

/-- The same ring match with cap 6 is rejected (`none`), so the original ring
state is retained by `applyMatch` (see `ringApplyMatch_rejects_over_cap`). -/
example : ((Ring.empty.push 88 |>.push 89).decodeMatch 2 5 6).isNone = true := by decide

end Arcty.Examples
