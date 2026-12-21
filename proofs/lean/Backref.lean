import Std

namespace Arcty.Backref

def copy (xs : List UInt8) (d : Nat) : Nat → Option (List UInt8)
  | 0 => some xs
  | n + 1 =>
    if h : 0 < d ∧ d ≤ xs.length then
      let b := xs[xs.length - d]'(by omega)
      copy (xs ++ [b]) d n
    else none

def windowTail (xs : List UInt8) (d : Nat) : List UInt8 := xs.drop (xs.length - d)

def periodic (xs : List UInt8) (d n : Nat) : List UInt8 :=
  (List.range n).map (fun i => (windowTail xs d).getD (i % d) 0)

theorem length_windowTail (xs : List UInt8) (d : Nat) (h : d ≤ xs.length) :
    (windowTail xs d).length = d := by
  simp [windowTail, List.length_drop]; omega

theorem length_periodic (xs : List UInt8) (d n : Nat) :
    (periodic xs d n).length = n := by
  simp [periodic]

theorem getD_windowTail (xs : List UInt8) (d k : Nat) (h : 0 < d ∧ d ≤ xs.length) (hk : k < d) :
    (xs.drop (xs.length - d)).getD k 0
      = (windowTail xs d)[k]'(by have := length_windowTail xs d h.2; omega) := by
  have hw : (xs.drop (xs.length - d)).length = d := by simp [List.length_drop]; omega
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega)]
  rfl

theorem getElem_periodic (xs : List UInt8) (d n i : Nat) (h : 0 < d ∧ d ≤ xs.length)
    (hp : i < (periodic xs d n).length) :
    (periodic xs d n)[i]'hp
      = (windowTail xs d)[i % d]'(by
          have := length_windowTail xs d h.2
          have := Nat.mod_lt i h.1
          omega) := by
  simp only [periodic, List.getElem_map, List.getElem_range]
  exact getD_windowTail xs d (i % d) h (Nat.mod_lt i h.1)

theorem windowTail_append_eq (xs : List UInt8) (d : Nat) (b : UInt8) (hd : 0 < d) (hx : d ≤ xs.length) :
    windowTail (xs ++ [b]) d = (windowTail xs d).tail ++ [b] := by
  unfold windowTail
  have hlen : (xs ++ [b]).length = xs.length + 1 := by simp
  rw [hlen]
  have hidx : xs.length + 1 - d = (xs.length - d) + 1 := by omega
  rw [hidx]
  rw [List.drop_append]
  have hsub : (xs.length - d + 1) - xs.length = 0 := by omega
  rw [hsub]
  simp only [List.drop_zero]
  rw [← List.drop_one (l := List.drop (xs.length - d) xs), List.drop_drop]

theorem windowTail_rotate (xs : List UInt8) (d : Nat) (hd : 0 < d) (hx : d ≤ xs.length) :
    windowTail (xs ++ [xs[xs.length - d]'(by omega)]) d
      = (windowTail xs d).tail ++ [(windowTail xs d)[0]'(by have := length_windowTail xs d hx; omega)] := by
  have hb : xs[xs.length - d]'(by omega)
      = (windowTail xs d)[0]'(by have := length_windowTail xs d hx; omega) := by
    have hgd : (xs.drop (xs.length - d))[0]'(by simp; omega) = xs[xs.length - d + 0]'(by omega) := List.getElem_drop
    simp only [Nat.add_zero] at hgd
    exact hgd.symm
  rw [windowTail_append_eq xs d _ hd hx, hb]



theorem windowTail_append_getElem (xs : List UInt8) (d j : Nat) (hd : 0 < d) (hx : d ≤ xs.length) (hj : j < d) :
    (windowTail (xs ++ [xs[xs.length - d]'(by omega)]) d)[j]'(by
        have : d ≤ (xs ++ [xs[xs.length - d]'(by omega)]).length := by simp; omega
        have := length_windowTail (xs ++ [xs[xs.length - d]'(by omega)]) d this; omega)
      = (windowTail xs d)[(j + 1) % d]'(by
          have := length_windowTail xs d hx
          have := Nat.mod_lt (j + 1) hd
          omega) := by
  have hwlen := length_windowTail xs d hx
  have hlen' : (windowTail (xs ++ [xs[xs.length - d]'(by omega)]) d).length = d := by
    have : d ≤ (xs ++ [xs[xs.length - d]'(by omega)]).length := by simp; omega
    exact length_windowTail _ _ this
  have hLj : j < (windowTail (xs ++ [xs[xs.length - d]'(by omega)]) d).length := by rw [hlen']; exact hj
  have hRk : (j + 1) % d < (windowTail xs d).length := by
    have := Nat.mod_lt (j + 1) hd; omega
  have hq : (windowTail (xs ++ [xs[xs.length - d]'(by omega)]) d)[j]? = (windowTail xs d)[(j + 1) % d]? := by
    rw [windowTail_rotate xs d hd hx]
    by_cases hjd : j + 1 < d
    · rw [List.getElem?_append_left (by simp [hwlen]; omega)]
      rw [List.getElem?_tail]
      rw [Nat.mod_eq_of_lt hjd]
    · have hjeq : j + 1 = d := by omega
      rw [List.getElem?_append_right (by simp [hwlen]; omega)]
      have hzero : j - (windowTail xs d).tail.length = 0 := by simp [hwlen]; omega
      rw [hzero]
      simp [hjeq]
  have hL := List.getElem?_eq_getElem (l := windowTail (xs ++ [xs[xs.length - d]'(by omega)]) d) (i := j) (h := hLj)
  have hR := List.getElem?_eq_getElem (l := windowTail xs d) (i := (j + 1) % d) (h := hRk)
  rw [hL, hR] at hq
  exact Option.some.inj hq


theorem windowTail_zero (xs : List UInt8) (d : Nat) (hd : 0 < d) (hx : d ≤ xs.length) :
    (windowTail xs d)[0]'(by have := length_windowTail xs d hx; omega) = xs[xs.length - d]'(by omega) := by
  have hgd : (xs.drop (xs.length - d))[0]'(by simp; omega) = xs[xs.length - d + 0]'(by omega) := List.getElem_drop
  simp only [Nat.add_zero] at hgd
  exact hgd

theorem periodic_append_step (xs : List UInt8) (d n : Nat) (hd : 0 < d) (hx : d ≤ xs.length) :
    periodic xs d (n + 1) = xs[xs.length - d]'(by omega) :: periodic (xs ++ [xs[xs.length - d]'(by omega)]) d n := by
  have hd0 : 0 < d ∧ d ≤ xs.length := ⟨hd, hx⟩
  have hd' : 0 < d ∧ d ≤ (xs ++ [xs[xs.length - d]'(by omega)]).length := by simp; omega
  apply List.ext_getElem
  · simp [length_periodic]
  · intro i hi1 hi2
    cases i with
    | zero =>
      rw [getElem_periodic xs d (n + 1) 0 hd0 hi1]
      simp only [Nat.zero_mod, List.getElem_cons_zero]
      exact windowTail_zero xs d hd hx
    | succ k =>
      rw [getElem_periodic xs d (n + 1) (k + 1) hd0 hi1]
      rw [List.getElem_cons_succ]
      have hi2' : k < (periodic (xs ++ [xs[xs.length - d]'(by omega)]) d n).length := by simpa using hi2
      rw [getElem_periodic (xs ++ [xs[xs.length - d]'(by omega)]) d n k hd' hi2']
      rw [windowTail_append_getElem xs d (k % d) hd hx (Nat.mod_lt k hd)]
      simp only [Nat.mod_add_mod]

theorem copy_eq_append_periodic (n d : Nat) (xs : List UInt8)
    (hd : 0 < d) (hx : d ≤ xs.length) :
    copy xs d n = some (xs ++ periodic xs d n) := by
  induction n generalizing xs with
  | zero => simp [copy, periodic]
  | succ n ih =>
    let b := xs[xs.length - d]'(by omega)
    have hstep : copy xs d (n + 1) = copy (xs ++ [b]) d n := by
      rw [copy, dite_eq_left ⟨hd, hx⟩]
    rw [hstep]
    have hx' : d ≤ (xs ++ [b]).length := by simp; omega
    rw [ih (xs ++ [b]) hx']
    have hper := periodic_append_step xs d n hd hx
    have hper' : periodic xs d (n + 1) = b :: periodic (xs ++ [b]) d n := by
      simpa [b] using hper
    rw [hper']
    simp [List.append_assoc]


/-! ### Match decoding: D02/D03 rejections and D04 reference semantics -/

def decodeMatch (xs : List UInt8) (d n cap : Nat) : Option (List UInt8) :=
  if 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ xs.length + n ≤ cap
  then copy xs d n else none

/-- D02 (appendix form): a bad distance makes a positive-length copy fail. -/
theorem rejects_bad_distance (n d : Nat) (xs : List UInt8)
    (h : d = 0 ∨ xs.length < d) : copy xs d (n+1) = none := by
  rw [copy, dite_eq_right (by omega)]

/-- D02, arbitrary positive length. -/
theorem copy_eq_none_of_bad_distance (n d : Nat) (xs : List UInt8)
    (hn : 0 < n) (h : d = 0 ∨ xs.length < d) : copy xs d n = none := by
  cases n with
  | zero => omega
  | succ k => exact rejects_bad_distance k d xs h

/-- D01 (appendix form): a valid copy extends the history by exactly `n` bytes. -/
theorem extends_exactly (n d : Nat) (xs : List UInt8)
    (hd : 0 < d) (hx : d ≤ xs.length) :
    ∃ suffix, suffix.length = n ∧ copy xs d n = some (xs ++ suffix) :=
  ⟨periodic xs d n, length_periodic xs d n, copy_eq_append_periodic n d xs hd hx⟩

/-- D01/D04: the appended suffix is the first `n` bytes of the periodic
repetition of the last `d` history bytes, re-reading the source after every
appended byte (including overlaps). -/
theorem extends_exactly_periodic (n d : Nat) (xs : List UInt8)
    (hd : 0 < d) (hx : d ≤ xs.length) :
    ∃ suffix, suffix.length = n ∧ suffix = periodic xs d n ∧
      copy xs d n = some (xs ++ suffix) :=
  ⟨periodic xs d n, length_periodic xs d n, rfl, copy_eq_append_periodic n d xs hd hx⟩

/-- D03: a successful capped match never exceeds the output cap. -/
theorem bounded (xs ys : List UInt8) (d n cap : Nat)
    (h : decodeMatch xs d n cap = some ys) : ys.length ≤ cap := by
  unfold decodeMatch at h
  split at h
  next guard =>
    by_cases hx : d ≤ xs.length
    · obtain ⟨s, len, eq⟩ := extends_exactly n d xs guard.1 hx
      rw [eq] at h
      have hy := Option.some.inj h
      rw [← hy, List.length_append, len]
      exact guard.2.2.2.2
    · cases n with
      | zero => omega
      | succ k => rw [rejects_bad_distance k d xs (by omega)] at h; contradiction
  next => contradiction

/-- A successful capped match appends exactly `n` bytes and nothing else. -/
theorem decodeMatch_some_spec (xs ys : List UInt8) (d n cap : Nat)
    (h : decodeMatch xs d n cap = some ys) :
    ∃ suffix, ys = xs ++ suffix ∧ suffix.length = n ∧ ys.length = xs.length + n := by
  unfold decodeMatch at h
  split at h
  next guard =>
    by_cases hx : d ≤ xs.length
    · obtain ⟨s, len, eq⟩ := extends_exactly n d xs guard.1 hx
      rw [eq] at h
      have hy := Option.some.inj h
      refine ⟨s, hy.symm, len, ?_⟩
      rw [← hy, List.length_append, len]
    · cases n with
      | zero => omega
      | succ k => rw [rejects_bad_distance k d xs (by omega)] at h; contradiction
  next => contradiction

/-- The decoded result, when successful, is the periodic reference extension. -/
theorem decodeMatch_eq_append_periodic (xs : List UInt8) (d n cap : Nat)
    (hd : 1 ≤ d) (hd32768 : d ≤ 32768) (hx : d ≤ xs.length)
    (hn : 3 ≤ n) (hn258 : n ≤ 258) (hcap : xs.length + n ≤ cap) :
    decodeMatch xs d n cap = some (xs ++ periodic xs d n) := by
  have h1 : 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ xs.length + n ≤ cap :=
    ⟨hd, hd32768, hn, hn258, hcap⟩
  unfold decodeMatch
  rw [ite_eq_left h1]
  exact copy_eq_append_periodic n d xs (by omega) hx

/-- Rejection is observable only as `none`: the history argument is never
partially modified. -/
theorem decodeMatch_none_no_output (xs : List UInt8) (d n cap : Nat)
    (h : decodeMatch xs d n cap = none) : ∀ ys, decodeMatch xs d n cap ≠ some ys := by
  intro ys hy
  rw [h] at hy
  contradiction

/-- Guard-level rejection: any out-of-range parameter yields `none`. -/
theorem decodeMatch_eq_none_of_guard_false (xs : List UInt8) (d n cap : Nat)
    (h : ¬ (1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ xs.length + n ≤ cap)) :
    decodeMatch xs d n cap = none := by
  unfold decodeMatch
  rw [ite_eq_right h]

theorem decodeMatch_rejects_bad_distance (xs : List UInt8) (d n cap : Nat)
    (h : d = 0 ∨ xs.length < d) : decodeMatch xs d n cap = none := by
  unfold decodeMatch
  by_cases hg : 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ xs.length + n ≤ cap
  · rw [ite_eq_left hg]
    have hn : 0 < n := by omega
    exact copy_eq_none_of_bad_distance n d xs hn h
  · rw [ite_eq_right hg]

theorem decodeMatch_rejects_bad_length (xs : List UInt8) (d n cap : Nat)
    (h : n < 3 ∨ 258 < n) : decodeMatch xs d n cap = none := by
  unfold decodeMatch
  by_cases hg : 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ xs.length + n ≤ cap
  · omega
  · rw [ite_eq_right hg]

theorem decodeMatch_rejects_over_cap (xs : List UInt8) (d n cap : Nat)
    (h : cap < xs.length + n) : decodeMatch xs d n cap = none := by
  unfold decodeMatch
  by_cases hg : 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ xs.length + n ≤ cap
  · omega
  · rw [ite_eq_right hg]

theorem decodeMatch_rejects_distance_over_window (xs : List UInt8) (d n cap : Nat)
    (h : 32768 < d) : decodeMatch xs d n cap = none := by
  unfold decodeMatch
  by_cases hg : 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ xs.length + n ≤ cap
  · omega
  · rw [ite_eq_right hg]

/-- Apply one match to the list state. On rejection the state is returned
unchanged, so no byte is appended; on success the result is the appended list. -/
def applyMatch (xs : List UInt8) (d n cap : Nat) : List UInt8 :=
  (decodeMatch xs d n cap).getD xs

theorem applyMatch_eq_self_of_none (xs : List UInt8) (d n cap : Nat)
    (h : decodeMatch xs d n cap = none) : applyMatch xs d n cap = xs := by
  simp [applyMatch, h]

theorem applyMatch_eq_of_some (xs ys : List UInt8) (d n cap : Nat)
    (h : decodeMatch xs d n cap = some ys) : applyMatch xs d n cap = ys := by
  simp [applyMatch, h]

theorem applyMatch_rejects_bad_distance (xs : List UInt8) (d n cap : Nat)
    (h : d = 0 ∨ xs.length < d) : applyMatch xs d n cap = xs :=
  applyMatch_eq_self_of_none xs d n cap (decodeMatch_rejects_bad_distance xs d n cap h)

theorem applyMatch_rejects_bad_length (xs : List UInt8) (d n cap : Nat)
    (h : n < 3 ∨ 258 < n) : applyMatch xs d n cap = xs :=
  applyMatch_eq_self_of_none xs d n cap (decodeMatch_rejects_bad_length xs d n cap h)

theorem applyMatch_rejects_over_cap (xs : List UInt8) (d n cap : Nat)
    (h : cap < xs.length + n) : applyMatch xs d n cap = xs :=
  applyMatch_eq_self_of_none xs d n cap (decodeMatch_rejects_over_cap xs d n cap h)

/-- A successful applyMatch appends exactly the periodic extension. -/
theorem applyMatch_eq_append_periodic (xs : List UInt8) (d n cap : Nat)
    (hd : 1 ≤ d) (hd32768 : d ≤ 32768) (hx : d ≤ xs.length)
    (hn : 3 ≤ n) (hn258 : n ≤ 258) (hcap : xs.length + n ≤ cap) :
    applyMatch xs d n cap = xs ++ periodic xs d n :=
  applyMatch_eq_of_some xs _ d n cap
    (decodeMatch_eq_append_periodic xs d n cap hd hd32768 hx hn hn258 hcap)

end Arcty.Backref
