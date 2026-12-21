import Backref
set_option maxRecDepth 40000

open Arcty.Backref

namespace Arcty.RingModel

def ringSize : Nat := 32768

structure Ring where
  data : Array UInt8
  pos : Nat
  len : Nat
  total : Nat

def Ring.empty : Ring :=
  { data := Array.replicate ringSize 0, pos := 0, len := 0, total := 0 }

def Ring.WellFormed (r : Ring) : Prop :=
  r.data.size = ringSize ∧ r.pos < ringSize ∧ r.len ≤ ringSize ∧
    r.len = min r.total ringSize ∧ r.pos = r.total % ringSize

def Ring.push (r : Ring) (b : UInt8) : Ring :=
  { data := r.data.set! r.pos b
    pos := (r.pos + 1) % ringSize
    len := min (r.len + 1) ringSize
    total := r.total + 1 }

def Ring.hist (r : Ring) : List UInt8 :=
  (List.range r.len).map (fun i => r.data[(r.pos + ringSize - r.len + i) % ringSize]!)

def Ring.readBack (r : Ring) (d : Nat) : Option UInt8 :=
  if 1 ≤ d ∧ d ≤ r.len then
    some r.data[(r.pos + ringSize - d) % ringSize]!
  else none

theorem hist_length (r : Ring) : r.hist.length = r.len := by
  simp [Ring.hist]

theorem readBack_eq_hist (r : Ring) (d : Nat) (hwf : r.WellFormed) (hd : 1 ≤ d ∧ d ≤ r.len) :
    r.readBack d = some (r.hist[r.len - d]'(by rw [hist_length]; have := hwf.2.2.1; omega)) := by
  unfold Ring.readBack
  rw [ite_eq_left hd]
  rw [Option.some.injEq]
  have hlenle : r.len ≤ ringSize := hwf.2.2.1
  simp only [Ring.hist, List.getElem_map, List.getElem_range]
  have hidx : r.pos + ringSize - r.len + (r.len - d) = r.pos + ringSize - d := by omega
  rw [hidx]


theorem hist_push (r : Ring) (b : UInt8) (hwf : r.WellFormed) :
    (r.push b).hist = (r.hist ++ [b]).drop ((r.hist ++ [b]).length - ringSize) := by
  have hsize : r.data.size = ringSize := hwf.1
  have hposlt : r.pos < ringSize := hwf.2.1
  have hlenle : r.len ≤ ringSize := hwf.2.2.1
  have hleneq : r.len = min r.total ringSize := hwf.2.2.2.1
  have hposeq : r.pos = r.total % ringSize := hwf.2.2.2.2
  have hL : r.hist.length = r.len := hist_length r
  by_cases hcase : r.len < ringSize
  · -- the ring is not full yet: the new byte is appended at the end
    have htotal_le : r.total ≤ ringSize := by
      by_cases hcon : r.total ≤ ringSize
      · exact hcon
      · exfalso
        have : min r.total ringSize = ringSize := Nat.min_eq_right (by omega)
        omega
    have htotal : r.total = r.len := by
      have : min r.total ringSize = r.total := Nat.min_eq_left htotal_le
      omega
    have hposval : r.pos = r.len := by rw [hposeq, htotal, Nat.mod_eq_of_lt hcase]
    have hlen' : (r.push b).len = r.len + 1 := by
      simp only [Ring.push]
      exact Nat.min_eq_left (by omega)
    have hdrop0 : (r.hist ++ [b]).length - ringSize = 0 := by simp [hL]; omega
    apply List.ext_getElem
    · rw [hist_length, hlen', List.length_drop, List.length_append, List.length_singleton]
      omega
    · intro i hi1 hi2
      have hi : i < r.len + 1 := by rw [hist_length, hlen'] at hi1; exact hi1
      have hLq := List.getElem?_eq_getElem (l := (r.push b).hist) (i := i) (h := hi1)
      have hRq := List.getElem?_eq_getElem (l := (r.hist ++ [b]).drop ((r.hist ++ [b]).length - ringSize)) (i := i) (h := hi2)
      have hq : (r.push b).hist[i]? = ((r.hist ++ [b]).drop ((r.hist ++ [b]).length - ringSize))[i]? := by
        rw [List.getElem?_drop, hdrop0, Nat.zero_add]
        -- left side
        have hidx : ((r.len + 1) % ringSize + ringSize - (r.len + 1) + i) % ringSize = i := by
          by_cases hlt : r.len + 1 < ringSize
          · have hlti : i < ringSize := by omega
            rw [Nat.mod_eq_of_lt hlt]
            have harg : r.len + 1 + ringSize - (r.len + 1) + i = ringSize + i := by omega
            rw [harg]
            have hcomm : ringSize + i = i + ringSize * 1 := by omega
            rw [hcomm, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hlti]
          · have heq : r.len + 1 = ringSize := by omega
            rw [← heq, Nat.mod_self, Nat.zero_add, Nat.sub_self, Nat.zero_add, Nat.mod_eq_of_lt (by omega)]
        have hmin : min (r.len + 1) ringSize = r.len + 1 := Nat.min_eq_left (by omega)
        have hleft : (r.push b).hist[i]? = some ((r.data.set! r.len b)[i]!) := by
          simp only [Ring.hist, Ring.push, List.getElem?_map, List.getElem?_range (by omega), hposval, hmin]
          rw [Option.map_some, hidx]
        rw [hleft]
        -- right side
        rw [List.getElem?_append]
        by_cases hilt : i < r.len
        · rw [ite_eq_left (show i < r.hist.length from by rw [hL]; exact hilt)]
          have hHi : r.hist[i]? = some (r.hist[i]'(by rw [hL]; exact hilt)) := List.getElem?_eq_getElem (by rw [hL]; exact hilt)
          rw [hHi]
          rw [Option.some.injEq]
          simp only [Ring.hist, List.getElem_map, List.getElem_range, hposval]
          have hidx2 : r.len + ringSize - r.len + i = ringSize + i := by omega
          rw [hidx2]
          have hcomm : ringSize + i = i + ringSize * 1 := by omega
          rw [hcomm, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]
          exact Array.getElem!_set!_ne r.data r.len i b (by omega)
        · have hieq : i = r.len := by omega
          rw [ite_eq_right (show ¬ i < r.hist.length from by rw [hL]; omega)]
          have hidx3 : i - r.hist.length = 0 := by simp [hL]; omega
          rw [hidx3]
          simp only [List.getElem?_singleton, ↓reduceIte]
          rw [hieq]
          rw [Option.some.injEq]
          exact Array.getElem!_set!_self r.data r.len b (by rw [hsize]; omega)

      rw [hLq, hRq] at hq
      simpa using hq
  · -- the ring is full: the oldest byte is overwritten
    have hlenfull : r.len = ringSize := by omega
    have hlen' : (r.push b).len = ringSize := by
      simp only [Ring.push, hlenfull]
      exact Nat.min_eq_right (by omega)
    have hdrop1 : (r.hist ++ [b]).length - ringSize = 1 := by simp [hL, hlenfull]
    have hmin : min (r.len + 1) ringSize = ringSize := by rw [hlenfull]; exact Nat.min_eq_right (by omega)
    have hRHS : (r.hist ++ [b]).drop ((r.hist ++ [b]).length - ringSize) = r.hist.tail ++ [b] := by
      rw [hdrop1, List.drop_append]
      simp [List.drop_one, hL, hlenfull, ringSize]
    rw [hRHS]
    apply List.ext_getElem
    · rw [hist_length, hlen', List.length_append, List.length_tail, hL, hlenfull, List.length_singleton]
      omega
    · intro i hi1 hi2
      have hi : i < ringSize := by rw [hist_length, hlen'] at hi1; exact hi1
      have hLq := List.getElem?_eq_getElem (l := (r.push b).hist) (i := i) (h := hi1)
      have hRq := List.getElem?_eq_getElem (l := r.hist.tail ++ [b]) (i := i) (h := hi2)
      have hq : (r.push b).hist[i]? = (r.hist.tail ++ [b])[i]? := by
        have hidx : ((r.pos + 1) % ringSize + ringSize - ringSize + i) % ringSize = (r.pos + 1 + i) % ringSize := by
          have harg : (r.pos + 1) % ringSize + ringSize - ringSize + i = (r.pos + 1) % ringSize + i := by omega
          rw [harg]
          exact Nat.mod_add_mod (r.pos + 1) ringSize i
        have hleft : (r.push b).hist[i]? = some ((r.data.set! r.pos b)[(r.pos + 1 + i) % ringSize]!) := by
          simp only [Ring.hist, Ring.push, List.getElem?_map, List.getElem?_range (by omega), hmin]
          rw [Option.map_some, hidx]
        rw [hleft]
        have hLtail : r.hist.tail.length = ringSize - 1 := by rw [List.length_tail, hL, hlenfull]
        by_cases hlast : i < ringSize - 1
        · rw [List.getElem?_append_left (by omega)]
          rw [List.getElem?_tail]
          have hHq : r.hist[i + 1]? = some (r.hist[i + 1]'(by rw [hL, hlenfull]; omega)) := List.getElem?_eq_getElem (by rw [hL, hlenfull]; omega)
          rw [hHq]
          rw [Option.some.injEq]
          simp only [Ring.hist, List.getElem_map, List.getElem_range]
          have hidx2 : r.pos + ringSize - r.len + (i + 1) = r.pos + 1 + i := by omega
          rw [hidx2]
          have hne : r.pos ≠ (r.pos + 1 + i) % ringSize := by
            intro heq
            by_cases hlt : r.pos + 1 + i < ringSize
            · rw [Nat.mod_eq_of_lt hlt] at heq; omega
            · rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)] at heq; omega
          exact Array.getElem!_set!_ne r.data r.pos _ b hne
        · rw [List.getElem?_append_right (by omega)]
          have hidx3 : i - r.hist.tail.length = 0 := by omega
          rw [hidx3]
          simp only [List.getElem?_singleton, ↓reduceIte]
          rw [Option.some.injEq]
          have hmod : (r.pos + 1 + i) % ringSize = r.pos := by
            have hiN : i + 1 = ringSize := by omega
            have h1 : r.pos + 1 + i = ringSize + r.pos := by omega
            rw [h1]
            have hcomm : ringSize + r.pos = r.pos + ringSize * 1 := by omega
            rw [hcomm, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hposlt]
          rw [hmod]
          exact Array.getElem!_set!_self r.data r.pos b (by rw [hsize]; exact hposlt)
      rw [hLq, hRq] at hq
      simpa using hq


/-! ### Window lemmas and ring copy -/

def window (xs : List UInt8) : List UInt8 := xs.drop (xs.length - ringSize)

theorem length_window_le (xs : List UInt8) : (window xs).length ≤ ringSize := by
  simp [window, List.length_drop]; omega

theorem window_idem (xs : List UInt8) : window (window xs) = window xs := by
  unfold window
  rw [List.length_drop]
  have h : xs.length - (xs.length - ringSize) - ringSize = 0 := by omega
  rw [h, List.drop_zero]

theorem window_append (xs ys : List UInt8) :
    window (window xs ++ ys) = window (xs ++ ys) := by
  by_cases hLN : xs.length ≤ ringSize
  · have h0 : xs.length - ringSize = 0 := by omega
    simp [window, h0]
  · unfold window
    simp only [List.length_append, List.length_drop]
    have hlenwin : xs.length - (xs.length - ringSize) = ringSize := by omega
    rw [hlenwin, List.drop_append, List.drop_append]
    have h1 : ringSize + ys.length - ringSize = ys.length := by omega
    have hlenwin2 : (List.drop (xs.length - ringSize) xs).length = ringSize := by
      rw [List.length_drop]; omega
    rw [h1, List.drop_drop, hlenwin2]
    have h2 : xs.length - ringSize + ys.length = xs.length + ys.length - ringSize := by omega
    have h3 : xs.length + ys.length - ringSize - xs.length = ys.length - ringSize := by omega
    rw [h2, h3]

theorem windowTail_window (xs : List UInt8) (d : Nat) (hdN : d ≤ ringSize) (hdx : d ≤ xs.length) :
    windowTail (window xs) d = windowTail xs d := by
  simp only [windowTail, window, List.length_drop]
  rw [List.drop_drop]
  congr 1
  omega

theorem periodic_window (xs : List UInt8) (d n : Nat) (hdN : d ≤ ringSize) (hdx : d ≤ xs.length) :
    periodic (window xs) d n = periodic xs d n := by
  unfold periodic
  rw [windowTail_window xs d hdN hdx]

theorem wellFormed_push (r : Ring) (b : UInt8) (hwf : r.WellFormed) : (r.push b).WellFormed := by
  have hsize := hwf.1
  have hpos := hwf.2.1
  have hlenle := hwf.2.2.1
  have hleneq := hwf.2.2.2.1
  have hposeq := hwf.2.2.2.2
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simp [Ring.push, hsize]
  · simp only [Ring.push]
    exact Nat.mod_lt _ (by decide)
  · simp only [Ring.push]
    exact Nat.min_le_right _ _
  · simp only [Ring.push]
    rw [hleneq]
    by_cases h : r.total + 1 ≤ ringSize
    · have ht : r.total ≤ ringSize := by omega
      rw [Nat.min_eq_left ht, Nat.min_eq_left h]
    · have ht' : ringSize ≤ r.total := by omega
      rw [Nat.min_eq_right ht']
      exact (Nat.min_eq_right (by omega : ringSize ≤ r.total + 1)).symm
  · simp only [Ring.push]
    rw [hposeq]
    exact Nat.mod_add_mod r.total ringSize 1

def Ring.copy (r : Ring) (d : Nat) : Nat → Option Ring
  | 0 => some r
  | n + 1 =>
    match r.readBack d with
    | some b => (r.push b).copy d n
    | none => none

theorem ringCopy_hist (r : Ring) (d n : Nat) (hwf : r.WellFormed) (hd : 1 ≤ d ∧ d ≤ r.len) :
    ∃ r', r.copy d n = some r' ∧ r'.WellFormed ∧
      r'.hist = window (r.hist ++ periodic r.hist d n) ∧
      r'.total = r.total + n := by
  induction n generalizing r with
  | zero =>
    refine ⟨r, rfl, hwf, ?_, by omega⟩
    have hlen : r.hist.length ≤ ringSize := by rw [hist_length]; exact hwf.2.2.1
    have h0 : r.hist.length - ringSize = 0 := by omega
    simp [periodic, window, h0]
  | succ n ih =>
    have hd0 : 0 < d := by omega
    have hdleN : d ≤ ringSize := by have := hwf.2.2.1; omega
    have hlenH : d ≤ r.hist.length := by rw [hist_length]; exact hd.2
    -- the byte read back is the periodic byte at index 0
    obtain ⟨b, hb⟩ : ∃ b, r.readBack d = some b := by
      refine ⟨r.hist[r.len - d]'(by rw [hist_length]; have := hwf.2.2.1; omega), ?_⟩
      exact readBack_eq_hist r d hwf hd
    have hbval : b = r.hist[r.hist.length - d]'(by rw [hist_length]; omega) := by
      have h1 := hb
      rw [readBack_eq_hist r d hwf hd] at h1
      have h2 : b = r.hist[r.len - d]'(by rw [hist_length]; have := hwf.2.2.1; omega) := (Option.some.inj h1).symm
      rw [h2]
      congr 1
      rw [hist_length]
    have hwf1 : (r.push b).WellFormed := wellFormed_push r b hwf
    have hlen1 : (r.push b).len = min (r.len + 1) ringSize := rfl
    have hd1 : 1 ≤ d ∧ d ≤ (r.push b).len := by
      rw [hlen1]
      have := hd.2
      omega
    obtain ⟨r2, hcopy, hwf2, hhist2, htotal2⟩ := ih (r.push b) hwf1 hd1
    refine ⟨r2, ?_, hwf2, ?_, ?_⟩
    · simp only [Ring.copy, hb]
      exact hcopy
    · rw [hhist2, hist_push r b hwf, hbval]
      -- periodic only depends on the last d bytes
      let w : UInt8 := r.hist[r.hist.length - d]'(by rw [hist_length]; omega)
      let X : List UInt8 := r.hist ++ [w]
      have hdx1 : d ≤ X.length := by simp only [X, List.length_append, List.length_singleton]; omega
      change window (window X ++ periodic (window X) d n) = window (r.hist ++ periodic r.hist d (n + 1))
      rw [periodic_window X d n hdleN hdx1]
      calc window (window X ++ periodic X d n)
          = window (X ++ periodic X d n) := window_append X _
        _ = window (r.hist ++ periodic r.hist d (n + 1)) := by
              have hstep := periodic_append_step r.hist d n hd0 hlenH
              rw [hstep]
              simp [X, w, List.append_assoc]
    · rw [htotal2]
      simp only [Ring.push]
      omega

/-- The history length after a successful ring copy: exactly `n` bytes were
appended, truncated to the 32 KiB window. -/
theorem ringCopy_hist_length (r r' : Ring) (d n : Nat)
    (hcopy : r.copy d n = some r') (hwf : r.WellFormed) (hd : 1 ≤ d ∧ d ≤ r.len) :
    r'.hist.length = min (r.hist.length + n) ringSize := by
  obtain ⟨r'', hcopy', _, hhist, _⟩ := ringCopy_hist r d n hwf hd
  rw [hcopy] at hcopy'
  have hr : r'' = r' := (Option.some.inj hcopy').symm
  subst hr
  rw [hhist]
  simp [window, List.length_drop, List.length_append, length_periodic]
  omega

/-- A rejected ring copy is `none`: no state, no history and no bytes are
produced. -/
theorem ringCopy_none_no_output (r : Ring) (d n : Nat)
    (h : r.copy d n = none) : ∀ r', r.copy d n ≠ some r' := by
  intro r' hr
  rw [h] at hr
  contradiction

/-- One capped match on the ring state, mirroring `Backref.decodeMatch`. -/
def Ring.decodeMatch (r : Ring) (d n cap : Nat) : Option Ring :=
  if 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ r.total + n ≤ cap then
    r.copy d n
  else none

/-- The ring decoder is total on well-formed states that pass the guard and
have a valid distance. -/
theorem ringDecodeMatch_some_spec (r r' : Ring) (d n cap : Nat)
    (hwf : r.WellFormed) (h : r.decodeMatch d n cap = some r') :
    r'.WellFormed ∧ r'.total = r.total + n ∧
      r'.hist = window (r.hist ++ periodic r.hist d n) ∧
      r'.hist.length = min (r.hist.length + n) ringSize ∧
      r'.hist.length ≤ ringSize ∧ r'.total ≤ cap := by
  unfold Ring.decodeMatch at h
  by_cases hg : 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ r.total + n ≤ cap
  · rw [ite_eq_left hg] at h
    have hdlen : d ≤ r.len := by
      by_cases hle : d ≤ r.len
      · exact hle
      · exfalso
        have hbad : r.copy d n = none := by
          cases n with
          | zero => omega
          | succ k =>
            have hzero : ¬ (1 ≤ d ∧ d ≤ r.len) := by omega
            simp [Ring.copy, Ring.readBack, hzero]
        rw [hbad] at h
        contradiction
    have hd : 1 ≤ d ∧ d ≤ r.len := ⟨hg.1, hdlen⟩
    obtain ⟨r'', hcopy, hwf', hhist, htotal⟩ := ringCopy_hist r d n hwf hd
    rw [h] at hcopy
    have hr : r'' = r' := (Option.some.inj hcopy).symm
    rw [← hr] at h ⊢
    refine ⟨hwf', htotal, hhist, ?_, ?_, ?_⟩
    · exact ringCopy_hist_length r r'' d n h hwf hd
    · rw [ringCopy_hist_length r r'' d n h hwf hd]
      exact Nat.min_le_right _ _
    · omega
  · rw [ite_eq_right hg] at h
    contradiction

/-- Rejected ring matches return no state (hence leave the history unchanged
and append no bytes). -/
theorem ringDecodeMatch_eq_none_of_guard_false (r : Ring) (d n cap : Nat)
    (h : ¬ (1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ r.total + n ≤ cap)) :
    r.decodeMatch d n cap = none := by
  unfold Ring.decodeMatch
  rw [ite_eq_right h]

theorem ringDecodeMatch_rejects_bad_distance (r : Ring) (d n cap : Nat)
    (h : d = 0 ∨ r.len < d) : r.decodeMatch d n cap = none := by
  unfold Ring.decodeMatch
  by_cases hg : 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ r.total + n ≤ cap
  · rw [ite_eq_left hg]
    cases n with
    | zero => omega
    | succ k =>
      have hzero : ¬ (1 ≤ d ∧ d ≤ r.len) := by omega
      simp [Ring.copy, Ring.readBack, hzero]
  · rw [ite_eq_right hg]

theorem ringDecodeMatch_rejects_bad_length (r : Ring) (d n cap : Nat)
    (h : n < 3 ∨ 258 < n) : r.decodeMatch d n cap = none := by
  unfold Ring.decodeMatch
  by_cases hg : 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ r.total + n ≤ cap
  · omega
  · rw [ite_eq_right hg]

theorem ringDecodeMatch_rejects_over_cap (r : Ring) (d n cap : Nat)
    (h : cap < r.total + n) : r.decodeMatch d n cap = none := by
  unfold Ring.decodeMatch
  by_cases hg : 1 ≤ d ∧ d ≤ 32768 ∧ 3 ≤ n ∧ n ≤ 258 ∧ r.total + n ≤ cap
  · omega
  · rw [ite_eq_right hg]

/-- Apply one ring match. On rejection the original ring state is returned
unchanged; on success the returned state is the copied ring. -/
def Ring.applyMatch (r : Ring) (d n cap : Nat) : Ring :=
  (r.decodeMatch d n cap).getD r

theorem ringApplyMatch_eq_self_of_none (r : Ring) (d n cap : Nat)
    (h : r.decodeMatch d n cap = none) : r.applyMatch d n cap = r := by
  simp [Ring.applyMatch, h]

theorem ringApplyMatch_eq_of_some (r r' : Ring) (d n cap : Nat)
    (h : r.decodeMatch d n cap = some r') : r.applyMatch d n cap = r' := by
  simp [Ring.applyMatch, h]

theorem ringApplyMatch_rejects_bad_distance (r : Ring) (d n cap : Nat)
    (h : d = 0 ∨ r.len < d) : r.applyMatch d n cap = r :=
  ringApplyMatch_eq_self_of_none r d n cap (ringDecodeMatch_rejects_bad_distance r d n cap h)

theorem ringApplyMatch_rejects_bad_length (r : Ring) (d n cap : Nat)
    (h : n < 3 ∨ 258 < n) : r.applyMatch d n cap = r :=
  ringApplyMatch_eq_self_of_none r d n cap (ringDecodeMatch_rejects_bad_length r d n cap h)

theorem ringApplyMatch_rejects_over_cap (r : Ring) (d n cap : Nat)
    (h : cap < r.total + n) : r.applyMatch d n cap = r :=
  ringApplyMatch_eq_self_of_none r d n cap (ringDecodeMatch_rejects_over_cap r d n cap h)

end Arcty.RingModel
