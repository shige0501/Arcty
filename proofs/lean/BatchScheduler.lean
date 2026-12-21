/-!
# Arcty batch scheduler model

Finite abstraction of the CLI batch worker pool: `active` is the list of
currently running `(archiveSlot, worker)` pairs. The invariant `Valid` says
that no two concurrently running pairs share an archive slot or a worker.
`startGuarded` only appends a pair when the worker is not busy and capacity
is available; `finish` removes the pair for a completed or failed archive.

This proves the bookkeeping invariants of the abstraction, not the Rust
scheduler implementation. The Rust/Quint correspondence remains tested and
model-checked, not formally refined.
-/
namespace Arcty.BatchModel

open Classical

abbrev Pair := Nat × Nat

/-- Two running assignments are compatible when both the archive slot and the
worker differ. -/
def Compatible (a b : Pair) : Prop := a.1 ≠ b.1 ∧ a.2 ≠ b.2

/-- At most one running assignment per archive slot and per worker. -/
def Valid (active : List Pair) : Prop := active.Pairwise Compatible

/-- The guard used before starting one archive on one worker. -/
def CanStart (active : List Pair) (slot worker : Nat) (jobs : Nat) : Prop :=
  active.length < jobs ∧
    ∀ p ∈ active, p.1 ≠ slot ∧ p.2 ≠ worker

/-- Append a running pair only when the guard holds; otherwise stutter. -/
noncomputable def startGuarded (active : List Pair) (slot worker jobs : Nat) : List Pair :=
  if CanStart active slot worker jobs then active ++ [(slot, worker)] else active

/-- Remove the running assignment for a completed/failed archive slot. -/
def finish (active : List Pair) (slot : Nat) : List Pair :=
  active.filter (fun p => p.1 != slot)

theorem compatible_symm {a b : Pair} (h : Compatible a b) : Compatible b a :=
  ⟨h.1.symm, h.2.symm⟩

theorem valid_nil : Valid [] := by simp [Valid]

theorem valid_append_single {active : List Pair} {p : Pair}
    (hv : Valid active) (hc : ∀ q ∈ active, Compatible q p) :
    Valid (active ++ [p]) := by
  rw [Valid, List.pairwise_append]
  refine ⟨hv, ?_, ?_⟩
  · simp
  · intro a ha b hb
    simp only [List.mem_singleton] at hb
    subst hb
    exact hc a ha

theorem start_valid {active : List Pair} {slot worker jobs : Nat}
    (hv : Valid active) :
    Valid (startGuarded active slot worker jobs) := by
  unfold startGuarded
  split
  · rename_i hg
    apply valid_append_single hv
    intro q hq
    have hqguard := hg.2 q hq
    exact hqguard
  · exact hv

theorem start_length_le {active : List Pair} {slot worker jobs : Nat}
    (hlen : active.length ≤ jobs) :
    (startGuarded active slot worker jobs).length ≤ jobs := by
  unfold startGuarded
  split
  · rename_i hg
    simp only [List.length_append, List.length_singleton]
    have hlt := hg.1
    omega
  · exact hlen

theorem finish_valid {active : List Pair} {slot : Nat}
    (hv : Valid active) : Valid (finish active slot) := by
  unfold finish
  exact List.Pairwise.filter (fun p => p.1 != slot) hv

/-- Completing or failing an archive never increases the active worker count
and keeps the no-shared-slot/worker invariant. -/
theorem finish_valid_and_shorter {active : List Pair} {slot : Nat}
    (hv : Valid active) :
    Valid (finish active slot) ∧ (finish active slot).length ≤ active.length := by
  refine ⟨finish_valid hv, ?_⟩
  unfold finish
  exact List.length_filter_le _ _

end Arcty.BatchModel
