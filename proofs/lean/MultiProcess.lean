/-!
# Arcty multi-process batch namespace model

Finite Lean reference model for the CLI batch multi-process contract checked
by `spec/quint/batch_multiprocess.qnt`. A running job is
`(process, root, slot)`: `process` identifies the CLI process, `root` selects
the `--output` directory, and `slot` selects the deterministic per-archive
subdirectory. `Compatible` requires both distinct processes and distinct
`(root, slot)` namespaces.

The theorems prove that a guarded start preserves namespace/process
exclusivity and that finishing a job preserves validity and never increases
the number of running jobs. This is an abstract bookkeeping proof; it is not
a refinement proof for the Rust lockfile implementation.
-/
namespace Arcty.MultiProcessModel

open Classical

/-- A running job: (process id, output root, archive slot). -/
abbrev Running := Nat × Nat × Nat

/-- Output namespace `(root, slot)` of a running job. -/
def Namespace (p : Running) : Nat × Nat := (p.2.1, p.2.2)

/-- Two running jobs are compatible when both their process ids and their
output namespaces differ. -/
def Compatible (a b : Running) : Prop :=
  a.1 ≠ b.1 ∧ Namespace a ≠ Namespace b

/-- No process and no output namespace is occupied twice. -/
def Valid (active : List Running) : Prop := active.Pairwise Compatible

/-- Guard before a process starts a job in a namespace. -/
def CanStart (active : List Running) (proc root slot : Nat) : Prop :=
  ∀ p ∈ active, p.1 ≠ proc ∧ Namespace p ≠ (root, slot)

/-- Append a running job only when the guard holds; otherwise stutter. -/
noncomputable def startGuarded (active : List Running)
    (proc root slot : Nat) : List Running :=
  if CanStart active proc root slot then active ++ [(proc, root, slot)] else active

/-- Remove the running job owned by a completed/failed process. -/
def finish (active : List Running) (proc : Nat) : List Running :=
  active.filter (fun p => p.1 != proc)

theorem valid_nil : Valid [] := by simp [Valid]

theorem valid_append_single {active : List Running} {p : Running}
    (hv : Valid active) (hc : ∀ q ∈ active, Compatible q p) :
    Valid (active ++ [p]) := by
  rw [Valid, List.pairwise_append]
  refine ⟨hv, ?_, ?_⟩
  · simp
  · intro a ha b hb
    simp only [List.mem_singleton] at hb
    subst hb
    exact hc a ha

theorem start_valid {active : List Running} {proc root slot : Nat}
    (hv : Valid active) :
    Valid (startGuarded active proc root slot) := by
  unfold startGuarded
  split
  · rename_i hg
    apply valid_append_single hv
    intro q hq
    have hqguard := hg q hq
    exact ⟨hqguard.1, by simpa [Namespace] using hqguard.2⟩
  · exact hv

theorem finish_valid {active : List Running} {proc : Nat}
    (hv : Valid active) : Valid (finish active proc) := by
  unfold finish
  exact List.Pairwise.filter (fun p => p.1 != proc) hv

/-- Completing or failing a process never increases the active job count and
keeps process/namespace exclusivity. -/
theorem finish_valid_and_shorter {active : List Running} {proc : Nat}
    (hv : Valid active) :
    Valid (finish active proc) ∧ (finish active proc).length ≤ active.length := by
  refine ⟨finish_valid hv, ?_⟩
  unfold finish
  exact List.length_filter_le _ _

end Arcty.MultiProcessModel
