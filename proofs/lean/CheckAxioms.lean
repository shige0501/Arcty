import Lean
import Backref
import RingBuffer
import Examples
import BatchScheduler
import MultiProcess

/-! Axiom audit for the executable reference-model proofs.

Run with `lake env lean CheckAxioms.lean` (or `lake build`): the `#print axioms`
lines are the human-readable report, and the `run_cmd` below fails the build if
any main theorem depends on an axiom outside the allowed standard set or on
`sorryAx`. -/

open Lean Elab Command

/-- The only axioms permitted by the design document (section 6). -/
def allowedAxioms : List Name := [`propext, `Classical.choice, `Quot.sound]

/-- Theorems covered by the audit (D01–D04 reference model). -/
def auditedTheorems : List Name :=
  [ `Arcty.Backref.extends_exactly
  , `Arcty.Backref.extends_exactly_periodic
  , `Arcty.Backref.copy_eq_append_periodic
  , `Arcty.Backref.periodic_append_step
  , `Arcty.Backref.rejects_bad_distance
  , `Arcty.Backref.copy_eq_none_of_bad_distance
  , `Arcty.Backref.bounded
  , `Arcty.Backref.decodeMatch_some_spec
  , `Arcty.Backref.decodeMatch_eq_append_periodic
  , `Arcty.Backref.decodeMatch_eq_none_of_guard_false
  , `Arcty.Backref.decodeMatch_rejects_bad_distance
  , `Arcty.Backref.decodeMatch_rejects_bad_length
  , `Arcty.Backref.decodeMatch_rejects_over_cap
  , `Arcty.Backref.decodeMatch_rejects_distance_over_window
  , `Arcty.Backref.decodeMatch_none_no_output
  , `Arcty.Backref.applyMatch_eq_self_of_none
  , `Arcty.Backref.applyMatch_eq_of_some
  , `Arcty.Backref.applyMatch_rejects_bad_distance
  , `Arcty.Backref.applyMatch_rejects_bad_length
  , `Arcty.Backref.applyMatch_rejects_over_cap
  , `Arcty.Backref.applyMatch_eq_append_periodic
  , `Arcty.RingModel.hist_length
  , `Arcty.RingModel.readBack_eq_hist
  , `Arcty.RingModel.hist_push
  , `Arcty.RingModel.window_idem
  , `Arcty.RingModel.window_append
  , `Arcty.RingModel.windowTail_window
  , `Arcty.RingModel.periodic_window
  , `Arcty.RingModel.wellFormed_push
  , `Arcty.RingModel.ringCopy_hist
  , `Arcty.RingModel.ringCopy_hist_length
  , `Arcty.RingModel.ringCopy_none_no_output
  , `Arcty.RingModel.ringDecodeMatch_some_spec
  , `Arcty.RingModel.ringDecodeMatch_eq_none_of_guard_false
  , `Arcty.RingModel.ringDecodeMatch_rejects_bad_distance
  , `Arcty.RingModel.ringDecodeMatch_rejects_bad_length
  , `Arcty.RingModel.ringDecodeMatch_rejects_over_cap
  , `Arcty.RingModel.ringApplyMatch_eq_self_of_none
  , `Arcty.RingModel.ringApplyMatch_eq_of_some
  , `Arcty.RingModel.ringApplyMatch_rejects_bad_distance
  , `Arcty.RingModel.ringApplyMatch_rejects_bad_length
  , `Arcty.RingModel.ringApplyMatch_rejects_over_cap
  , `Arcty.BatchModel.start_valid
  , `Arcty.BatchModel.start_length_le
  , `Arcty.BatchModel.finish_valid
  , `Arcty.BatchModel.finish_valid_and_shorter
  , `Arcty.MultiProcessModel.start_valid
  , `Arcty.MultiProcessModel.finish_valid
  , `Arcty.MultiProcessModel.finish_valid_and_shorter
  ]

run_cmd do
  let env ← getEnv
  let mut bad : Array String := #[]
  for n in auditedTheorems do
    if !env.contains n then
      bad := bad.push s!"missing theorem: {n}"
    else
      let axs ← Lean.collectAxioms n
      for a in axs do
        if !allowedAxioms.contains a then
          bad := bad.push s!"{n} depends on disallowed axiom {a}"
  if bad.size > 0 then
    for msg in bad do
      logError msg
    throwError "axiom audit failed"
  logInfo m!"axiom audit passed: {auditedTheorems.length} theorems, only standard axioms"

#print axioms Arcty.Backref.extends_exactly
#print axioms Arcty.Backref.extends_exactly_periodic
#print axioms Arcty.Backref.copy_eq_append_periodic
#print axioms Arcty.Backref.periodic_append_step
#print axioms Arcty.Backref.rejects_bad_distance
#print axioms Arcty.Backref.copy_eq_none_of_bad_distance
#print axioms Arcty.Backref.bounded
#print axioms Arcty.Backref.decodeMatch_some_spec
#print axioms Arcty.Backref.decodeMatch_eq_append_periodic
#print axioms Arcty.Backref.decodeMatch_rejects_bad_distance
#print axioms Arcty.Backref.decodeMatch_rejects_bad_length
#print axioms Arcty.Backref.decodeMatch_rejects_over_cap
#print axioms Arcty.Backref.applyMatch_rejects_bad_distance
#print axioms Arcty.Backref.applyMatch_rejects_bad_length
#print axioms Arcty.Backref.applyMatch_rejects_over_cap
#print axioms Arcty.Backref.applyMatch_eq_append_periodic
#print axioms Arcty.RingModel.hist_length
#print axioms Arcty.RingModel.readBack_eq_hist
#print axioms Arcty.RingModel.hist_push
#print axioms Arcty.RingModel.ringCopy_hist
#print axioms Arcty.RingModel.ringCopy_hist_length
#print axioms Arcty.RingModel.ringDecodeMatch_some_spec
#print axioms Arcty.RingModel.ringDecodeMatch_rejects_bad_distance
#print axioms Arcty.RingModel.ringDecodeMatch_rejects_bad_length
#print axioms Arcty.RingModel.ringDecodeMatch_rejects_over_cap
#print axioms Arcty.RingModel.ringApplyMatch_rejects_bad_distance
#print axioms Arcty.RingModel.ringApplyMatch_rejects_bad_length
#print axioms Arcty.RingModel.ringApplyMatch_rejects_over_cap
