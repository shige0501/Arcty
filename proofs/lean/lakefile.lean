import Lake
open Lake DSL

package «arcty-lean-proofs» where
  -- No external dependencies: core Lean 4.37.1 + bundled Std only.

@[default_target]
lean_lib «ArctyProofs» where
  roots := #[`ArctyProofs, `Backref, `RingBuffer, `Examples, `CheckAxioms, `BatchScheduler, `MultiProcess]
