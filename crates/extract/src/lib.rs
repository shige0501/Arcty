//! Extraction planning, job lifecycle, safe paths, and platform-neutral use cases.

pub mod job;
pub mod name;
pub mod path;
pub mod plan;

pub use job::{CancelOutcome, CancelToken, ExtractionControl, Job, JobError, JobPhase};
pub use name::{resolve_entry_name, LegacyNameEncoding, NameResolutionError};
pub use path::{PathError, PathLimits, SafeRelativePath};
pub use plan::{
    plan_extraction, ExtractionPlan, Limits, PlanError, PlanErrorKind, PlanOptions, PlannedEntry,
    Selection,
};
