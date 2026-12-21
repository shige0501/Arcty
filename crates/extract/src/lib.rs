//! Extraction planning, job lifecycle, safe paths, and platform-neutral use cases.

pub mod engine;
pub mod job;
pub mod name;
pub mod path;
pub mod plan;
pub mod workspace;

pub use engine::{
    extract_into, extract_into_with_progress, extract_into_with_progress_parallel, verify,
    verify_parallel, verify_with_progress, CompletedExtraction, CompletedFile, EntryVerification,
    ExtractError, IntegrityFailure, ProgressEvent, VerificationOutcome, VerificationReport,
};
pub use job::{CancelOutcome, CancelToken, ExtractionControl, Job, JobError, JobPhase};
pub use name::{resolve_entry_name, LegacyNameEncoding, NameResolutionError};
pub use path::{PathError, PathLimits, SafeRelativePath};
pub use plan::{
    plan_extraction, ExtractionPlan, Limits, PlanError, PlanErrorKind, PlanOptions, PlannedEntry,
    Selection,
};
pub use workspace::{FinishedMemory, MemoryWorkspace, OutputError, OutputFile, Workspace};
