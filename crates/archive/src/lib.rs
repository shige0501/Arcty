//! Public facade and host file-system adapters for Arcty.
//!
//! Application and CLI code should depend on this crate. Domain types needed
//! to build a plan, control a job, or interpret a report are re-exported here.

mod adapters;
pub mod archive;
pub mod error;
pub mod export;
pub mod input;
mod normalized;
#[cfg(feature = "deflate")]
mod spool;
pub mod workspace;

pub use archive::{Archive, ArchiveFormat, EntryInfo, EntryPage, ProbeReport};
pub use error::{ArchiveError, ErrorKind, ErrorStage};
pub use export::{ExportItem, ExportReport, ExportStatus, ExtractionResult};
pub use input::FileInput;
pub use workspace::{FinishedDirectory, FsWorkspace};

pub use arcty_extract::{
    CancelOutcome, CancelToken, CompletedExtraction, CompletedFile, EntryVerification,
    ExtractError, ExtractionControl, ExtractionPlan, IntegrityFailure, Job, JobError, JobPhase,
    LegacyNameEncoding, Limits, MemoryWorkspace, OutputError, OutputFile, PathError, PlanError,
    PlanErrorKind, PlanOptions, PlannedEntry, ProgressEvent, SafeRelativePath, Selection,
    VerificationOutcome, VerificationReport, Workspace,
};
pub use arcty_formats::{
    ArchiveInput, CompressionMethod, EntryId, EntryKind, FormatError, FormatErrorKind, IndexLimits,
    InputError,
};
