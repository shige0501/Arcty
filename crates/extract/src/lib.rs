//! Extraction planning, job lifecycle, safe paths, and platform-neutral use cases.

pub mod job;

pub use job::{
    CancelOutcome, CancelToken, ExtractionControl, Job, JobError, JobPhase,
};
