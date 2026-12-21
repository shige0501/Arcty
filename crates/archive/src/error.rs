//! Public error model with pipeline stage, entry ID and offset context.

use std::fmt;

use arcty_extract::{ExtractError, PlanError};
use arcty_formats::{EntryId, FormatError, FormatErrorKind};

/// Pipeline stage at which an archive operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorStage {
    Probe,
    Open,
    Plan,
    Verify,
    Extract,
    Export,
}

impl fmt::Display for ErrorStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Probe => "probe",
            Self::Open => "open",
            Self::Plan => "plan",
            Self::Verify => "verify",
            Self::Extract => "extract",
            Self::Export => "export",
        })
    }
}

/// Cause category retained by the public facade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    Format(FormatErrorKind),
    Plan(arcty_extract::PlanErrorKind),
    Extract(ExtractError),
    Io(String),
}

/// Structured error with processing stage, entry ID, and known offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveError {
    pub stage: ErrorStage,
    pub entry: Option<EntryId>,
    pub offset: Option<u64>,
    pub kind: ErrorKind,
}

impl ArchiveError {
    pub(crate) fn from_format(stage: ErrorStage, error: FormatError) -> Self {
        Self {
            stage,
            entry: error.entry,
            offset: error.offset,
            kind: ErrorKind::Format(error.kind),
        }
    }

    pub(crate) fn from_plan(error: PlanError) -> Self {
        Self {
            stage: ErrorStage::Plan,
            entry: error.entry,
            offset: None,
            kind: ErrorKind::Plan(error.kind),
        }
    }

    pub(crate) fn from_extract(stage: ErrorStage, error: ExtractError) -> Self {
        let entry = match &error {
            ExtractError::Cancelled { entry }
            | ExtractError::Input { entry, .. }
            | ExtractError::Output { entry, .. } => *entry,
            ExtractError::Integrity { entry, .. }
            | ExtractError::UnsupportedMethod { entry, .. } => Some(*entry),
            ExtractError::Job(_) | ExtractError::ControlMismatch { .. } => None,
        };
        let offset = match &error {
            ExtractError::Input { offset, .. } => Some(*offset),
            _ => None,
        };
        Self {
            stage,
            entry,
            offset,
            kind: ErrorKind::Extract(error),
        }
    }

    pub(crate) fn io(stage: ErrorStage, message: String) -> Self {
        Self {
            stage,
            entry: None,
            offset: None,
            kind: ErrorKind::Io(message),
        }
    }
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed", self.stage)?;
        if let Some(entry) = self.entry {
            write!(f, " for entry {}", entry.0)?;
        }
        if let Some(offset) = self.offset {
            write!(f, " at offset {offset}")?;
        }
        write!(f, ": ")?;
        match &self.kind {
            ErrorKind::Format(error) => write!(f, "{error:?}"),
            ErrorKind::Plan(error) => write!(f, "{error:?}"),
            ErrorKind::Extract(error) => write!(f, "{error}"),
            ErrorKind::Io(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ArchiveError {}
