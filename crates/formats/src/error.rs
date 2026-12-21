use std::fmt;

use crate::zip::EntryId;

/// A structural, resource-limit, or input failure while interpreting an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatError {
    pub kind: FormatErrorKind,
    pub offset: Option<u64>,
    pub entry: Option<EntryId>,
}

impl FormatError {
    pub(crate) fn new(kind: FormatErrorKind, offset: Option<u64>, entry: Option<EntryId>) -> Self {
        Self {
            kind,
            offset,
            entry,
        }
    }

    pub(crate) fn invalid(reason: &'static str, offset: Option<u64>) -> Self {
        Self::new(FormatErrorKind::InvalidHeader(reason), offset, None)
    }

    pub(crate) fn invalid_entry(reason: &'static str, offset: Option<u64>, entry: EntryId) -> Self {
        Self::new(FormatErrorKind::InvalidHeader(reason), offset, Some(entry))
    }
}

/// Cause categories exposed to the public facade and CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatErrorKind {
    InvalidHeader(&'static str),
    InvalidData(String),
    UnsupportedZip64,
    MultiDiskUnsupported,
    LimitExceeded { resource: &'static str, limit: u64 },
    Io { offset: u64, message: String },
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(entry) = self.entry {
            write!(f, "entry {}: ", entry.0)?;
        }
        match &self.kind {
            FormatErrorKind::InvalidHeader(reason) => {
                write!(f, "invalid archive header: {reason}")?
            }
            FormatErrorKind::InvalidData(reason) => write!(f, "invalid archive data: {reason}")?,
            FormatErrorKind::UnsupportedZip64 => f.write_str("ZIP64 is not supported")?,
            FormatErrorKind::MultiDiskUnsupported => {
                f.write_str("multi-disk or split archives are not supported")?
            }
            FormatErrorKind::LimitExceeded { resource, limit } => {
                write!(f, "index limit exceeded for {resource} (limit {limit})")?
            }
            FormatErrorKind::Io { offset, message } => {
                write!(f, "input read failed at offset {offset}: {message}")?
            }
        }
        if let Some(offset) = self.offset {
            write!(f, " at offset {offset}")?;
        }
        Ok(())
    }
}

impl std::error::Error for FormatError {}
