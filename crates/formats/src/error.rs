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
    LimitExceeded {
        resource: &'static str,
        limit: u64,
    },
    Io {
        offset: u64,
        message: String,
    },
    /// A container identifies an unsupported compression or filter method.
    /// The payload is the format's raw method identifier bytes.
    UnsupportedMethod(Vec<u8>),
    /// The archive, its headers, or one of its entries is encrypted.
    Encrypted,
    /// A recognized feature is outside the supported subset of this format.
    UnsupportedFeature(&'static str),
    /// The archive is split across volumes, or it is truncated so referenced
    /// data lies outside the supplied input.
    MissingVolume,
    /// A header, packed stream, folder, or entry CRC-32 did not match.
    ChecksumMismatch {
        expected: u32,
        actual: u32,
    },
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
            FormatErrorKind::UnsupportedMethod(id) => {
                write!(f, "unsupported method ")?;
                for byte in id {
                    write!(f, "{byte:02x}")?;
                }
            }
            FormatErrorKind::Encrypted => {
                f.write_str("encrypted archive content is not supported")?
            }
            FormatErrorKind::UnsupportedFeature(feature) => {
                write!(f, "unsupported archive feature: {feature}")?
            }
            FormatErrorKind::MissingVolume => f.write_str(
                "archive data lies outside this input: multi-volume archives are not supported and the file may be truncated",
            )?,
            FormatErrorKind::ChecksumMismatch { expected, actual } => write!(
                f,
                "CRC-32 mismatch: expected {expected:08x}, computed {actual:08x}"
            )?,
        }
        if let Some(offset) = self.offset {
            write!(f, " at offset {offset}")?;
        }
        Ok(())
    }
}

impl std::error::Error for FormatError {}
