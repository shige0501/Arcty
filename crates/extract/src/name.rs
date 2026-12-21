//! Archive-name interpretation policy.
//!
//! The archive layer supplies raw bytes and encoding hints. This module decides
//! whether a name can be resolved without guessing and never silently saves a
//! replacement character.

use std::fmt;

use arcty_formats::{ArchiveEntry, UnicodePathIssue, UnicodePathState};

/// Explicit opt-in for legacy archive names without a UTF-8 flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyNameEncoding {
    /// Windows-31J-compatible Shift_JIS decoding as provided by `encoding_rs`.
    Windows31J,
}

/// Failure to obtain one unambiguous Unicode name from archive metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameResolutionError {
    AmbiguousEncoding,
    InvalidUtf8,
    DecodeFailed,
    InvalidUnicodePath(UnicodePathIssue),
    ContradictoryUnicodePath,
}

impl fmt::Display for NameResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AmbiguousEncoding => f.write_str(
                "non-ASCII name has no encoding flag; choose a legacy encoding explicitly",
            ),
            Self::InvalidUtf8 => f.write_str("entry name flagged as UTF-8 is not valid UTF-8"),
            Self::DecodeFailed => {
                f.write_str("legacy name could not be decoded without replacement characters")
            }
            Self::InvalidUnicodePath(issue) => {
                write!(f, "invalid Unicode Path extra field: {issue:?}")
            }
            Self::ContradictoryUnicodePath => {
                f.write_str("UTF-8 name and Unicode Path extra field disagree")
            }
        }
    }
}

impl std::error::Error for NameResolutionError {}

/// Resolve one archive entry's raw name using only explicit metadata/policy.
pub fn resolve_entry_name(
    entry: &ArchiveEntry,
    legacy: Option<LegacyNameEncoding>,
) -> Result<String, NameResolutionError> {
    match &entry.unicode_path {
        UnicodePathState::Invalid(issue) => Err(NameResolutionError::InvalidUnicodePath(*issue)),
        UnicodePathState::Valid(bytes) => {
            let unicode = std::str::from_utf8(bytes).map_err(|_| {
                NameResolutionError::InvalidUnicodePath(UnicodePathIssue::InvalidUtf8)
            })?;
            if entry.flags & 0x0800 != 0 {
                let raw = std::str::from_utf8(&entry.raw_name)
                    .map_err(|_| NameResolutionError::InvalidUtf8)?;
                if raw != unicode {
                    return Err(NameResolutionError::ContradictoryUnicodePath);
                }
            } else if let Ok(raw) = std::str::from_utf8(&entry.raw_name) {
                // An ASCII/UTF-8 raw name is already unambiguous. A Unicode
                // Path that renames it (for example "invoice.txt" to
                // "invoice.txt.exe") would make listing and saving disagree.
                // Only legacy raw bytes that are not UTF-8 may be translated.
                if raw != unicode {
                    return Err(NameResolutionError::ContradictoryUnicodePath);
                }
            }
            Ok(unicode.to_owned())
        }
        UnicodePathState::Absent => {
            if entry.flags & 0x0800 != 0 {
                return std::str::from_utf8(&entry.raw_name)
                    .map(str::to_owned)
                    .map_err(|_| NameResolutionError::InvalidUtf8);
            }
            if entry.raw_name.is_ascii() {
                return String::from_utf8(entry.raw_name.clone())
                    .map_err(|_| NameResolutionError::InvalidUtf8);
            }
            match legacy {
                None => Err(NameResolutionError::AmbiguousEncoding),
                Some(LegacyNameEncoding::Windows31J) => {
                    let (decoded, _, had_errors) = encoding_rs::SHIFT_JIS.decode(&entry.raw_name);
                    if had_errors || decoded.contains('\u{FFFD}') {
                        Err(NameResolutionError::DecodeFailed)
                    } else {
                        Ok(decoded.into_owned())
                    }
                }
            }
        }
    }
}
