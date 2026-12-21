//! Archive format interpretation for Arcty.
//!
//! The first supported container is single-volume, unencrypted ZIP32. This
//! crate validates headers and checked byte ranges, exposes raw names and
//! encoding metadata, and never touches the file system or chooses output
//! paths.

pub mod error;
pub mod input;
pub mod range;
pub mod tar;
pub mod zip;

pub use error::{FormatError, FormatErrorKind};
pub use input::{ArchiveInput, BytesInput, InputError};
pub use range::ByteRange;
pub use tar::{TarArchive, TarEntry, TarError, TarLimits, TarResource};
pub use zip::{
    ArchiveEntry, ArchiveIndex, CompressionMethod, DescriptorKind, EntryId, EntryKind, IndexLimits,
    NameEncoding, UnicodePathIssue, UnicodePathState,
};
