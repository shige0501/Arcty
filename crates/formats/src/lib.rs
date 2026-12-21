//! Archive format interpretation for Arcty.
//!
//! ZIP32 (Store and raw DEFLATE) is the first supported container. RAR
//! support is staged: RAR4/RAR5 identification, RAR5 plaintext header listing
//! (including service headers and extra records), and Store extraction.
//! Compressed RAR5 methods, encrypted/solid/multi-volume archives, and links
//! are reported explicitly rather than decoded. This crate validates headers
//! and checked byte ranges, exposes raw names and encoding metadata, and never
//! touches the file system or chooses output paths.

pub mod error;
pub mod input;
pub mod range;
pub mod rar;
pub mod sevenz;
pub mod tar;
pub mod zip;

pub use error::{FormatError, FormatErrorKind};
pub use input::{ArchiveInput, BytesInput, InputError};
pub use range::ByteRange;
pub use rar::{
    detect_signature, RarArchive, RarCompressionInfo, RarEncryption, RarEntry, RarEntryId,
    RarEntryKind, RarError, RarGeneration, RarHostOs, RarLimits, RarMainHeader, RarMethod,
    RarRedirection, RarRedirectionType, RarUnsupported, RarVintIssue, RAR4_SIGNATURE,
    RAR5_SIGNATURE, RAR_SFX_MAX_PREFIX,
};
pub use sevenz::{SevenZArchive, SevenZEntry, SevenZEntryKind, SevenZLimits, SevenZMethod};
pub use tar::{TarArchive, TarEntry, TarError, TarLimits, TarResource};
pub use zip::{
    ArchiveEntry, ArchiveIndex, CompressionMethod, DescriptorKind, EntryId, EntryKind, IndexLimits,
    NameEncoding, UnicodePathIssue, UnicodePathState,
};
