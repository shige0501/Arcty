//! Archive format interpretation for Arcty.
//!
//! Supported containers include ZIP32/JAR/APK, TAR, LHA/LZH header levels 0–2,
//! single-volume 7z (Copy/LZMA/LZMA2), and RAR5 plaintext headers with Store
//! extraction. Unsupported methods, encryption, filters and split archives are
//! reported explicitly rather than decoded. This crate validates headers and
//! checked byte ranges, exposes raw names and encoding metadata, and never
//! touches the file system or chooses output paths.

pub mod ar;
pub mod cpio;
pub mod error;
pub mod input;
pub mod lha;
pub mod model;
pub mod range;
pub mod rar;
pub mod sevenz;
pub mod tar;
pub mod zip;

pub use ar::{ArArchive, ArEntry, ArLimits};
pub use cpio::{CpioArchive, CpioEntry, CpioFormat, CpioLimits};
pub use error::{FormatError, FormatErrorKind};
pub use input::{ArchiveInput, BytesInput, InputError};
pub use lha::{
    LhaArchive, LhaDecodeError, LhaEntry, LhaError, LhaErrorKind, LhaExtraHeader, LhaLimits,
    LhaMethod, LhaTimestamp,
};
pub use model::{
    ArchiveEntry, ArchiveIndex, CompressionMethod, DescriptorKind, EntryId, EntryKind, IndexLimits,
    NameEncoding, UnicodePathIssue, UnicodePathState,
};
pub use range::ByteRange;
pub use rar::{
    detect_signature, RarArchive, RarCompressionInfo, RarEncryption, RarEntry, RarEntryId,
    RarEntryKind, RarError, RarGeneration, RarHostOs, RarLimits, RarMainHeader, RarMethod,
    RarRedirection, RarRedirectionType, RarUnsupported, RarVintIssue, RAR4_SIGNATURE,
    RAR5_SIGNATURE, RAR_SFX_MAX_PREFIX,
};
pub use sevenz::{SevenZArchive, SevenZEntry, SevenZEntryKind, SevenZLimits, SevenZMethod};
pub use tar::{TarArchive, TarEntry, TarError, TarLimits, TarResource};
