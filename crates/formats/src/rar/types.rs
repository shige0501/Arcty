//! Public RAR metadata, error and policy types.

use std::fmt;

use crate::range::ByteRange;

use super::{
    DEFAULT_MAX_DATA_BYTES, DEFAULT_MAX_EXTRA_BYTES, DEFAULT_MAX_HEADER_BYTES,
    DEFAULT_MAX_METADATA_BYTES, HFL_SPLITAFTER, HFL_SPLITBEFORE, MHFL_LOCKED, MHFL_RECOVERY,
    MHFL_SOLID, MHFL_VOLUME, RAR4_SIGNATURE, RAR5_SIGNATURE,
};

/// Which RAR generation a signature or archive belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RarGeneration {
    Rar4,
    Rar5,
}

impl fmt::Display for RarGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rar4 => f.write_str("RAR4"),
            Self::Rar5 => f.write_str("RAR5"),
        }
    }
}

/// Classify a byte prefix that starts at offset zero.
///
/// This does not search for a self-extracting prefix; use
/// [`RarArchive::parse`] for full identification, including the SFX window.
pub fn detect_signature(bytes: &[u8]) -> Option<RarGeneration> {
    if bytes.starts_with(&RAR5_SIGNATURE) {
        Some(RarGeneration::Rar5)
    } else if bytes.starts_with(&RAR4_SIGNATURE) {
        Some(RarGeneration::Rar4)
    } else {
        None
    }
}

/// Session-local identifier of a file entry. IDs are dense, zero-based
/// positions in file-header order and do not include service headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RarEntryId(pub u32);

impl fmt::Display for RarEntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// RAR5 compression method as declared by the archive. The original method is
/// preserved even when it cannot be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RarMethod {
    /// Method 0: data is stored verbatim.
    Store,
    /// Methods 1 through 5: RAR5 compressed data, listed but not decodable.
    Compressed(u8),
    /// Methods 6 and 7 (and any non-zero value outside 1..=5): reserved.
    Reserved(u8),
}

impl RarMethod {
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Store,
            1..=5 => Self::Compressed(raw),
            other => Self::Reserved(other),
        }
    }

    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Store => 0,
            Self::Compressed(raw) | Self::Reserved(raw) => raw,
        }
    }
}

impl fmt::Display for RarMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store => f.write_str("store"),
            Self::Compressed(raw) => write!(f, "compressed-method-{raw}"),
            Self::Reserved(raw) => write!(f, "reserved-method-{raw}"),
        }
    }
}

/// Decoded RAR5 "compression information" vint.
///
/// Bit layout (from the RAR 5.0 technical note):
/// bits 0..=5 algorithm version, bit 6 solid flag, bits 7..=9 method,
/// bits 10..=14 dictionary-size exponent, and for version 1 bits 15..=19
/// fractional dictionary size plus bit 20 ("version 1 dictionary flags with
/// version 0 algorithm"). The latter bits are folded into
/// [`Self::dictionary_size`]; [`Self::raw`] always keeps the original value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RarCompressionInfo {
    /// Original vint value.
    pub raw: u64,
    /// Compression algorithm version from bits 0..=5.
    pub algorithm_version: u8,
    /// Whether this file continues the dictionary of the preceding file.
    pub solid: bool,
    /// Original compression method from bits 7..=9.
    pub method: RarMethod,
    /// Minimum dictionary size in bytes implied by the dictionary bits.
    pub dictionary_size: u64,
}

impl RarCompressionInfo {
    pub(super) fn from_raw(raw: u64) -> Self {
        let algorithm_version = (raw & 0x3f) as u8;
        let solid = raw & 0x40 != 0;
        let method = RarMethod::from_raw(((raw >> 7) & 0x7) as u8);
        let dictionary_bits = ((raw >> 10) & 0x1f) as u32;
        let base = (128u64 * 1024) << dictionary_bits;
        let dictionary_size = if algorithm_version == 1 {
            let extra = (raw >> 15) & 0x1f;
            base + base * extra / 32
        } else {
            base
        };
        Self {
            raw,
            algorithm_version,
            solid,
            method,
            dictionary_size,
        }
    }
}

/// Host operating system recorded in a file or service header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarHostOs {
    Windows,
    Unix,
    Other(u64),
}

impl RarHostOs {
    pub(super) const fn from_raw(raw: u64) -> Self {
        match raw {
            0 => Self::Windows,
            1 => Self::Unix,
            other => Self::Other(other),
        }
    }
}

/// Classification of a file or service header. Only [`Self::File`] can be
/// extracted as a regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarEntryKind {
    File,
    Directory,
    Symlink,
    HardLink,
    /// Junctions, file copies, device-like entries, and unknown redirections.
    Special,
    /// A type-3 service header (comment, quick-open data, recovery record...).
    Service,
}

impl fmt::Display for RarEntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File => f.write_str("regular file"),
            Self::Directory => f.write_str("directory"),
            Self::Symlink => f.write_str("symbolic link"),
            Self::HardLink => f.write_str("hard link"),
            Self::Special => f.write_str("special entry"),
            Self::Service => f.write_str("service record"),
        }
    }
}

/// Redirection type from extra-area record 0x05.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarRedirectionType {
    UnixSymlink,
    WindowsSymlink,
    WindowsJunction,
    HardLink,
    FileCopy,
    Unknown(u64),
}

impl RarRedirectionType {
    pub(super) const fn from_raw(raw: u64) -> Self {
        match raw {
            1 => Self::UnixSymlink,
            2 => Self::WindowsSymlink,
            3 => Self::WindowsJunction,
            4 => Self::HardLink,
            5 => Self::FileCopy,
            other => Self::Unknown(other),
        }
    }

    /// Entry classification implied by this redirection.
    pub const fn entry_kind(self) -> RarEntryKind {
        match self {
            Self::UnixSymlink | Self::WindowsSymlink => RarEntryKind::Symlink,
            Self::HardLink => RarEntryKind::HardLink,
            Self::WindowsJunction | Self::FileCopy | Self::Unknown(_) => RarEntryKind::Special,
        }
    }
}

/// Parsed file-system redirection record. The target is metadata only and is
/// never resolved or created by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RarRedirection {
    pub kind: RarRedirectionType,
    /// Raw flags vint; bit 0 means the link target is a directory.
    pub flags: u64,
    pub target_is_directory: bool,
    /// UTF-8 link target as stored in the archive.
    pub target: String,
}

/// Parsed file encryption record (extra-area type 0x01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RarEncryption {
    pub version: u64,
    /// Bit 0: password check data present; bit 1: tweaked checksums.
    pub flags: u64,
    /// Binary logarithm of the PBKDF2 iteration count.
    pub kdf_count: u8,
    pub salt: [u8; 16],
    pub iv: [u8; 16],
}

/// Parsed metadata for one RAR5 file or service header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RarEntry {
    /// File-entry position; for service headers this is the position in
    /// [`RarArchive::services`].
    pub id: RarEntryId,
    pub kind: RarEntryKind,
    /// Name bytes exactly as stored; RAR5 names are validated UTF-8.
    pub raw_name: Vec<u8>,
    /// The validated UTF-8 name.
    pub name: String,
    /// Original compression method.
    pub method: RarMethod,
    /// Decoded compression information, including solid and dictionary bits.
    pub compression: RarCompressionInfo,
    /// File-specific flags (FHFL_*); zero for a directory/time-less file if
    /// the archive omitted them.
    pub flags: u64,
    /// Common header flags (HFL_*): extra area, data area, split flags, etc.
    pub header_flags: u64,
    /// Offset of the header CRC32 field in the archive.
    pub header_offset: u64,
    /// Data area range, present only when the header's data-area flag is set.
    /// For Store entries this is the unpacked byte range; for compressed,
    /// encrypted, or split entries it is the packed data as stored.
    pub data_range: Option<ByteRange>,
    /// Size of the data area in bytes (0 when there is no data area).
    pub data_size: u64,
    /// Unpacked size, or `None` when FHFL_UNPUNKNOWN (0x0008) is set.
    pub size: Option<u64>,
    /// CRC32 of the unpacked data when present in the header. For encrypted
    /// entries with tweaked checksums this value is not a plain data CRC.
    pub crc32: Option<u32>,
    /// Host-specific attributes vint (Unix mode bits or Windows attributes).
    pub attributes: u64,
    pub host_os: RarHostOs,
    /// Unix mtime in seconds from the file header, when present.
    pub mtime_unix: Option<u32>,
    /// True when a file encryption extra record is present.
    pub encrypted: bool,
    pub encryption: Option<RarEncryption>,
    /// BLAKE2sp digest from a file hash record, when present.
    pub blake2sp: Option<[u8; 32]>,
    /// File version number from a file version record, when present.
    pub file_version: Option<u64>,
    /// File-system redirection, when present. Links are never extracted.
    pub redirection: Option<RarRedirection>,
}

impl RarEntry {
    /// True when this entry carries a file encryption record.
    pub const fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// True when this entry's data continues from or into another volume.
    pub const fn is_split(&self) -> bool {
        self.header_flags & (HFL_SPLITBEFORE | HFL_SPLITAFTER) != 0
    }

    /// True when the compression information marks this file as solid.
    pub const fn is_solid(&self) -> bool {
        self.compression.solid
    }
}

/// Main archive header fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RarMainHeader {
    /// Archive flags vint (MHFL_*).
    pub flags: u64,
    /// Common header flags (HFL_*).
    pub header_flags: u64,
    /// Volume number when the archive flags contain MHFL_VOLNUMBER.
    pub volume_number: Option<u64>,
}

impl RarMainHeader {
    pub const fn is_volume(&self) -> bool {
        self.flags & MHFL_VOLUME != 0
    }

    pub const fn is_solid(&self) -> bool {
        self.flags & MHFL_SOLID != 0
    }

    pub const fn has_recovery_record(&self) -> bool {
        self.flags & MHFL_RECOVERY != 0
    }

    pub const fn is_locked(&self) -> bool {
        self.flags & MHFL_LOCKED != 0
    }
}

/// Resource limits applied while parsing and extracting RAR5 archives.
///
/// All limits are checked before the corresponding allocation. Declared sizes
/// are rejected early, and the actual data length is checked again before a
/// Store buffer is allocated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RarLimits {
    /// Maximum number of file and service entries combined.
    pub max_entries: usize,
    /// Maximum size of one header body (type field through extra area). The
    /// format itself caps the header-size vint at three bytes.
    pub max_header_bytes: usize,
    /// Maximum total bytes consumed by headers (CRC, size vint, and body).
    pub max_metadata_bytes: u64,
    /// Maximum entry-name length in bytes.
    pub max_name_bytes: usize,
    /// Maximum extra-area size of one header in bytes.
    pub max_extra_bytes: usize,
    /// Maximum bytes allocated and returned for one Store extraction.
    pub max_data_bytes: u64,
}

impl Default for RarLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_metadata_bytes: DEFAULT_MAX_METADATA_BYTES,
            max_name_bytes: 4096,
            max_extra_bytes: DEFAULT_MAX_EXTRA_BYTES,
            max_data_bytes: DEFAULT_MAX_DATA_BYTES,
        }
    }
}

/// Why a variable-length integer could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarVintIssue {
    /// The input or record ended while the continuation bit was set.
    Truncated,
    /// More than ten bytes were used for one integer.
    TooLong,
    /// A ten-byte integer does not fit in `u64`.
    Overflow,
}

impl fmt::Display for RarVintIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated variable-length integer"),
            Self::TooLong => f.write_str("variable-length integer is longer than 10 bytes"),
            Self::Overflow => f.write_str("variable-length integer overflows 64 bits"),
        }
    }
}

/// Recognized archive or entry variants that this staged implementation
/// deliberately does not support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarUnsupported {
    /// A RAR4 or RAR5 signature was found after a non-empty SFX prefix.
    SfxPrefix {
        offset: u64,
        generation: RarGeneration,
    },
    /// RAR 4.x archive: signature identification only.
    Rar4,
    /// The archive begins with an encryption header; headers are encrypted.
    EncryptedHeaders,
    /// The entry has a file encryption extra record.
    EncryptedEntry,
    /// The archive or entry is marked solid.
    Solid,
    /// The archive is a multi-volume set or the entry is split across volumes.
    MultiVolume,
    /// Compression method other than Store (0) was requested for extraction.
    CompressionMethod { method: u8 },
    /// The unpacked size is marked unknown, so Store extraction is refused.
    UnknownUnpackedSize,
    /// An unknown header type without the skip-if-unknown header flag.
    UnknownHeaderType(u64),
    /// Common header flags outside the documented HFL_* bits.
    UnknownHeaderFlags(u64),
    /// File flags outside the documented FHFL_* bits.
    UnknownFileFlags(u64),
}

impl fmt::Display for RarUnsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SfxPrefix { offset, generation } => write!(
                f,
                "self-extracting {generation} archive with a {offset}-byte SFX prefix is not supported"
            ),
            Self::Rar4 => f.write_str(
                "RAR 4.x archives are recognized but not supported (identification only)",
            ),
            Self::EncryptedHeaders => f.write_str(
                "RAR5 archive has encrypted headers; listing and extraction are not supported",
            ),
            Self::EncryptedEntry => {
                f.write_str("RAR5 entry is encrypted; decryption is not supported")
            }
            Self::Solid => f.write_str("solid RAR archive extraction is not supported"),
            Self::MultiVolume => {
                f.write_str("multi-volume RAR archives and split entries are not supported")
            }
            Self::CompressionMethod { method } => write!(
                f,
                "RAR compression method {method} is not supported; only Store (method 0) can be decoded"
            ),
            Self::UnknownUnpackedSize => {
                f.write_str("RAR entry has an unknown unpacked size; extraction is not supported")
            }
            Self::UnknownHeaderType(header_type) => write!(
                f,
                "RAR header type {header_type} is not supported and is not marked safe to skip"
            ),
            Self::UnknownHeaderFlags(flags) => {
                write!(f, "RAR common header flags {flags:#x} are not supported")
            }
            Self::UnknownFileFlags(flags) => {
                write!(f, "RAR file flags {flags:#x} are not supported")
            }
        }
    }
}

/// Failure while parsing or extracting a RAR archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RarError {
    /// No RAR4 or RAR5 signature was found at offset zero or in the SFX
    /// search window.
    NotRar,
    /// The archive was recognized but uses an unsupported variant.
    Unsupported(RarUnsupported),
    /// A header or extra record is structurally invalid.
    InvalidHeader {
        offset: u64,
        entry: Option<RarEntryId>,
        reason: &'static str,
    },
    /// A vint field could not be decoded.
    MalformedVint {
        offset: u64,
        entry: Option<RarEntryId>,
        reason: RarVintIssue,
    },
    /// Stored header CRC32 differs from the CRC32 of the size field and body.
    HeaderCrcMismatch {
        offset: u64,
        expected: u32,
        actual: u32,
    },
    /// A configured resource limit was exceeded before allocation.
    LimitExceeded {
        resource: &'static str,
        limit: u64,
        offset: u64,
    },
    /// The input ended before a declared header or data area.
    UnexpectedEof { offset: u64, needed: u64 },
    /// The input adapter failed.
    Input { offset: u64, message: String },
    /// Extracted Store bytes do not match the header's data CRC32.
    DataCrcMismatch {
        id: RarEntryId,
        expected: u32,
        actual: u32,
    },
    /// Store data length differs from the declared unpacked size.
    SizeMismatch {
        id: RarEntryId,
        declared: u64,
        actual: u64,
    },
    /// The entry declares nonzero data but has no data area.
    MissingData { id: RarEntryId },
    /// The entry is not a regular file and is never materialized.
    NotExtractable { id: RarEntryId, kind: RarEntryKind },
    /// The requested entry ID does not exist.
    UnknownEntry(RarEntryId),
}

impl fmt::Display for RarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRar => f.write_str(
                "not a RAR archive: no RAR4 or RAR5 signature in the SFX search window",
            ),
            Self::Unsupported(unsupported) => unsupported.fmt(f),
            Self::InvalidHeader {
                offset,
                entry,
                reason,
            } => {
                if let Some(entry) = entry {
                    write!(f, "entry {}: ", entry.0)?;
                }
                write!(f, "invalid RAR header at offset {offset}: {reason}")
            }
            Self::MalformedVint {
                offset,
                entry,
                reason,
            } => {
                if let Some(entry) = entry {
                    write!(f, "entry {}: ", entry.0)?;
                }
                write!(
                    f,
                    "malformed RAR variable-length integer at offset {offset}: {reason}"
                )
            }
            Self::HeaderCrcMismatch {
                offset,
                expected,
                actual,
            } => write!(
                f,
                "RAR header CRC32 mismatch at offset {offset}: stored {expected:#010x}, computed {actual:#010x}"
            ),
            Self::LimitExceeded {
                resource,
                limit,
                offset,
            } => write!(
                f,
                "RAR {resource} limit exceeded (limit {limit}) at offset {offset}"
            ),
            Self::UnexpectedEof { offset, needed } => write!(
                f,
                "unexpected end of RAR input at offset {offset}: {needed} bytes required"
            ),
            Self::Input { offset, message } => {
                write!(f, "RAR input read failed at offset {offset}: {message}")
            }
            Self::DataCrcMismatch {
                id,
                expected,
                actual,
            } => write!(
                f,
                "entry {}: RAR data CRC32 mismatch: header {expected:#010x}, decoded {actual:#010x}",
                id.0
            ),
            Self::SizeMismatch {
                id,
                declared,
                actual,
            } => write!(
                f,
                "entry {}: stored RAR data length {actual} does not match declared unpacked size {declared}",
                id.0
            ),
            Self::MissingData { id } => write!(
                f,
                "entry {}: RAR entry declares data but has no data area",
                id.0
            ),
            Self::NotExtractable { id, kind } => write!(
                f,
                "entry {}: RAR {kind} cannot be extracted as a regular file",
                id.0
            ),
            Self::UnknownEntry(id) => write!(f, "RAR entry {} does not exist", id.0),
        }
    }
}

impl std::error::Error for RarError {}
