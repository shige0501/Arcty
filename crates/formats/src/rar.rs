//! RAR archive interpretation.
//!
//! # Scope
//!
//! This module is a std-only, safe reader for the *plaintext header* layer of
//! RAR 5.0 (and the RAR 7.0 version-1 compression information format). It
//! supports:
//!
//! * RAR4 and RAR5 signature identification.
//! * RAR5 block parsing with header CRC32 validation, vint decoding, main
//!   archive headers, file headers, service headers, extra-area record bounds,
//!   and the end-of-archive marker.
//! * Listing entries whose compression method is anything from 0 to 7. The
//!   original method is preserved. Only method 0 (Store) can be decoded;
//!   methods 1..5 (and reserved methods) remain listed and fail extraction
//!   with [`RarUnsupported::CompressionMethod`].
//! * Extracting Store data with an unpacked-size check and, when the header
//!   carries one, a CRC32 check of the unpacked bytes.
//!
//! The following are recognized and rejected with explicit errors rather than
//! being misread as supported archives:
//!
//! * RAR 4.x archives: identification only ([`RarUnsupported::Rar4`]).
//! * Self-extracting archives: a RAR signature found after a non-empty prefix
//!   is reported as [`RarUnsupported::SfxPrefix`]. The signature is searched
//!   for only in the first [`RAR_SFX_MAX_PREFIX`] bytes, as allowed by the
//!   RAR 5 technical note. SFX modules are never executed or parsed.
//! * Archives with encrypted headers: parsing stops at the encryption header
//!   with [`RarUnsupported::EncryptedHeaders`]; names cannot be listed.
//! * Encrypted entries: listed with `encrypted = true` and the encryption
//!   metadata, but extraction fails with [`RarUnsupported::EncryptedEntry`].
//! * Solid archives: listed, but every extraction fails with
//!   [`RarUnsupported::Solid`], including Store entries in an archive whose
//!   main header marks it solid.
//! * Multi-volume archives and split entries: headers can be listed, but
//!   extraction fails with [`RarUnsupported::MultiVolume`].
//! * Symlinks, hard links, junctions, file copies, and other special entries:
//!   classified from the file-system redirection extra record and refused by
//!   extraction with [`RarError::NotExtractable`].
//!
//! RAR5 names are validated as non-empty UTF-8 without NUL bytes and exposed
//! as raw bytes plus a `String`. Path safety (absolute paths, `..`, drive
//! letters, Windows reserved names, collisions) is deliberately left to the
//! extraction layer, matching the ZIP reader in this crate. Entry attributes
//! and link targets are metadata only and are never applied here.
//!
//! # Sources
//!
//! The layout and field semantics follow RARLAB's public "RAR 5.0 archive
//! format" technical note (<https://www.rarlab.com/technote.htm>), retrieved
//! 2026-12-21. No UnRAR or other third-party source code is included or
//! ported; this is an independent implementation of the documented structure.
//! The fixtures under `tests/corpus/rar` were produced with RARLAB's `rar`
//! 7.12 / 6.24 and checked with `unrar`, 7-Zip 25.01, and `bsdtar`; those
//! external tools are used only to create and verify fixtures, never at
//! runtime.

use std::fmt;

use arcty_codecs::crc32::{crc32, Crc32};

use crate::input::ArchiveInput;
use crate::range::ByteRange;

/// The seven-byte RAR 4.x signature.
pub const RAR4_SIGNATURE: [u8; 7] = *b"Rar!\x1a\x07\x00";
/// The eight-byte RAR 5.0 signature.
pub const RAR5_SIGNATURE: [u8; 8] = *b"Rar!\x1a\x07\x01\x00";
/// Maximum prefix before a RAR signature that the RAR 5 technical note
/// attributes to an SFX module (1 MiB).
pub const RAR_SFX_MAX_PREFIX: u64 = 1024 * 1024;

const HEADER_CRC_SIZE: u64 = 4;
const MAX_HEADER_SIZE_VINT_BYTES: usize = 3;
const MAX_VINT_BYTES: usize = 10;

const HEADER_MAIN: u64 = 1;
const HEADER_FILE: u64 = 2;
const HEADER_SERVICE: u64 = 3;
const HEADER_ENCRYPTION: u64 = 4;
const HEADER_END: u64 = 5;

const HFL_EXTRA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;
const HFL_SKIPIFUNKNOWN: u64 = 0x0004;
const HFL_SPLITBEFORE: u64 = 0x0008;
const HFL_SPLITAFTER: u64 = 0x0010;
const KNOWN_HEADER_FLAGS: u64 = 0x007f;

const MHFL_VOLUME: u64 = 0x0001;
const MHFL_VOLNUMBER: u64 = 0x0002;
const MHFL_SOLID: u64 = 0x0004;
const MHFL_RECOVERY: u64 = 0x0008;
const MHFL_LOCKED: u64 = 0x0010;

const FHFL_DIRECTORY: u64 = 0x0001;
const FHFL_MTIME: u64 = 0x0002;
const FHFL_CRC32: u64 = 0x0004;
const FHFL_UNPUNKNOWN: u64 = 0x0008;
const KNOWN_FILE_FLAGS: u64 = 0x000f;

const EXTRA_FILE_ENCRYPTION: u64 = 0x01;
const EXTRA_FILE_HASH: u64 = 0x02;
const EXTRA_FILE_TIME: u64 = 0x03;
const EXTRA_FILE_VERSION: u64 = 0x04;
const EXTRA_REDIRECTION: u64 = 0x05;
const EXTRA_UNIX_OWNER: u64 = 0x06;
const EXTRA_SERVICE_DATA: u64 = 0x07;

const DEFAULT_MAX_HEADER_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_MAX_EXTRA_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_DATA_BYTES: u64 = 512 * 1024 * 1024;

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
    fn from_raw(raw: u64) -> Self {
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
    const fn from_raw(raw: u64) -> Self {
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
    const fn from_raw(raw: u64) -> Self {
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

/// Parsed RAR5 archive index. Holds a reference to the input so Store data can
/// be read lazily without buffering the whole archive.
pub struct RarArchive<'a> {
    input: &'a dyn ArchiveInput,
    main_header: RarMainHeader,
    entries: Vec<RarEntry>,
    services: Vec<RarEntry>,
    solid: bool,
    multivolume: bool,
    end_offset: u64,
    trailing_bytes: u64,
}

impl fmt::Debug for RarArchive<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RarArchive")
            .field("main_header", &self.main_header)
            .field("entries", &self.entries)
            .field("services", &self.services)
            .field("solid", &self.solid)
            .field("multivolume", &self.multivolume)
            .field("end_offset", &self.end_offset)
            .field("trailing_bytes", &self.trailing_bytes)
            .finish_non_exhaustive()
    }
}

impl<'a> RarArchive<'a> {
    /// Parse and validate RAR5 headers from a repeatable input adapter.
    ///
    /// Header CRC32 values, bounds, UTF-8 names, extra records, and data-area
    /// ranges are validated for the whole archive before this returns. Data
    /// CRC32 values are checked only by [`Self::extract`].
    pub fn parse(input: &'a dyn ArchiveInput, limits: &RarLimits) -> Result<Self, RarError> {
        let file_len = input.len();
        let signature_offset = locate_rar5_start(input, file_len)?;
        let mut cursor = signature_offset
            .checked_add(RAR5_SIGNATURE.len() as u64)
            .ok_or_else(|| invalid(0, None, "signature offset overflows"))?;
        let mut metadata_used = 0u64;
        let mut entries: Vec<RarEntry> = Vec::new();
        let mut services: Vec<RarEntry> = Vec::new();
        let mut main_header: Option<RarMainHeader> = None;
        let mut multivolume = false;
        let mut solid = false;
        let end_offset = loop {
            if cursor >= file_len {
                if main_header.is_none() {
                    return Err(invalid(cursor, None, "main archive header is missing"));
                }
                return Err(RarError::UnexpectedEof {
                    offset: cursor,
                    needed: HEADER_CRC_SIZE,
                });
            }
            let header_offset = cursor;
            let raw = read_raw_header(input, file_len, header_offset, limits, &mut metadata_used)?;
            let data_offset = raw
                .body_offset
                .checked_add(raw.body.len() as u64)
                .ok_or_else(|| invalid(header_offset, None, "header range overflows"))?;

            let mut reader = HeaderReader::new(&raw.body, raw.body_offset, None);
            let header_type = reader.read_vint()?;
            reader.entry = match header_type {
                HEADER_FILE => Some(tentative_entry_id(entries.len(), header_offset)?),
                HEADER_SERVICE => Some(tentative_entry_id(services.len(), header_offset)?),
                _ => None,
            };
            let header_flags = reader.read_vint()?;
            if header_flags & !KNOWN_HEADER_FLAGS != 0 {
                return Err(RarError::Unsupported(RarUnsupported::UnknownHeaderFlags(
                    header_flags,
                )));
            }
            let extra_size = if header_flags & HFL_EXTRA != 0 {
                Some(reader.read_vint()?)
            } else {
                None
            };
            let data_size = if header_flags & HFL_DATA != 0 {
                Some(reader.read_vint()?)
            } else {
                None
            };

            let extra_start = match extra_size {
                Some(extra_size) => {
                    if extra_size > limits.max_extra_bytes as u64 {
                        return Err(RarError::LimitExceeded {
                            resource: "extra",
                            limit: limits.max_extra_bytes as u64,
                            offset: header_offset,
                        });
                    }
                    let extra_len = usize::try_from(extra_size).map_err(|_| {
                        invalid(header_offset, reader.entry, "extra area size overflows")
                    })?;
                    let start = raw.body.len().checked_sub(extra_len).ok_or_else(|| {
                        invalid(
                            header_offset,
                            reader.entry,
                            "extra area exceeds the header body",
                        )
                    })?;
                    Some(start)
                }
                None => None,
            };
            let fields_end = extra_start.unwrap_or(raw.body.len());
            let extra_base_offset = extra_start.map(|start| raw.body_offset + start as u64);

            let data_range = match data_size {
                Some(size) => {
                    let end = data_offset.checked_add(size).ok_or_else(|| {
                        invalid(header_offset, reader.entry, "data area range overflows")
                    })?;
                    if end > file_len {
                        return Err(RarError::UnexpectedEof {
                            offset: data_offset,
                            needed: size,
                        });
                    }
                    Some(ByteRange::new(data_offset, size).ok_or_else(|| {
                        invalid(header_offset, reader.entry, "data area range overflows")
                    })?)
                }
                None => None,
            };
            let data_end = data_range.map_or(data_offset, |range| range.end());

            match header_type {
                HEADER_MAIN => {
                    if main_header.is_some() {
                        return Err(invalid(
                            header_offset,
                            None,
                            "duplicate main archive header",
                        ));
                    }
                    let flags = reader.read_vint()?;
                    let volume_number = if flags & MHFL_VOLNUMBER != 0 {
                        Some(reader.read_vint()?)
                    } else {
                        None
                    };
                    reader.expect_fields_end(
                        fields_end,
                        header_offset,
                        "main header fields do not match the declared sizes",
                    )?;
                    if let (Some(start), Some(base)) = (extra_start, extra_base_offset) {
                        validate_generic_extra(&raw.body[start..], base, None)?;
                    }
                    if flags & MHFL_VOLUME != 0 || flags & MHFL_VOLNUMBER != 0 {
                        multivolume = true;
                    }
                    if flags & MHFL_SOLID != 0 {
                        solid = true;
                    }
                    main_header = Some(RarMainHeader {
                        flags,
                        header_flags,
                        volume_number,
                    });
                }
                HEADER_FILE | HEADER_SERVICE => {
                    let is_service = header_type == HEADER_SERVICE;
                    if main_header.is_none() {
                        return Err(invalid(
                            header_offset,
                            reader.entry,
                            "main archive header must precede file and service headers",
                        ));
                    }
                    let total_entries = entries.len().checked_add(services.len()).ok_or(
                        RarError::LimitExceeded {
                            resource: "entries",
                            limit: limits.max_entries as u64,
                            offset: header_offset,
                        },
                    )?;
                    if total_entries >= limits.max_entries {
                        return Err(RarError::LimitExceeded {
                            resource: "entries",
                            limit: limits.max_entries as u64,
                            offset: header_offset,
                        });
                    }
                    let id = if is_service {
                        tentative_entry_id(services.len(), header_offset)?
                    } else {
                        tentative_entry_id(entries.len(), header_offset)?
                    };
                    let entry = parse_file_or_service(
                        &mut reader,
                        FileHeaderContext {
                            header_offset,
                            header_flags,
                            fields_end,
                            extra_start,
                            extra_base_offset,
                            data_range,
                            is_service,
                            id,
                        },
                        &raw.body,
                        limits,
                    )?;
                    if entry.header_flags & (HFL_SPLITBEFORE | HFL_SPLITAFTER) != 0 {
                        multivolume = true;
                    }
                    if entry.compression.solid {
                        solid = true;
                    }
                    if is_service {
                        services.push(entry);
                    } else {
                        entries.push(entry);
                    }
                }
                HEADER_ENCRYPTION => {
                    if main_header.is_none() {
                        return Err(RarError::Unsupported(RarUnsupported::EncryptedHeaders));
                    }
                    return Err(invalid(
                        header_offset,
                        None,
                        "archive encryption header is only valid before the main header",
                    ));
                }
                HEADER_END => {
                    if main_header.is_none() {
                        return Err(invalid(
                            header_offset,
                            None,
                            "main archive header must precede the end of archive header",
                        ));
                    }
                    let end_flags = reader.read_vint()?;
                    if end_flags & !0x0001 != 0 {
                        return Err(invalid(header_offset, None, "unknown end of archive flags"));
                    }
                    reader.expect_fields_end(
                        fields_end,
                        header_offset,
                        "end of archive header fields do not match the declared sizes",
                    )?;
                    if let (Some(start), Some(base)) = (extra_start, extra_base_offset) {
                        validate_generic_extra(&raw.body[start..], base, None)?;
                    }
                    if end_flags & 0x0001 != 0 {
                        multivolume = true;
                    }
                    break data_end;
                }
                other => {
                    if header_flags & HFL_SKIPIFUNKNOWN == 0 {
                        return Err(RarError::Unsupported(RarUnsupported::UnknownHeaderType(
                            other,
                        )));
                    }
                    // The block and its data area are skipped; bounds and CRC
                    // were already validated above.
                }
            }
            cursor = data_end;
        };

        let Some(main_header) = main_header else {
            return Err(invalid(
                signature_offset + RAR5_SIGNATURE.len() as u64,
                None,
                "main archive header is missing",
            ));
        };
        Ok(Self {
            input,
            main_header,
            entries,
            services,
            solid,
            multivolume,
            end_offset,
            trailing_bytes: file_len - end_offset,
        })
    }

    pub fn main_header(&self) -> &RarMainHeader {
        &self.main_header
    }

    /// File headers in archive order. Service headers are not included.
    pub fn entries(&self) -> &[RarEntry] {
        &self.entries
    }

    /// Type-3 service headers (comment, quick-open, recovery, ...).
    pub fn services(&self) -> &[RarEntry] {
        &self.services
    }

    pub fn entry(&self, id: RarEntryId) -> Option<&RarEntry> {
        self.entries.get(id.0 as usize)
    }

    /// True when the main header or any file header marks a solid stream.
    pub fn is_solid(&self) -> bool {
        self.solid
    }

    /// True when the main header marks a volume, any file is split, or the
    /// end header points to a next volume.
    pub fn is_multivolume(&self) -> bool {
        self.multivolume
    }

    /// Offset immediately after the end-of-archive header.
    pub fn end_offset(&self) -> u64 {
        self.end_offset
    }

    /// Bytes after the end-of-archive header. The RAR5 note allows third-party
    /// data there (for example a digital signature); it is never interpreted.
    pub fn trailing_bytes(&self) -> u64 {
        self.trailing_bytes
    }

    /// Extract one Store entry by ID.
    ///
    /// Returns the unpacked bytes only after the declared size and, when
    /// present, the header CRC32 have been verified.
    pub fn extract(&self, id: RarEntryId, limits: &RarLimits) -> Result<Vec<u8>, RarError> {
        let entry = self.entry(id).ok_or(RarError::UnknownEntry(id))?;
        self.extract_entry(entry, limits)
    }

    /// Extract a Store entry using metadata previously returned by this
    /// archive. Non-file kinds are refused; service records and links are
    /// never materialized.
    pub fn extract_entry(&self, entry: &RarEntry, limits: &RarLimits) -> Result<Vec<u8>, RarError> {
        if entry.kind != RarEntryKind::File {
            return Err(RarError::NotExtractable {
                id: entry.id,
                kind: entry.kind,
            });
        }
        if entry.encrypted {
            return Err(RarError::Unsupported(RarUnsupported::EncryptedEntry));
        }
        if self.multivolume || entry.is_split() {
            return Err(RarError::Unsupported(RarUnsupported::MultiVolume));
        }
        if self.solid || entry.compression.solid {
            return Err(RarError::Unsupported(RarUnsupported::Solid));
        }
        if entry.method != RarMethod::Store {
            return Err(RarError::Unsupported(RarUnsupported::CompressionMethod {
                method: entry.method.as_u8(),
            }));
        }
        let Some(declared) = entry.size else {
            return Err(RarError::Unsupported(RarUnsupported::UnknownUnpackedSize));
        };
        let limit_offset = entry
            .data_range
            .map_or(entry.header_offset, |range| range.offset());
        if declared > limits.max_data_bytes {
            return Err(RarError::LimitExceeded {
                resource: "data",
                limit: limits.max_data_bytes,
                offset: limit_offset,
            });
        }
        let data = match entry.data_range {
            Some(range) => {
                if range.len() > limits.max_data_bytes {
                    return Err(RarError::LimitExceeded {
                        resource: "data",
                        limit: limits.max_data_bytes,
                        offset: range.offset(),
                    });
                }
                if range.len() != declared {
                    return Err(RarError::SizeMismatch {
                        id: entry.id,
                        declared,
                        actual: range.len(),
                    });
                }
                let length = usize::try_from(range.len()).map_err(|_| RarError::LimitExceeded {
                    resource: "data",
                    limit: limits.max_data_bytes,
                    offset: range.offset(),
                })?;
                let mut buffer = vec![0u8; length];
                read_exact(self.input, range.offset(), &mut buffer)?;
                buffer
            }
            None => {
                if declared != 0 {
                    return Err(RarError::MissingData { id: entry.id });
                }
                Vec::new()
            }
        };
        if let Some(expected) = entry.crc32 {
            let actual = crc32(&data);
            if actual != expected {
                return Err(RarError::DataCrcMismatch {
                    id: entry.id,
                    expected,
                    actual,
                });
            }
        }
        Ok(data)
    }
}

struct RawHeader {
    body_offset: u64,
    body: Vec<u8>,
}

fn locate_rar5_start(input: &dyn ArchiveInput, file_len: u64) -> Result<u64, RarError> {
    if file_len < RAR4_SIGNATURE.len() as u64 {
        return Err(RarError::NotRar);
    }
    let prefix_len = file_len.min(RAR5_SIGNATURE.len() as u64) as usize;
    let mut prefix = [0u8; 8];
    read_exact(input, 0, &mut prefix[..prefix_len])?;
    if prefix[..prefix_len].starts_with(&RAR5_SIGNATURE) {
        return Ok(0);
    }
    if prefix[..prefix_len].starts_with(&RAR4_SIGNATURE) {
        return Err(RarError::Unsupported(RarUnsupported::Rar4));
    }

    // Search a bounded window for an SFX prefix. A RAR5 signature may start
    // at any offset up to and including RAR_SFX_MAX_PREFIX.
    let scan_len = file_len.min(RAR_SFX_MAX_PREFIX + RAR5_SIGNATURE.len() as u64);
    let scan_len = usize::try_from(scan_len).map_err(|_| RarError::LimitExceeded {
        resource: "sfx-scan",
        limit: RAR_SFX_MAX_PREFIX + RAR5_SIGNATURE.len() as u64,
        offset: 0,
    })?;
    let mut window = vec![0u8; scan_len];
    read_exact(input, 0, &mut window)?;
    let max_start = window.len().saturating_sub(RAR4_SIGNATURE.len());
    for start in 1..=max_start {
        if start as u64 > RAR_SFX_MAX_PREFIX {
            break;
        }
        if window[start..].starts_with(&RAR5_SIGNATURE) {
            return Err(RarError::Unsupported(RarUnsupported::SfxPrefix {
                offset: start as u64,
                generation: RarGeneration::Rar5,
            }));
        }
        if window[start..].starts_with(&RAR4_SIGNATURE) {
            return Err(RarError::Unsupported(RarUnsupported::SfxPrefix {
                offset: start as u64,
                generation: RarGeneration::Rar4,
            }));
        }
    }
    Err(RarError::NotRar)
}

fn read_raw_header(
    input: &dyn ArchiveInput,
    file_len: u64,
    offset: u64,
    limits: &RarLimits,
    metadata_used: &mut u64,
) -> Result<RawHeader, RarError> {
    let crc_end = offset
        .checked_add(HEADER_CRC_SIZE)
        .ok_or_else(|| invalid(offset, None, "header offset overflows"))?;
    if crc_end > file_len {
        return Err(RarError::UnexpectedEof {
            offset,
            needed: HEADER_CRC_SIZE,
        });
    }
    let mut crc_bytes = [0u8; 4];
    read_exact(input, offset, &mut crc_bytes)?;
    let stored_crc = u32::from_le_bytes(crc_bytes);

    let mut size_vint = [0u8; MAX_HEADER_SIZE_VINT_BYTES];
    let mut size_len = 0usize;
    let mut header_size = 0u64;
    loop {
        if size_len == MAX_HEADER_SIZE_VINT_BYTES {
            return Err(invalid(
                offset,
                None,
                "header size field is longer than 3 bytes",
            ));
        }
        let byte_offset = offset
            .checked_add(HEADER_CRC_SIZE + size_len as u64)
            .ok_or_else(|| invalid(offset, None, "header offset overflows"))?;
        if byte_offset >= file_len {
            return Err(RarError::UnexpectedEof {
                offset: byte_offset,
                needed: 1,
            });
        }
        let mut one = [0u8; 1];
        read_exact(input, byte_offset, &mut one)?;
        let byte = one[0];
        size_vint[size_len] = byte;
        header_size |= u64::from(byte & 0x7f) << (7 * size_len);
        size_len += 1;
        if byte & 0x80 == 0 {
            break;
        }
    }
    if header_size < 2 {
        return Err(invalid(offset, None, "header size is too small"));
    }
    let header_limit = limits.max_header_bytes as u64;
    if header_size > header_limit {
        return Err(RarError::LimitExceeded {
            resource: "header",
            limit: header_limit,
            offset,
        });
    }
    let body_offset = offset
        .checked_add(HEADER_CRC_SIZE + size_len as u64)
        .ok_or_else(|| invalid(offset, None, "header offset overflows"))?;
    let body_end = body_offset
        .checked_add(header_size)
        .ok_or_else(|| invalid(offset, None, "header range overflows"))?;
    if body_end > file_len {
        return Err(RarError::UnexpectedEof {
            offset: body_offset,
            needed: header_size,
        });
    }
    let accounted = HEADER_CRC_SIZE
        .checked_add(size_len as u64)
        .and_then(|value| value.checked_add(header_size))
        .ok_or(RarError::LimitExceeded {
            resource: "metadata",
            limit: limits.max_metadata_bytes,
            offset,
        })?;
    let new_metadata_used =
        metadata_used
            .checked_add(accounted)
            .ok_or(RarError::LimitExceeded {
                resource: "metadata",
                limit: limits.max_metadata_bytes,
                offset,
            })?;
    if new_metadata_used > limits.max_metadata_bytes {
        return Err(RarError::LimitExceeded {
            resource: "metadata",
            limit: limits.max_metadata_bytes,
            offset,
        });
    }
    *metadata_used = new_metadata_used;
    let body_len = usize::try_from(header_size)
        .map_err(|_| invalid(offset, None, "header size does not fit memory"))?;
    let mut body = vec![0u8; body_len];
    read_exact(input, body_offset, &mut body)?;
    let mut state = Crc32::new();
    state.update(&size_vint[..size_len]);
    state.update(&body);
    let actual_crc = state.finalize();
    if actual_crc != stored_crc {
        return Err(RarError::HeaderCrcMismatch {
            offset,
            expected: stored_crc,
            actual: actual_crc,
        });
    }
    Ok(RawHeader { body_offset, body })
}

struct FileHeaderContext {
    header_offset: u64,
    header_flags: u64,
    fields_end: usize,
    extra_start: Option<usize>,
    extra_base_offset: Option<u64>,
    data_range: Option<ByteRange>,
    is_service: bool,
    id: RarEntryId,
}

fn parse_file_or_service(
    reader: &mut HeaderReader<'_>,
    context: FileHeaderContext,
    body: &[u8],
    limits: &RarLimits,
) -> Result<RarEntry, RarError> {
    let entry = reader.entry;
    let file_flags = reader.read_vint()?;
    if file_flags & !KNOWN_FILE_FLAGS != 0 {
        return Err(RarError::Unsupported(RarUnsupported::UnknownFileFlags(
            file_flags,
        )));
    }
    if context.is_service && file_flags & FHFL_DIRECTORY != 0 {
        return Err(invalid(
            context.header_offset,
            entry,
            "service header has the directory file flag",
        ));
    }
    let unpacked_size = reader.read_vint()?;
    let attributes = reader.read_vint()?;
    let mtime_unix = if file_flags & FHFL_MTIME != 0 {
        Some(reader.read_u32()?)
    } else {
        None
    };
    let crc32 = if file_flags & FHFL_CRC32 != 0 {
        Some(reader.read_u32()?)
    } else {
        None
    };
    let compression = RarCompressionInfo::from_raw(reader.read_vint()?);
    if context.is_service && compression.solid {
        return Err(invalid(
            context.header_offset,
            entry,
            "service header has the solid compression flag",
        ));
    }
    let host_os = RarHostOs::from_raw(reader.read_vint()?);
    let name_len_raw = reader.read_vint()?;
    if name_len_raw > limits.max_name_bytes as u64 {
        return Err(RarError::LimitExceeded {
            resource: "name",
            limit: limits.max_name_bytes as u64,
            offset: reader.offset(),
        });
    }
    let name_len = usize::try_from(name_len_raw)
        .map_err(|_| invalid(context.header_offset, entry, "entry name length overflows"))?;
    let raw_name = reader.read_bytes(name_len)?.to_vec();
    if raw_name.is_empty() {
        return Err(invalid(context.header_offset, entry, "entry name is empty"));
    }
    if raw_name.contains(&0) {
        return Err(invalid(
            context.header_offset,
            entry,
            "entry name contains a NUL byte",
        ));
    }
    let name = std::str::from_utf8(&raw_name)
        .map_err(|_| {
            invalid(
                context.header_offset,
                entry,
                "entry name is not valid UTF-8",
            )
        })?
        .to_owned();
    reader.expect_fields_end(
        context.fields_end,
        context.header_offset,
        "file header fields do not match the declared header and extra sizes",
    )?;

    let mut parsed_extra = ParsedFileExtra::default();
    if let (Some(start), Some(base)) = (context.extra_start, context.extra_base_offset) {
        parse_file_extra(
            &body[start..],
            base,
            context.id,
            context.is_service,
            &mut parsed_extra,
        )?;
    }

    let kind = if context.is_service {
        RarEntryKind::Service
    } else if let Some(redirection) = &parsed_extra.redirection {
        redirection.kind.entry_kind()
    } else if file_flags & FHFL_DIRECTORY != 0 {
        RarEntryKind::Directory
    } else {
        RarEntryKind::File
    };
    let size = if file_flags & FHFL_UNPUNKNOWN != 0 {
        None
    } else {
        Some(unpacked_size)
    };
    Ok(RarEntry {
        id: context.id,
        kind,
        raw_name,
        name,
        method: compression.method,
        compression,
        flags: file_flags,
        header_flags: context.header_flags,
        header_offset: context.header_offset,
        data_range: context.data_range,
        data_size: context.data_range.map_or(0, |range| range.len()),
        size,
        crc32,
        attributes,
        host_os,
        mtime_unix,
        encrypted: parsed_extra.encryption.is_some(),
        encryption: parsed_extra.encryption,
        blake2sp: parsed_extra.blake2sp,
        file_version: parsed_extra.file_version,
        redirection: parsed_extra.redirection,
    })
}

#[derive(Default)]
struct ParsedFileExtra {
    encryption: Option<RarEncryption>,
    blake2sp: Option<[u8; 32]>,
    file_version: Option<u64>,
    redirection: Option<RarRedirection>,
    hash_seen: bool,
}

fn parse_file_extra(
    bytes: &[u8],
    base_offset: u64,
    id: RarEntryId,
    is_service: bool,
    parsed: &mut ParsedFileExtra,
) -> Result<(), RarError> {
    let entry = Some(id);
    let mut reader = HeaderReader::new(bytes, base_offset, entry);
    while !reader.is_empty() {
        let record_offset = reader.offset();
        let record_size = reader.read_vint()?;
        if record_size == 0 {
            return Err(invalid(record_offset, entry, "extra record size is zero"));
        }
        let record_len = usize::try_from(record_size)
            .map_err(|_| invalid(record_offset, entry, "extra record size overflows"))?;
        if record_len > reader.remaining() {
            return Err(invalid(
                record_offset,
                entry,
                "extra record exceeds the extra area",
            ));
        }
        let record_data_offset = reader.offset();
        let record = reader.read_bytes(record_len)?;
        let mut record_reader = HeaderReader::new(record, record_data_offset, entry);
        let record_type = record_reader.read_vint()?;
        match record_type {
            EXTRA_FILE_ENCRYPTION => {
                if parsed.encryption.is_some() {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "duplicate file encryption record",
                    ));
                }
                let version = record_reader.read_vint()?;
                let flags = record_reader.read_vint()?;
                if flags & !0x0003 != 0 {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "unknown file encryption flags",
                    ));
                }
                let kdf_count = record_reader.read_u8()?;
                let salt = record_reader.read_array::<16>()?;
                let iv = record_reader.read_array::<16>()?;
                if flags & 0x0001 != 0 {
                    let _check = record_reader.read_array::<12>()?;
                }
                record_reader.expect_record_end(record_offset)?;
                parsed.encryption = Some(RarEncryption {
                    version,
                    flags,
                    kdf_count,
                    salt,
                    iv,
                });
            }
            EXTRA_FILE_HASH => {
                if parsed.hash_seen {
                    return Err(invalid(record_offset, entry, "duplicate file hash record"));
                }
                parsed.hash_seen = true;
                let hash_type = record_reader.read_vint()?;
                if hash_type == 0 {
                    let hash = record_reader.read_array::<32>()?;
                    record_reader.expect_record_end(record_offset)?;
                    parsed.blake2sp = Some(hash);
                }
                // Unknown hash types are skipped after the bounds check.
            }
            EXTRA_FILE_TIME => {
                let flags = record_reader.read_vint()?;
                if flags & !0x001f != 0 {
                    return Err(invalid(record_offset, entry, "unknown file time flags"));
                }
                let unix_format = flags & 0x0001 != 0;
                let nanosecond_precision = flags & 0x0010 != 0;
                for present in [0x0002u64, 0x0004, 0x0008] {
                    if flags & present != 0 {
                        if unix_format {
                            let _seconds = record_reader.read_u32()?;
                        } else {
                            let _filetime = record_reader.read_array::<8>()?;
                        }
                    }
                }
                if unix_format && nanosecond_precision {
                    for present in [0x0002u64, 0x0004, 0x0008] {
                        if flags & present != 0 {
                            let nanoseconds = record_reader.read_u32()?;
                            if nanoseconds >= 1_000_000_000 {
                                return Err(invalid(
                                    record_offset,
                                    entry,
                                    "file time nanoseconds are out of range",
                                ));
                            }
                        }
                    }
                }
                record_reader.expect_record_end(record_offset)?;
            }
            EXTRA_FILE_VERSION => {
                if parsed.file_version.is_some() {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "duplicate file version record",
                    ));
                }
                let flags = record_reader.read_vint()?;
                if flags != 0 {
                    return Err(invalid(record_offset, entry, "unknown file version flags"));
                }
                let version = record_reader.read_vint()?;
                record_reader.expect_record_end(record_offset)?;
                parsed.file_version = Some(version);
            }
            EXTRA_REDIRECTION => {
                if parsed.redirection.is_some() {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "duplicate file system redirection record",
                    ));
                }
                let redirection_type = record_reader.read_vint()?;
                let flags = record_reader.read_vint()?;
                if flags & !0x0001 != 0 {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "unknown file system redirection flags",
                    ));
                }
                let target_len_raw = record_reader.read_vint()?;
                let target_len = usize::try_from(target_len_raw)
                    .map_err(|_| invalid(record_offset, entry, "link target length overflows"))?;
                let target_bytes = record_reader.read_bytes(target_len)?;
                record_reader.expect_record_end(record_offset)?;
                let target = std::str::from_utf8(target_bytes)
                    .map_err(|_| {
                        invalid(
                            record_offset,
                            entry,
                            "file system redirection target is not valid UTF-8",
                        )
                    })?
                    .to_owned();
                parsed.redirection = Some(RarRedirection {
                    kind: RarRedirectionType::from_raw(redirection_type),
                    flags,
                    target_is_directory: flags & 0x0001 != 0,
                    target,
                });
            }
            EXTRA_UNIX_OWNER => {
                let flags = record_reader.read_vint()?;
                if flags & !0x000f != 0 {
                    return Err(invalid(record_offset, entry, "unknown Unix owner flags"));
                }
                if flags & 0x0001 != 0 {
                    let length = read_vint_length(&mut record_reader, record_offset, "user name")?;
                    let _user = record_reader.read_bytes(length)?;
                }
                if flags & 0x0002 != 0 {
                    let length = read_vint_length(&mut record_reader, record_offset, "group name")?;
                    let _group = record_reader.read_bytes(length)?;
                }
                if flags & 0x0004 != 0 {
                    let _uid = record_reader.read_vint()?;
                }
                if flags & 0x0008 != 0 {
                    let _gid = record_reader.read_vint()?;
                }
                record_reader.expect_record_end(record_offset)?;
            }
            EXTRA_SERVICE_DATA if !is_service => {
                return Err(invalid(
                    record_offset,
                    entry,
                    "service data record is only valid in a service header",
                ));
            }
            EXTRA_SERVICE_DATA => {
                // Opaque service-specific bytes, already bounded by the record.
            }
            _ => {
                // Unknown extra record types are skipped without interrupting
                // parsing; their bounds were validated above.
            }
        }
    }
    Ok(())
}

fn validate_generic_extra(
    bytes: &[u8],
    base_offset: u64,
    entry: Option<RarEntryId>,
) -> Result<(), RarError> {
    let mut reader = HeaderReader::new(bytes, base_offset, entry);
    while !reader.is_empty() {
        let record_offset = reader.offset();
        let record_size = reader.read_vint()?;
        if record_size == 0 {
            return Err(invalid(record_offset, entry, "extra record size is zero"));
        }
        let record_len = usize::try_from(record_size)
            .map_err(|_| invalid(record_offset, entry, "extra record size overflows"))?;
        if record_len > reader.remaining() {
            return Err(invalid(
                record_offset,
                entry,
                "extra record exceeds the extra area",
            ));
        }
        let record_data_offset = reader.offset();
        let record = reader.read_bytes(record_len)?;
        let mut record_reader = HeaderReader::new(record, record_data_offset, entry);
        let _record_type = record_reader.read_vint()?;
    }
    Ok(())
}

fn read_vint_length(
    reader: &mut HeaderReader<'_>,
    record_offset: u64,
    what: &'static str,
) -> Result<usize, RarError> {
    let raw = reader.read_vint()?;
    usize::try_from(raw).map_err(|_| {
        invalid(
            record_offset,
            reader.entry,
            match what {
                "user name" => "Unix user name length overflows",
                "group name" => "Unix group name length overflows",
                _ => "length overflows",
            },
        )
    })
}

fn tentative_entry_id(index: usize, header_offset: u64) -> Result<RarEntryId, RarError> {
    u32::try_from(index)
        .map(RarEntryId)
        .map_err(|_| RarError::LimitExceeded {
            resource: "entries",
            limit: u64::from(u32::MAX),
            offset: header_offset,
        })
}

fn invalid(offset: u64, entry: Option<RarEntryId>, reason: &'static str) -> RarError {
    RarError::InvalidHeader {
        offset,
        entry,
        reason,
    }
}

fn read_exact(input: &dyn ArchiveInput, offset: u64, buffer: &mut [u8]) -> Result<(), RarError> {
    input
        .read_exact_at(offset, buffer)
        .map_err(|error| RarError::Input {
            offset: error.offset,
            message: error.message,
        })
}

fn decode_vint(bytes: &[u8], position: &mut usize) -> Result<u64, RarVintIssue> {
    let mut value = 0u64;
    for index in 0..MAX_VINT_BYTES {
        let Some(&byte) = bytes.get(*position) else {
            return Err(RarVintIssue::Truncated);
        };
        *position += 1;
        if index == MAX_VINT_BYTES - 1 {
            if byte & 0x80 != 0 {
                return Err(RarVintIssue::TooLong);
            }
            if byte > 1 {
                return Err(RarVintIssue::Overflow);
            }
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(RarVintIssue::TooLong)
}

struct HeaderReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    base: u64,
    entry: Option<RarEntryId>,
}

impl<'a> HeaderReader<'a> {
    const fn new(bytes: &'a [u8], base: u64, entry: Option<RarEntryId>) -> Self {
        Self {
            bytes,
            pos: 0,
            base,
            entry,
        }
    }

    fn offset(&self) -> u64 {
        self.base.saturating_add(self.pos as u64)
    }

    const fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    const fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_vint(&mut self) -> Result<u64, RarError> {
        let offset = self.offset();
        match decode_vint(self.bytes, &mut self.pos) {
            Ok(value) => Ok(value),
            Err(reason) => Err(RarError::MalformedVint {
                offset,
                entry: self.entry,
                reason,
            }),
        }
    }

    fn read_u8(&mut self) -> Result<u8, RarError> {
        let byte = *self.bytes.get(self.pos).ok_or_else(|| self.truncated())?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_u32(&mut self) -> Result<u32, RarError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], RarError> {
        let slice = self.read_bytes(N)?;
        let mut array = [0u8; N];
        array.copy_from_slice(slice);
        Ok(array)
    }

    fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], RarError> {
        let end = self
            .pos
            .checked_add(length)
            .ok_or_else(|| self.truncated())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| self.truncated())?;
        self.pos = end;
        Ok(slice)
    }

    fn truncated(&self) -> RarError {
        invalid(
            self.offset(),
            self.entry,
            "header field or extra record is truncated",
        )
    }

    fn expect_fields_end(
        &self,
        fields_end: usize,
        header_offset: u64,
        reason: &'static str,
    ) -> Result<(), RarError> {
        if self.pos == fields_end {
            Ok(())
        } else {
            Err(invalid(header_offset, self.entry, reason))
        }
    }

    fn expect_record_end(&self, record_offset: u64) -> Result<(), RarError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(invalid(
                record_offset,
                self.entry,
                "extra record length does not match its fields",
            ))
        }
    }
}
