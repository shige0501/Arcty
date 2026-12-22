//! LHA/LZH archive header parser for header levels 0, 1, 2 and 3.
//!
//! The parser validates header sizes and checksums, walks extended headers
//! with bounds checks, keeps entry names as raw bytes, and records checked
//! per-entry data ranges. It never decodes names, never touches the file
//! system, and does not decompress data while indexing.
//!
//! Supported layout notes:
//!
//! * Level 0/1: byte 0 is the header size and counts the bytes from offset 2
//!   to the end of the base header; the total base header is that value plus
//!   two. Byte 1 is the 8-bit sum of those counted bytes.
//! * Level 1 extended blocks follow the base header and are counted by the
//!   `compressed size` field; the reported [`LhaEntry::compressed_size`]
//!   subtracts them so that [`LhaEntry::data_range`] points at real data.
//! * Level 2: bytes 0..2 are the total header size including fixed fields,
//!   extended blocks, terminator and optional zero padding.
//! * A `0x00` common extended header carries a CRC-16 over the entire header
//!   with the CRC field itself treated as zero. It is verified whenever it is
//!   present (levels 1 and 2) and exposed as [`LhaEntry::header_crc16`].
//!
//! Names are kept as stored. Level-2 `0x02` directory extended headers use
//! `0xFF` as their path separator; that structural byte is normalised to `/`
//! when joining directory and file name. No character-set decoding is done.

use std::fmt;

use arcty_codecs::crc16::Crc16;
pub use arcty_codecs::lha::LhaDecodeError;
use arcty_codecs::lha::{self, LhaCodec};

use crate::input::ArchiveInput;
use crate::range::ByteRange;
use crate::zip::{EntryId, EntryKind};

/// Length of the method ID field in every supported header level.
mod levels;
mod parser;
use levels::{parse_level0_or_1, parse_level2, parse_level3};
use parser::{read_exact, remaining_is_zero};

pub const LHA_METHOD_ID_LEN: usize = 5;
/// OS type byte used by MS-DOS archives.
pub const LHA_OS_MSDOS: u8 = b'M';
/// OS type byte used by Unix archives.
pub const LHA_OS_UNIX: u8 = b'U';

const LEVEL_0_MIN_FIXED: usize = 22;
const LEVEL_1_MIN_FIXED: usize = 25;
const LEVEL_2_FIXED: usize = 26;
const LEVEL_3_FIXED: usize = 32;
const COMMON_FIXED_READ: usize = 22;
const MAX_HEADER_LEVEL_0_1: usize = 255 + 2;

/// Compression method as declared by an LHA header. Unsupported and unknown
/// methods keep their exact five bytes so that planning can fail explicitly
/// instead of hiding the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LhaMethod {
    /// `-lh0-`: stored.
    Stored,
    /// `-lh1-`: legacy LHarc adaptive Huffman with a 4 KiB dictionary.
    Lh1,
    /// `-lh2-`: 8 KiB dictionary with adaptive Huffman for literals/lengths and positions.
    Lh2,
    /// `-lh3-`: 8 KiB dictionary with static Huffman for literals/lengths and positions.
    Lh3,
    /// `-lh4-`: static Huffman using the `-lh5-` layout.
    Lh4,
    /// `-lh5-`: 8 KiB dictionary.
    Lh5,
    /// `-lh6-`: 32 KiB dictionary.
    Lh6,
    /// `-lh7-`: 64 KiB dictionary.
    Lh7,
    /// `-lz5-`: legacy LArc run-of-eight block copy with a 4 KiB ring.
    Lz5,
    /// `-lzs-`: legacy LArc block copy with a 2 KiB ring.
    Lzs,
    /// `-lhd-`: directory marker (also used for Unix symlinks).
    Directory,
    /// Any other method ID, including unknown, non-standard or encrypted
    /// schemes. Decoding always fails explicitly.
    Unsupported([u8; LHA_METHOD_ID_LEN]),
}

impl LhaMethod {
    /// Classify a raw five-byte method ID.
    pub fn from_id(id: [u8; LHA_METHOD_ID_LEN]) -> Self {
        match &id {
            b"-lh0-" => Self::Stored,
            b"-lh1-" => Self::Lh1,
            b"-lh2-" => Self::Lh2,
            b"-lh3-" => Self::Lh3,
            b"-lh4-" => Self::Lh4,
            b"-lh5-" => Self::Lh5,
            b"-lh6-" => Self::Lh6,
            b"-lh7-" => Self::Lh7,
            b"-lz5-" => Self::Lz5,
            b"-lzs-" => Self::Lzs,
            b"-lhd-" => Self::Directory,
            _ => Self::Unsupported(id),
        }
    }

    /// The raw five-byte method ID.
    pub const fn id(self) -> [u8; LHA_METHOD_ID_LEN] {
        match self {
            Self::Stored => *b"-lh0-",
            Self::Lh1 => *b"-lh1-",
            Self::Lh2 => *b"-lh2-",
            Self::Lh3 => *b"-lh3-",
            Self::Lh4 => *b"-lh4-",
            Self::Lh5 => *b"-lh5-",
            Self::Lh6 => *b"-lh6-",
            Self::Lh7 => *b"-lh7-",
            Self::Lz5 => *b"-lz5-",
            Self::Lzs => *b"-lzs-",
            Self::Directory => *b"-lhd-",
            Self::Unsupported(raw) => raw,
        }
    }

    /// True for the methods this workspace can decode (`-lh0-`, `-lh1-`,
    /// `-lh4-`, `-lh5-`, `-lh6-`, `-lh7-`, `-lz5-`, `-lzs-`).
    pub const fn is_supported(self) -> bool {
        matches!(
            self,
            Self::Stored
                | Self::Lh1
                | Self::Lh2
                | Self::Lh3
                | Self::Lh4
                | Self::Lh5
                | Self::Lh6
                | Self::Lh7
                | Self::Lz5
                | Self::Lzs
        )
    }
}

impl fmt::Display for LhaMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = self.id();
        for byte in id {
            if byte.is_ascii_graphic() {
                write!(f, "{}", char::from(byte))?;
            } else {
                write!(f, "\\x{byte:02x}")?;
            }
        }
        Ok(())
    }
}

/// Timestamp representation carried by an LHA header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LhaTimestamp {
    /// MS-DOS packed date/time from a level-0/1 header.
    Dos(u32),
    /// Seconds since the Unix epoch from a level-2 header, a level-0 Unix
    /// extended area, or an extended header `0x54`.
    Unix(u32),
}

impl LhaTimestamp {
    /// Raw 32-bit value in its native encoding.
    pub const fn raw(self) -> u32 {
        match self {
            Self::Dos(raw) | Self::Unix(raw) => raw,
        }
    }
}

/// Metadata for one extended header block. The payload bytes stay in the
/// archive input; only their checked range is recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LhaExtraHeader {
    /// Extended header type byte (for example `0x00` common CRC, `0x01`
    /// filename, `0x02` directory, `0x50` Unix permissions, `0x54` Unix
    /// timestamp).
    pub kind: u8,
    /// Payload bytes after the type byte and before any size/chain fields.
    pub data_range: ByteRange,
}

/// Parsed metadata for one LHA member. No name is decoded into text, and no
/// compressed data has been decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LhaEntry {
    pub id: EntryId,
    /// Header level: 0, 1, 2 or 3.
    pub header_level: u8,
    /// Classified method. Unknown methods retain their raw ID.
    pub method: LhaMethod,
    /// Raw five-byte method ID as stored in the header.
    pub method_id: [u8; LHA_METHOD_ID_LEN],
    /// Full header bytes, including extended headers and padding.
    pub header_range: ByteRange,
    /// Compressed (or stored) data bytes, excluding extended headers.
    pub data_range: ByteRange,
    /// Raw logical path bytes. Level-2 directory separators (`0xFF`) are
    /// normalised to `/`; no character-set decoding is performed.
    pub raw_name: Vec<u8>,
    /// Original (uncompressed) size after applying any `0x42` 64-bit size
    /// extended header.
    pub original_size: u64,
    /// Compressed data size after removing level-1 extended headers and
    /// applying any `0x42` 64-bit size extended header.
    pub compressed_size: u64,
    /// The raw 32-bit compressed-size field before level-1 adjustment.
    pub header_compressed_size: u32,
    /// The raw 32-bit original-size field.
    pub header_original_size: u32,
    /// CRC-16/ARC of the uncompressed member bytes.
    pub file_crc16: u16,
    /// Validated CRC-16 from a `0x00` common extended header, if present.
    pub header_crc16: Option<u16>,
    /// Resolved timestamp (`0x54` overrides the header field when present).
    pub timestamp: LhaTimestamp,
    /// Raw 32-bit timestamp field at offset 15 (DOS packed for levels 0/1,
    /// Unix seconds for level 2).
    pub header_timestamp: u32,
    /// Attribute/reserved byte at offset 19.
    pub attribute: u8,
    /// OS type byte (`'M'`, `'U'`, ...). Level 0 archives carry it only in a
    /// Unix/OS-9 extended area, otherwise this is `None`.
    pub os_type: Option<u8>,
    /// Unix permission/type bits from a level-0 extended area or `0x50`.
    pub unix_permissions: Option<u16>,
    /// Unix user id from a level-0 extended area or `0x51`.
    pub unix_uid: Option<u16>,
    /// Unix group id from a level-0 extended area or `0x51`.
    pub unix_gid: Option<u16>,
    /// Extended headers in stored order. Empty for level 0.
    pub extended_headers: Vec<LhaExtraHeader>,
    /// Classification derived from the method, Unix type bits and trailing
    /// separators. Only `EntryKind::File` is extractable.
    pub kind: EntryKind,
}

impl LhaEntry {
    /// The codec for this entry, or `None` for directories and unsupported
    /// methods.
    pub fn codec(&self) -> Option<LhaCodec> {
        match self.method {
            LhaMethod::Stored => Some(LhaCodec::Stored),
            LhaMethod::Lh1 => Some(LhaCodec::Lh1),
            LhaMethod::Lh2 => Some(LhaCodec::Lh2),
            LhaMethod::Lh3 => Some(LhaCodec::Lh3),
            LhaMethod::Lh4 => Some(LhaCodec::Lh4),
            LhaMethod::Lh5 => Some(LhaCodec::Lh5),
            LhaMethod::Lh6 => Some(LhaCodec::Lh6),
            LhaMethod::Lh7 => Some(LhaCodec::Lh7),
            LhaMethod::Lz5 => Some(LhaCodec::Lz5),
            LhaMethod::Lzs => Some(LhaCodec::Lzs),
            LhaMethod::Directory | LhaMethod::Unsupported(_) => None,
        }
    }

    /// Decode this member from its compressed data range, verifying the
    /// declared compressed length, the original size and the CRC-16.
    ///
    /// `compressed` must be exactly [`LhaEntry::data_range`] bytes from the
    /// archive input. Unsupported, directory and unknown methods fail with
    /// [`LhaDecodeError::UnsupportedMethod`].
    pub fn decode(&self, compressed: &[u8]) -> Result<Vec<u8>, LhaDecodeError> {
        self.decode_with_limit(compressed, self.original_size)
    }

    /// Like [`LhaEntry::decode`], but with an explicit output limit. The
    /// declared original size is checked against `max_output` before any
    /// output buffer is allocated.
    pub fn decode_with_limit(
        &self,
        compressed: &[u8],
        max_output: u64,
    ) -> Result<Vec<u8>, LhaDecodeError> {
        let Some(codec) = self.codec() else {
            return Err(LhaDecodeError::UnsupportedMethod(self.method_id));
        };
        let actual = compressed.len() as u64;
        if actual != self.compressed_size {
            return Err(LhaDecodeError::CompressedSizeMismatch {
                expected: self.compressed_size,
                actual,
            });
        }
        let output = lha::decode(codec, compressed, self.original_size, max_output)?;
        let actual_crc = arcty_codecs::crc16::crc16(&output);
        if actual_crc != self.file_crc16 {
            return Err(LhaDecodeError::ChecksumMismatch {
                expected: self.file_crc16,
                actual: actual_crc,
            });
        }
        Ok(output)
    }
}

/// Resource limits applied before allocating index storage.
#[derive(Debug, Clone)]
pub struct LhaLimits {
    /// Maximum number of members in one archive.
    pub max_entries: usize,
    /// Maximum total header bytes retained across all members.
    pub max_metadata_bytes: u64,
    /// Maximum bytes in one header, including extended headers and padding.
    pub max_header_bytes: usize,
    /// Maximum bytes in one logical entry name.
    pub max_name_bytes: usize,
    /// Maximum extended header blocks in one header.
    pub max_extra_headers: usize,
}

impl Default for LhaLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_metadata_bytes: 16 * 1024 * 1024,
            max_header_bytes: 1024 * 1024,
            max_name_bytes: 4096,
            max_extra_headers: 256,
        }
    }
}

/// Structural, checksum, limit, or input failure while reading LHA headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LhaError {
    pub kind: LhaErrorKind,
    pub offset: Option<u64>,
    pub entry: Option<EntryId>,
}

impl LhaError {
    fn new(kind: LhaErrorKind, offset: Option<u64>, entry: Option<EntryId>) -> Self {
        Self {
            kind,
            offset,
            entry,
        }
    }

    fn invalid(reason: &'static str, offset: u64, entry: Option<EntryId>) -> Self {
        Self::new(LhaErrorKind::InvalidHeader(reason), Some(offset), entry)
    }

    fn truncated(reason: &'static str, offset: u64, entry: Option<EntryId>) -> Self {
        Self::new(LhaErrorKind::TruncatedHeader(reason), Some(offset), entry)
    }

    fn limit(resource: &'static str, limit: u64, offset: u64, entry: Option<EntryId>) -> Self {
        Self::new(
            LhaErrorKind::LimitExceeded { resource, limit },
            Some(offset),
            entry,
        )
    }

    fn allocation(offset: u64, entry: Option<EntryId>) -> Self {
        Self::new(LhaErrorKind::Allocation, Some(offset), entry)
    }
}

/// Cause categories of an [`LhaError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LhaErrorKind {
    /// A header field is structurally invalid.
    InvalidHeader(&'static str),
    /// The input ends before a declared header or its data.
    TruncatedHeader(&'static str),
    /// Level-0/1 8-bit header sum does not match the stored value.
    HeaderChecksumMismatch { stored: u8, computed: u8 },
    /// Level-2 (or extended) header CRC-16 does not match the stored value.
    HeaderCrcMismatch { stored: u16, computed: u16 },
    /// The level byte is not 0, 1, 2 or 3.
    UnsupportedHeaderLevel(u8),
    /// Compressed data does not lie wholly inside the input.
    InvalidDataRange(&'static str),
    /// A configured resource limit was exceeded before allocation.
    LimitExceeded { resource: &'static str, limit: u64 },
    /// Memory for index metadata could not be reserved.
    Allocation,
    /// The input adapter failed while reading header bytes.
    Io { offset: u64, message: String },
}

impl fmt::Display for LhaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(entry) = self.entry {
            write!(f, "entry {}: ", entry.0)?;
        }
        match &self.kind {
            LhaErrorKind::InvalidHeader(reason) => write!(f, "invalid LHA header: {reason}")?,
            LhaErrorKind::TruncatedHeader(reason) => {
                write!(f, "truncated LHA header or data: {reason}")?
            }
            LhaErrorKind::HeaderChecksumMismatch { stored, computed } => write!(
                f,
                "LHA header checksum is {computed:#04x}, stored value is {stored:#04x}"
            )?,
            LhaErrorKind::HeaderCrcMismatch { stored, computed } => write!(
                f,
                "LHA header CRC-16 is {computed:#06x}, stored value is {stored:#06x}"
            )?,
            LhaErrorKind::UnsupportedHeaderLevel(level) => {
                write!(f, "LHA header level {level} is not supported")?
            }
            LhaErrorKind::InvalidDataRange(reason) => {
                write!(f, "invalid LHA compressed data range: {reason}")?
            }
            LhaErrorKind::LimitExceeded { resource, limit } => {
                write!(f, "LHA index limit exceeded for {resource} (limit {limit})")?
            }
            LhaErrorKind::Allocation => f.write_str("could not reserve memory for LHA index")?,
            LhaErrorKind::Io { offset, message } => {
                write!(f, "input read failed at offset {offset}: {message}")?
            }
        }
        if let Some(offset) = self.offset {
            write!(f, " at offset {offset}")?;
        }
        Ok(())
    }
}

impl std::error::Error for LhaError {}

/// Fully validated, immutable LHA archive index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LhaArchive {
    entries: Vec<LhaEntry>,
}

impl LhaArchive {
    /// Parse and validate an LHA archive from a repeatable input adapter.
    ///
    /// Parsing walks every header and checks every compressed data range
    /// against the input length. Data itself is not decoded here; use
    /// [`LhaEntry::decode`] on a validated range.
    pub fn parse(input: &dyn ArchiveInput, limits: &LhaLimits) -> Result<Self, LhaError> {
        let file_len = input.len();
        let mut entries: Vec<LhaEntry> = Vec::new();
        let mut cursor: u64 = 0;
        let mut metadata_used: u64 = 0;

        loop {
            if cursor == file_len {
                break;
            }
            let mut marker = [0u8; 1];
            read_exact(input, cursor, &mut marker, None)?;
            if marker[0] == 0 {
                // End-of-archive marker. Some writers pad after it with zero
                // bytes; anything non-zero is rejected as trailing data.
                if !remaining_is_zero(input, cursor + 1, file_len)? {
                    return Err(LhaError::invalid(
                        "non-zero data follows the end-of-archive marker",
                        cursor + 1,
                        None,
                    ));
                }
                break;
            }
            if entries.len() >= limits.max_entries || entries.len() > u32::MAX as usize {
                return Err(LhaError::limit(
                    "entries",
                    limits.max_entries as u64,
                    cursor,
                    None,
                ));
            }
            let id = EntryId(entries.len() as u32);
            let remaining = file_len - cursor;
            if remaining < COMMON_FIXED_READ as u64 {
                return Err(LhaError::truncated(
                    "fixed header is shorter than 22 bytes",
                    cursor,
                    Some(id),
                ));
            }
            let mut fixed = [0u8; COMMON_FIXED_READ];
            read_exact(input, cursor, &mut fixed, Some(id))?;
            let level = fixed[20];
            let (entry, header_total) = match level {
                0 | 1 => parse_level0_or_1(
                    input,
                    &fixed,
                    level,
                    cursor,
                    file_len,
                    id,
                    limits,
                    metadata_used,
                )?,
                2 => parse_level2(input, &fixed, cursor, file_len, id, limits, metadata_used)?,
                3 => parse_level3(input, &fixed, cursor, file_len, id, limits, metadata_used)?,
                other => {
                    return Err(LhaError::new(
                        LhaErrorKind::UnsupportedHeaderLevel(other),
                        Some(cursor + 20),
                        Some(id),
                    ));
                }
            };
            debug_assert_eq!(entry.header_range.len(), header_total as u64);
            metadata_used = metadata_used
                .checked_add(header_total as u64)
                .ok_or_else(|| {
                    LhaError::invalid("metadata accounting overflows", cursor, Some(id))
                })?;
            if metadata_used > limits.max_metadata_bytes {
                return Err(LhaError::limit(
                    "metadata",
                    limits.max_metadata_bytes,
                    cursor,
                    Some(id),
                ));
            }
            cursor = entry.data_range.end();
            entries
                .try_reserve(1)
                .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
            entries.push(entry);
        }
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[LhaEntry] {
        &self.entries
    }

    pub fn entry(&self, id: EntryId) -> Option<&LhaEntry> {
        self.entries.get(id.0 as usize)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
