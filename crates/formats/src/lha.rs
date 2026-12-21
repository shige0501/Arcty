//! LHA/LZH archive header parser for header levels 0, 1 and 2.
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
pub const LHA_METHOD_ID_LEN: usize = 5;
/// OS type byte used by MS-DOS archives.
pub const LHA_OS_MSDOS: u8 = b'M';
/// OS type byte used by Unix archives.
pub const LHA_OS_UNIX: u8 = b'U';

const LEVEL_0_MIN_FIXED: usize = 22;
const LEVEL_1_MIN_FIXED: usize = 25;
const LEVEL_2_FIXED: usize = 26;
const COMMON_FIXED_READ: usize = 22;
const MAX_HEADER_LEVEL_0_1: usize = 255 + 2;

/// Compression method as declared by an LHA header. Unsupported and unknown
/// methods keep their exact five bytes so that planning can fail explicitly
/// instead of hiding the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LhaMethod {
    /// `-lh0-`: stored.
    Stored,
    /// `-lh5-`: 8 KiB dictionary.
    Lh5,
    /// `-lh6-`: 32 KiB dictionary.
    Lh6,
    /// `-lh7-`: 64 KiB dictionary.
    Lh7,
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
            b"-lh5-" => Self::Lh5,
            b"-lh6-" => Self::Lh6,
            b"-lh7-" => Self::Lh7,
            b"-lhd-" => Self::Directory,
            _ => Self::Unsupported(id),
        }
    }

    /// The raw five-byte method ID.
    pub const fn id(self) -> [u8; LHA_METHOD_ID_LEN] {
        match self {
            Self::Stored => *b"-lh0-",
            Self::Lh5 => *b"-lh5-",
            Self::Lh6 => *b"-lh6-",
            Self::Lh7 => *b"-lh7-",
            Self::Directory => *b"-lhd-",
            Self::Unsupported(raw) => raw,
        }
    }

    /// True for the methods this workspace can decode (`-lh0-`, `-lh5-`,
    /// `-lh6-`, `-lh7-`).
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Stored | Self::Lh5 | Self::Lh6 | Self::Lh7)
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
    /// Header level: 0, 1 or 2.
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
            LhaMethod::Lh5 => Some(LhaCodec::Lh5),
            LhaMethod::Lh6 => Some(LhaCodec::Lh6),
            LhaMethod::Lh7 => Some(LhaCodec::Lh7),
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
    /// The level byte is not 0, 1 or 2.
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

/// State collected from extended headers (and, for level 2, the only source
/// of the name).
struct ExtraState {
    filename: Option<Vec<u8>>,
    dirname: Option<Vec<u8>>,
    timestamp: Option<LhaTimestamp>,
    unix_permissions: Option<u16>,
    unix_uid: Option<u16>,
    unix_gid: Option<u16>,
    compressed_size_override: Option<u64>,
    original_size_override: Option<u64>,
    /// `(offset of CRC field inside the header, stored CRC)`.
    common_crc: Option<(usize, u16)>,
}

impl ExtraState {
    fn new() -> Self {
        Self {
            filename: None,
            dirname: None,
            timestamp: None,
            unix_permissions: None,
            unix_uid: None,
            unix_gid: None,
            compressed_size_override: None,
            original_size_override: None,
            common_crc: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_level0_or_1(
    input: &dyn ArchiveInput,
    fixed: &[u8; COMMON_FIXED_READ],
    level: u8,
    cursor: u64,
    file_len: u64,
    id: EntryId,
    limits: &LhaLimits,
    metadata_used: u64,
) -> Result<(LhaEntry, usize), LhaError> {
    let header_size = usize::from(fixed[0]);
    let name_len = usize::from(fixed[21]);
    let min_header_size = match level {
        0 => LEVEL_0_MIN_FIXED + name_len,
        _ => LEVEL_1_MIN_FIXED + name_len,
    };
    if header_size < min_header_size {
        return Err(LhaError::invalid(
            "header size is too small for its level and name length",
            cursor,
            Some(id),
        ));
    }
    let base_total = header_size + 2;
    debug_assert!(base_total <= MAX_HEADER_LEVEL_0_1);
    if base_total > limits.max_header_bytes {
        return Err(LhaError::limit(
            "header",
            limits.max_header_bytes as u64,
            cursor,
            Some(id),
        ));
    }
    if metadata_used
        .checked_add(base_total as u64)
        .is_none_or(|used| used > limits.max_metadata_bytes)
    {
        return Err(LhaError::limit(
            "metadata",
            limits.max_metadata_bytes,
            cursor,
            Some(id),
        ));
    }
    let base_end = cursor
        .checked_add(base_total as u64)
        .ok_or_else(|| LhaError::invalid("header offset overflows", cursor, Some(id)))?;
    if base_end > file_len {
        return Err(LhaError::truncated(
            "header ends past the input",
            cursor,
            Some(id),
        ));
    }
    let mut header = Vec::new();
    header
        .try_reserve_exact(base_total)
        .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
    header.extend_from_slice(fixed);
    header.resize(base_total, 0);
    read_exact(
        input,
        cursor + COMMON_FIXED_READ as u64,
        &mut header[COMMON_FIXED_READ..],
        Some(id),
    )?;

    let stored_sum = header[1];
    let computed_sum = header[2..base_total]
        .iter()
        .fold(0u8, |sum, &byte| sum.wrapping_add(byte));
    if stored_sum != computed_sum {
        return Err(LhaError::new(
            LhaErrorKind::HeaderChecksumMismatch {
                stored: stored_sum,
                computed: computed_sum,
            },
            Some(cursor),
            Some(id),
        ));
    }

    let method_id = method_id(&header);
    let header_compressed_size = read_u32(&header, 7);
    let header_original_size = read_u32(&header, 11);
    let header_timestamp = read_u32(&header, 15);
    let attribute = header[19];
    let file_crc16 = read_u16(&header, 22 + name_len);
    let base_name = strip_trailing_nul(&header[22..22 + name_len], cursor, id)?;
    if base_name.len() > limits.max_name_bytes {
        return Err(LhaError::limit(
            "name",
            limits.max_name_bytes as u64,
            cursor,
            Some(id),
        ));
    }

    let mut os_type = None;
    let mut timestamp = LhaTimestamp::Dos(header_timestamp);
    let mut unix_permissions = None;
    let mut unix_uid = None;
    let mut unix_gid = None;
    let mut extended_headers: Vec<LhaExtraHeader> = Vec::new();
    let mut extra = ExtraState::new();
    let mut compressed_size = u64::from(header_compressed_size);

    if level == 0 {
        // Bytes after the fixed part and CRC are a tool-specific extended
        // area. Unix and OS-9/68k share the layout parsed by Lhasa and LHa.
        let area = &header[24 + name_len..base_total];
        if area.len() >= 12 && area[1] == 0 && (area[0] == b'U' || area[0] == b'K') {
            os_type = Some(area[0]);
            timestamp = LhaTimestamp::Unix(read_u32(area, 2));
            let len = area.len();
            unix_permissions = Some(read_u16(area, len - 6));
            unix_uid = Some(read_u16(area, len - 4));
            unix_gid = Some(read_u16(area, len - 2));
        }
    } else {
        os_type = Some(header[24 + name_len]);
        let mut ext_total: u64 = 0;
        let mut ext_cursor = base_total;
        let mut next_size = read_u16(&header, base_total - 2);
        loop {
            if next_size == 0 {
                if ext_cursor != header.len() {
                    return Err(LhaError::invalid(
                        "extended header chain ends before the header end",
                        cursor,
                        Some(id),
                    ));
                }
                break;
            }
            let block_len = usize::from(next_size);
            if block_len < 3 {
                return Err(LhaError::invalid(
                    "extended header block is shorter than three bytes",
                    cursor,
                    Some(id),
                ));
            }
            if extended_headers.len() >= limits.max_extra_headers {
                return Err(LhaError::limit(
                    "extended headers",
                    limits.max_extra_headers as u64,
                    cursor,
                    Some(id),
                ));
            }
            let block_end = ext_cursor.checked_add(block_len).ok_or_else(|| {
                LhaError::invalid("extended header offset overflows", cursor, Some(id))
            })?;
            if block_end > limits.max_header_bytes {
                return Err(LhaError::limit(
                    "header",
                    limits.max_header_bytes as u64,
                    cursor,
                    Some(id),
                ));
            }
            if metadata_used
                .checked_add(block_end as u64)
                .is_none_or(|used| used > limits.max_metadata_bytes)
            {
                return Err(LhaError::limit(
                    "metadata",
                    limits.max_metadata_bytes,
                    cursor,
                    Some(id),
                ));
            }
            let block_end_abs = cursor
                .checked_add(block_end as u64)
                .ok_or_else(|| LhaError::invalid("header offset overflows", cursor, Some(id)))?;
            if block_end_abs > file_len {
                return Err(LhaError::truncated(
                    "extended header ends past the input",
                    cursor,
                    Some(id),
                ));
            }
            header
                .try_reserve(block_len)
                .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
            let old_len = header.len();
            debug_assert_eq!(old_len, ext_cursor);
            header.resize(block_end, 0);
            read_exact(
                input,
                cursor + old_len as u64,
                &mut header[old_len..block_end],
                Some(id),
            )?;

            // Level-1 block layout: [type][payload...][next size u16].
            let kind = header[ext_cursor];
            let payload_start = ext_cursor + 1;
            let payload_end = block_end - 2;
            let next = read_u16(&header, block_end - 2);
            let data_range = ByteRange::new(
                cursor + payload_start as u64,
                (payload_end - payload_start) as u64,
            )
            .ok_or_else(|| {
                LhaError::invalid("extended header range overflows", cursor, Some(id))
            })?;
            apply_extra_header(
                kind,
                &header[payload_start..payload_end],
                payload_start,
                &mut extra,
                limits,
                cursor,
                Some(id),
            )?;
            extended_headers
                .try_reserve(1)
                .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
            extended_headers.push(LhaExtraHeader { kind, data_range });
            ext_total = ext_total.checked_add(block_len as u64).ok_or_else(|| {
                LhaError::invalid("extended header total overflows", cursor, Some(id))
            })?;
            ext_cursor = block_end;
            next_size = next;
        }
        if compressed_size < ext_total {
            return Err(LhaError::invalid(
                "extended header area exceeds the compressed size field",
                cursor,
                Some(id),
            ));
        }
        compressed_size -= ext_total;
    }

    let header_total = header.len();
    let header_crc16 = validate_common_crc(&header, &extra, cursor, Some(id))?;
    let raw_name = resolve_name(
        level,
        base_name,
        extra.filename,
        extra.dirname,
        limits,
        cursor,
        id,
    )?;
    if let Some(ts) = extra.timestamp {
        timestamp = ts;
    }
    if extra.unix_permissions.is_some() {
        unix_permissions = extra.unix_permissions;
    }
    if extra.unix_uid.is_some() {
        unix_uid = extra.unix_uid;
    }
    if extra.unix_gid.is_some() {
        unix_gid = extra.unix_gid;
    }
    let compressed_size = extra.compressed_size_override.unwrap_or(compressed_size);
    let original_size = extra
        .original_size_override
        .unwrap_or(u64::from(header_original_size));

    let method = LhaMethod::from_id(method_id);
    let kind = classify_entry(method, &raw_name, unix_permissions);
    let header_range = ByteRange::new(cursor, header_total as u64)
        .ok_or_else(|| LhaError::invalid("header range overflows", cursor, Some(id)))?;
    let data_offset = header_range.end();
    let data_range = ByteRange::new(data_offset, compressed_size)
        .ok_or_else(|| LhaError::invalid("compressed data range overflows", cursor, Some(id)))?;
    if data_range.end() > file_len {
        return Err(LhaError::new(
            LhaErrorKind::InvalidDataRange("compressed data range exceeds the input"),
            Some(data_offset),
            Some(id),
        ));
    }
    let entry = LhaEntry {
        id,
        header_level: level,
        method,
        method_id,
        header_range,
        data_range,
        raw_name,
        original_size,
        compressed_size,
        header_compressed_size,
        header_original_size,
        file_crc16,
        header_crc16,
        timestamp,
        header_timestamp,
        attribute,
        os_type,
        unix_permissions,
        unix_uid,
        unix_gid,
        extended_headers,
        kind,
    };
    Ok((entry, header_total))
}

#[allow(clippy::too_many_arguments)]
fn parse_level2(
    input: &dyn ArchiveInput,
    fixed: &[u8; COMMON_FIXED_READ],
    cursor: u64,
    file_len: u64,
    id: EntryId,
    limits: &LhaLimits,
    metadata_used: u64,
) -> Result<(LhaEntry, usize), LhaError> {
    let total_header = usize::from(read_u16(fixed, 0));
    if total_header < LEVEL_2_FIXED {
        return Err(LhaError::invalid(
            "level-2 header size is smaller than 26 bytes",
            cursor,
            Some(id),
        ));
    }
    if total_header > limits.max_header_bytes {
        return Err(LhaError::limit(
            "header",
            limits.max_header_bytes as u64,
            cursor,
            Some(id),
        ));
    }
    if metadata_used
        .checked_add(total_header as u64)
        .is_none_or(|used| used > limits.max_metadata_bytes)
    {
        return Err(LhaError::limit(
            "metadata",
            limits.max_metadata_bytes,
            cursor,
            Some(id),
        ));
    }
    let header_end = cursor
        .checked_add(total_header as u64)
        .ok_or_else(|| LhaError::invalid("header offset overflows", cursor, Some(id)))?;
    if header_end > file_len {
        return Err(LhaError::truncated(
            "level-2 header ends past the input",
            cursor,
            Some(id),
        ));
    }
    let mut header = Vec::new();
    header
        .try_reserve_exact(total_header)
        .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
    header.resize(total_header, 0);
    header[..COMMON_FIXED_READ].copy_from_slice(fixed);
    read_exact(
        input,
        cursor + COMMON_FIXED_READ as u64,
        &mut header[COMMON_FIXED_READ..],
        Some(id),
    )?;

    let method_id = method_id(&header);
    let header_compressed_size = read_u32(&header, 7);
    let header_original_size = read_u32(&header, 11);
    let header_timestamp = read_u32(&header, 15);
    let attribute = header[19];
    let file_crc16 = read_u16(&header, 21);
    let os_type = Some(header[23]);

    let mut timestamp = LhaTimestamp::Unix(header_timestamp);
    let mut extended_headers: Vec<LhaExtraHeader> = Vec::new();
    let mut extra = ExtraState::new();

    // Level-2 block layout: [block size u16][type][payload...]. The block
    // size includes the two size bytes and the type byte. A zero size is the
    // chain terminator; only zero padding may follow it inside the header.
    let mut ext_cursor = 24usize;
    loop {
        if ext_cursor + 2 > total_header {
            return Err(LhaError::invalid(
                "level-2 extended header size field is truncated",
                cursor,
                Some(id),
            ));
        }
        let block_len = usize::from(read_u16(&header, ext_cursor));
        if block_len == 0 {
            ext_cursor += 2;
            if header[ext_cursor..].iter().any(|&byte| byte != 0) {
                return Err(LhaError::invalid(
                    "non-zero bytes follow the extended header terminator",
                    cursor,
                    Some(id),
                ));
            }
            break;
        }
        if block_len < 3 {
            return Err(LhaError::invalid(
                "level-2 extended header block is shorter than three bytes",
                cursor,
                Some(id),
            ));
        }
        let block_end = ext_cursor.checked_add(block_len).ok_or_else(|| {
            LhaError::invalid("extended header offset overflows", cursor, Some(id))
        })?;
        if block_end > total_header {
            return Err(LhaError::invalid(
                "extended header block exceeds the declared header size",
                cursor,
                Some(id),
            ));
        }
        if extended_headers.len() >= limits.max_extra_headers {
            return Err(LhaError::limit(
                "extended headers",
                limits.max_extra_headers as u64,
                cursor,
                Some(id),
            ));
        }
        let kind = header[ext_cursor + 2];
        let payload_start = ext_cursor + 3;
        let payload_end = block_end;
        let data_range = ByteRange::new(
            cursor + payload_start as u64,
            (payload_end - payload_start) as u64,
        )
        .ok_or_else(|| LhaError::invalid("extended header range overflows", cursor, Some(id)))?;
        apply_extra_header(
            kind,
            &header[payload_start..payload_end],
            payload_start,
            &mut extra,
            limits,
            cursor,
            Some(id),
        )?;
        extended_headers
            .try_reserve(1)
            .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
        extended_headers.push(LhaExtraHeader { kind, data_range });
        ext_cursor = block_end;
    }

    let header_crc16 = validate_common_crc(&header, &extra, cursor, Some(id))?;
    let raw_name = resolve_name(
        2,
        Vec::new(),
        extra.filename,
        extra.dirname,
        limits,
        cursor,
        id,
    )?;
    if let Some(ts) = extra.timestamp {
        timestamp = ts;
    }
    let unix_permissions = extra.unix_permissions;
    let unix_uid = extra.unix_uid;
    let unix_gid = extra.unix_gid;
    let compressed_size = extra
        .compressed_size_override
        .unwrap_or(u64::from(header_compressed_size));
    let original_size = extra
        .original_size_override
        .unwrap_or(u64::from(header_original_size));

    let method = LhaMethod::from_id(method_id);
    let kind = classify_entry(method, &raw_name, unix_permissions);
    let header_range = ByteRange::new(cursor, total_header as u64)
        .ok_or_else(|| LhaError::invalid("header range overflows", cursor, Some(id)))?;
    let data_offset = header_range.end();
    let data_range = ByteRange::new(data_offset, compressed_size)
        .ok_or_else(|| LhaError::invalid("compressed data range overflows", cursor, Some(id)))?;
    if data_range.end() > file_len {
        return Err(LhaError::new(
            LhaErrorKind::InvalidDataRange("compressed data range exceeds the input"),
            Some(data_offset),
            Some(id),
        ));
    }
    let entry = LhaEntry {
        id,
        header_level: 2,
        method,
        method_id,
        header_range,
        data_range,
        raw_name,
        original_size,
        compressed_size,
        header_compressed_size,
        header_original_size,
        file_crc16,
        header_crc16,
        timestamp,
        header_timestamp,
        attribute,
        os_type,
        unix_permissions,
        unix_uid,
        unix_gid,
        extended_headers,
        kind,
    };
    Ok((entry, total_header))
}

fn apply_extra_header(
    kind: u8,
    payload: &[u8],
    payload_header_offset: usize,
    state: &mut ExtraState,
    limits: &LhaLimits,
    cursor: u64,
    id: Option<EntryId>,
) -> Result<(), LhaError> {
    let invalid = |reason: &'static str| LhaError::invalid(reason, cursor, id);
    match kind {
        0x00 => {
            if payload.len() < 2 {
                return Err(invalid(
                    "common header CRC payload is shorter than two bytes",
                ));
            }
            if state.common_crc.is_some() {
                return Err(invalid("duplicate common header CRC extended header"));
            }
            state.common_crc = Some((payload_header_offset, read_u16(payload, 0)));
        }
        0x01 => {
            if payload.len() > limits.max_name_bytes {
                return Err(LhaError::limit(
                    "name",
                    limits.max_name_bytes as u64,
                    cursor,
                    id,
                ));
            }
            state.filename = Some(copy_bytes(payload, cursor, id)?);
        }
        0x02 => {
            if payload.len() > limits.max_name_bytes {
                return Err(LhaError::limit(
                    "name",
                    limits.max_name_bytes as u64,
                    cursor,
                    id,
                ));
            }
            state.dirname = Some(copy_bytes(payload, cursor, id)?);
        }
        0x42 => {
            if payload.len() < 16 {
                return Err(invalid(
                    "64-bit size header payload is shorter than 16 bytes",
                ));
            }
            state.compressed_size_override = Some(read_u64(payload, 0));
            state.original_size_override = Some(read_u64(payload, 8));
        }
        0x50 => {
            if payload.len() < 2 {
                return Err(invalid(
                    "Unix permission header payload is shorter than two bytes",
                ));
            }
            state.unix_permissions = Some(read_u16(payload, 0));
        }
        0x51 => {
            if payload.len() < 4 {
                return Err(invalid(
                    "Unix UID/GID header payload is shorter than four bytes",
                ));
            }
            state.unix_gid = Some(read_u16(payload, 0));
            state.unix_uid = Some(read_u16(payload, 2));
        }
        0x54 => {
            if payload.len() < 4 {
                return Err(invalid(
                    "Unix timestamp header payload is shorter than four bytes",
                ));
            }
            state.timestamp = Some(LhaTimestamp::Unix(read_u32(payload, 0)));
        }
        // Comments, names of users/groups, Windows timestamps, DOS
        // attributes and unknown/vendor headers are skipped with bounds; the
        // block itself remains visible in `extended_headers`.
        _ => {}
    }
    Ok(())
}

fn validate_common_crc(
    header: &[u8],
    extra: &ExtraState,
    cursor: u64,
    id: Option<EntryId>,
) -> Result<Option<u16>, LhaError> {
    let Some((crc_offset, stored)) = extra.common_crc else {
        return Ok(None);
    };
    let Some(end) = crc_offset.checked_add(2) else {
        return Err(LhaError::invalid("header CRC offset overflows", cursor, id));
    };
    if end > header.len() {
        return Err(LhaError::invalid(
            "common header CRC field lies outside the header",
            cursor,
            id,
        ));
    }
    let mut state = Crc16::new();
    state.update(&header[..crc_offset]);
    state.update(&[0u8, 0u8]);
    state.update(&header[end..]);
    let computed = state.finalize();
    if computed != stored {
        return Err(LhaError::new(
            LhaErrorKind::HeaderCrcMismatch { stored, computed },
            Some(cursor + crc_offset as u64),
            id,
        ));
    }
    Ok(Some(stored))
}

#[allow(clippy::too_many_arguments)]
fn resolve_name(
    level: u8,
    base_name: Vec<u8>,
    filename: Option<Vec<u8>>,
    dirname: Option<Vec<u8>>,
    limits: &LhaLimits,
    cursor: u64,
    id: EntryId,
) -> Result<Vec<u8>, LhaError> {
    let mut name = if level == 2 {
        filename.unwrap_or_default()
    } else {
        // Level 1 extended filename/path blocks override the base pathname
        // when present; otherwise the base pathname is kept as stored.
        filename.unwrap_or(base_name)
    };
    if let Some(dir) = dirname {
        let needed = dir
            .len()
            .checked_add(1)
            .and_then(|value| value.checked_add(name.len()))
            .ok_or_else(|| {
                LhaError::limit("name", limits.max_name_bytes as u64, cursor, Some(id))
            })?;
        let max_needed = limits.max_name_bytes.checked_add(1).ok_or_else(|| {
            LhaError::limit("name", limits.max_name_bytes as u64, cursor, Some(id))
        })?;
        if needed > max_needed {
            return Err(LhaError::limit(
                "name",
                limits.max_name_bytes as u64,
                cursor,
                Some(id),
            ));
        }
        let mut combined = Vec::new();
        combined
            .try_reserve_exact(needed)
            .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
        combined.extend_from_slice(&dir);
        for byte in &mut combined {
            if *byte == 0xFF {
                *byte = b'/';
            }
        }
        if !combined.is_empty() && !combined.ends_with(b"/") {
            combined.push(b'/');
        }
        combined.extend_from_slice(&name);
        name = combined;
    }
    if name.len() > limits.max_name_bytes {
        return Err(LhaError::limit(
            "name",
            limits.max_name_bytes as u64,
            cursor,
            Some(id),
        ));
    }
    Ok(name)
}

fn classify_entry(method: LhaMethod, raw_name: &[u8], unix_permissions: Option<u16>) -> EntryKind {
    let file_type = unix_permissions.unwrap_or(0) & 0o170000;
    if method == LhaMethod::Directory {
        return if file_type == 0o120000 {
            EntryKind::Symlink
        } else {
            EntryKind::Directory
        };
    }
    match file_type {
        0o120000 => EntryKind::Symlink,
        0o040000 => EntryKind::Directory,
        0 | 0o100000 => {
            if raw_name.ends_with(b"/") || raw_name.ends_with(b"\\") {
                EntryKind::Directory
            } else {
                EntryKind::File
            }
        }
        _ => EntryKind::Special,
    }
}

fn copy_bytes(bytes: &[u8], cursor: u64, id: Option<EntryId>) -> Result<Vec<u8>, LhaError> {
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(bytes.len())
        .map_err(|_| LhaError::allocation(cursor, id))?;
    owned.extend_from_slice(bytes);
    Ok(owned)
}

fn strip_trailing_nul(bytes: &[u8], cursor: u64, id: EntryId) -> Result<Vec<u8>, LhaError> {
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    copy_bytes(bytes, cursor, Some(id))
}

fn method_id(header: &[u8]) -> [u8; LHA_METHOD_ID_LEN] {
    let mut id = [0u8; LHA_METHOD_ID_LEN];
    id.copy_from_slice(&header[2..7]);
    id
}

fn read_exact(
    input: &dyn ArchiveInput,
    offset: u64,
    buffer: &mut [u8],
    id: Option<EntryId>,
) -> Result<(), LhaError> {
    input.read_exact_at(offset, buffer).map_err(|error| {
        LhaError::new(
            LhaErrorKind::Io {
                offset: error.offset,
                message: error.message,
            },
            Some(offset),
            id,
        )
    })
}

fn remaining_is_zero(
    input: &dyn ArchiveInput,
    start: u64,
    file_len: u64,
) -> Result<bool, LhaError> {
    let mut offset = start;
    let mut buffer = [0u8; 4096];
    while offset < file_len {
        let take = usize::try_from((file_len - offset).min(buffer.len() as u64)).map_err(|_| {
            LhaError::new(
                LhaErrorKind::InvalidDataRange("trailing range is not addressable"),
                Some(offset),
                None,
            )
        })?;
        read_exact(input, offset, &mut buffer[..take], None)?;
        if buffer[..take].iter().any(|&byte| byte != 0) {
            return Ok(false);
        }
        offset += take as u64;
    }
    Ok(true)
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}
