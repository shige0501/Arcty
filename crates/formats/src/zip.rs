//! ZIP32 single-volume index parser.

use std::fmt;

use arcty_codecs::crc32::crc32;

use crate::error::{FormatError, FormatErrorKind};
use crate::input::ArchiveInput;
use crate::range::ByteRange;

const EOCD_SIG: u32 = 0x0605_4B50;
const CENTRAL_SIG: u32 = 0x0201_4B50;
const LOCAL_SIG: u32 = 0x0403_4B50;
const DESCRIPTOR_SIG: u32 = 0x0807_4B50;
const EOCD_MIN_SIZE: usize = 22;
const MAX_COMMENT_SIZE: usize = 65_535;
const EOCD_SEARCH_WINDOW: usize = EOCD_MIN_SIZE + MAX_COMMENT_SIZE;
const CENTRAL_FIXED_SIZE: usize = 46;
const LOCAL_FIXED_SIZE: usize = 30;
const ZIP64_EXTRA_ID: u16 = 0x0001;
const UNICODE_PATH_EXTRA_ID: u16 = 0x7075;
const ZIP64_SENTINEL_16: u16 = 0xFFFF;
const ZIP64_SENTINEL_32: u32 = 0xFFFF_FFFF;

/// Session-local identifier of an archive entry. IDs are dense, zero-based
/// positions in central-directory order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId(pub u32);

impl fmt::Display for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Compression method as declared by the archive. Unsupported methods are
/// retained so planning can fail explicitly instead of hiding the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompressionMethod {
    Store,
    Deflate,
    Gzip,
    Lha([u8; 5]),
    SevenZip(u64),
    Rar(u8),
    Other(u16),
}

impl CompressionMethod {
    pub const fn from_u16(raw: u16) -> Self {
        match raw {
            0 => Self::Store,
            8 => Self::Deflate,
            other => Self::Other(other),
        }
    }

    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Store => 0,
            Self::Deflate => 8,
            Self::Gzip | Self::Lha(_) | Self::SevenZip(_) | Self::Rar(_) => u16::MAX,
            Self::Other(other) => other,
        }
    }
}

impl fmt::Display for CompressionMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store => f.write_str("store"),
            Self::Deflate => f.write_str("deflate"),
            Self::Gzip => f.write_str("gzip"),
            Self::Lha(method) => write!(f, "{}", String::from_utf8_lossy(method)),
            Self::SevenZip(0) => f.write_str("copy"),
            Self::SevenZip(id) => write!(f, "7z-{id:x}"),
            Self::Rar(0) => f.write_str("rar-store"),
            Self::Rar(method) => write!(f, "rar-m{method}"),
            Self::Other(raw) => write!(f, "method-{raw}"),
        }
    }
}

/// Entry kind derived from the name and platform attributes. Only `File` is
/// extractable; links and special nodes are never recreated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Special,
}

/// Encoding hint carried by the ZIP general-purpose flags and raw name bytes.
/// Actual legacy decoding is an extraction-policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameEncoding {
    Ascii,
    Utf8,
    Unknown,
}

/// Why an Info-ZIP Unicode Path extra field was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnicodePathIssue {
    Malformed,
    UnsupportedVersion(u8),
    NameCrcMismatch { expected: u32, actual: u32 },
    InvalidUtf8,
    EmptyName,
    Duplicate,
}

/// Validation state of the Info-ZIP Unicode Path extra field (0x7075).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnicodePathState {
    Absent,
    Valid(Vec<u8>),
    Invalid(UnicodePathIssue),
}

/// How the local data was followed by an optional data descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorKind {
    None,
    WithSignature,
    WithoutSignature,
}

/// Parsed metadata for one archive entry. No name is decoded into an output
/// path here, and no compressed data has been decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub id: EntryId,
    pub raw_name: Vec<u8>,
    pub name_encoding: NameEncoding,
    pub unicode_path: UnicodePathState,
    pub method: CompressionMethod,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    pub data_range: ByteRange,
    pub descriptor_kind: DescriptorKind,
    pub kind: EntryKind,
    pub external_attributes: u32,
    pub version_made_by: u16,
    /// True when `data_range` already points at decoded bytes in a normalized
    /// input buffer (TAR/GZIP/LHA/7z/RAR adapters). ZIP entries are false.
    pub decoded: bool,
    /// True when `crc32` is an integrity value supplied by the archive format.
    /// TAR, for example, has no per-entry checksum and sets this to false.
    pub has_integrity: bool,
}

/// Resource limits applied before allocating index storage.
#[derive(Debug, Clone)]
pub struct IndexLimits {
    pub max_entries: usize,
    pub max_metadata_bytes: u64,
    pub max_name_bytes: usize,
    pub max_extra_bytes: usize,
    pub max_comment_bytes: usize,
    /// Memory cap for normalized non-ZIP archive payloads in this initial
    /// multi-format implementation.
    pub max_normalized_bytes: u64,
}

impl Default for IndexLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_metadata_bytes: 16 * 1024 * 1024,
            max_name_bytes: 4096,
            max_extra_bytes: usize::from(u16::MAX),
            max_comment_bytes: usize::from(u16::MAX),
            max_normalized_bytes: 512 * 1024 * 1024,
        }
    }
}

/// Fully validated, immutable archive index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveIndex {
    entries: Vec<ArchiveEntry>,
}

impl ArchiveIndex {
    /// Build an index from already-normalized entries whose data ranges point
    /// into a decoded input buffer supplied by the caller. The archive facade
    /// uses this for non-ZIP adapters after validating and bounding them.
    #[doc(hidden)]
    pub fn from_normalized_entries(entries: Vec<ArchiveEntry>) -> Self {
        Self { entries }
    }

    /// Parse and validate a ZIP32 archive from a repeatable input adapter.
    pub fn parse_zip(input: &dyn ArchiveInput, limits: &IndexLimits) -> Result<Self, FormatError> {
        let file_len = input.len();
        if file_len < EOCD_MIN_SIZE as u64 {
            return Err(FormatError::invalid(
                "end of central directory not found",
                Some(0),
            ));
        }
        let search_start = file_len.saturating_sub(EOCD_SEARCH_WINDOW as u64);
        let window_len = usize::try_from(file_len - search_start).map_err(|_| {
            FormatError::invalid(
                "end-of-central-directory window is not addressable",
                Some(search_start),
            )
        })?;
        let mut window = vec![0u8; window_len];
        read_exact(input, search_start, &mut window)?;

        let mut candidates = Vec::new();
        for relative in 0..=window_len - EOCD_MIN_SIZE {
            if read_u32(&window, relative) == EOCD_SIG {
                let comment_len = usize::from(read_u16(&window, relative + 20));
                let candidate_end = search_start
                    .checked_add(relative as u64)
                    .and_then(|end| end.checked_add(EOCD_MIN_SIZE as u64 + comment_len as u64));
                if candidate_end == Some(file_len) {
                    candidates.push((relative, comment_len));
                }
            }
        }
        let (relative, comment_len) = match candidates.as_slice() {
            [] => {
                return Err(FormatError::invalid(
                    "end of central directory not found",
                    Some(file_len),
                ));
            }
            [(relative, comment_len)] => (*relative, *comment_len),
            _ => {
                return Err(FormatError::invalid(
                    "ambiguous end of central directory candidates",
                    Some(search_start + candidates.last().map_or(0, |c| c.0) as u64),
                ));
            }
        };
        if comment_len > limits.max_comment_bytes {
            return Err(FormatError::new(
                FormatErrorKind::LimitExceeded {
                    resource: "comment",
                    limit: limits.max_comment_bytes as u64,
                },
                Some(search_start + relative as u64),
                None,
            ));
        }
        let eocd = &window[relative..relative + EOCD_MIN_SIZE];
        let eocd_offset = search_start + relative as u64;
        let disk_number = read_u16(eocd, 4);
        let cd_start_disk = read_u16(eocd, 6);
        let entries_on_disk = read_u16(eocd, 8);
        let entries_total = read_u16(eocd, 10);
        let cd_size_raw = read_u32(eocd, 12);
        let cd_offset_raw = read_u32(eocd, 16);

        if disk_number == ZIP64_SENTINEL_16
            || cd_start_disk == ZIP64_SENTINEL_16
            || entries_on_disk == ZIP64_SENTINEL_16
            || entries_total == ZIP64_SENTINEL_16
            || cd_size_raw == ZIP64_SENTINEL_32
            || cd_offset_raw == ZIP64_SENTINEL_32
        {
            return Err(FormatError::new(
                FormatErrorKind::UnsupportedZip64,
                Some(eocd_offset),
                None,
            ));
        }
        if disk_number != 0 || cd_start_disk != 0 || entries_on_disk != entries_total {
            return Err(FormatError::new(
                FormatErrorKind::MultiDiskUnsupported,
                Some(eocd_offset),
                None,
            ));
        }
        let entry_count = usize::from(entries_total);
        if entry_count > limits.max_entries {
            return Err(FormatError::new(
                FormatErrorKind::LimitExceeded {
                    resource: "entries",
                    limit: limits.max_entries as u64,
                },
                Some(eocd_offset),
                None,
            ));
        }
        let cd_size = u64::from(cd_size_raw);
        let cd_offset = u64::from(cd_offset_raw);
        if cd_size > limits.max_metadata_bytes {
            return Err(FormatError::new(
                FormatErrorKind::LimitExceeded {
                    resource: "metadata",
                    limit: limits.max_metadata_bytes,
                },
                Some(eocd_offset),
                None,
            ));
        }
        let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
            FormatError::invalid("central directory range overflows", Some(eocd_offset))
        })?;
        if cd_end != eocd_offset {
            return Err(FormatError::invalid(
                "central directory range does not meet the EOCD record",
                Some(cd_offset),
            ));
        }
        let minimum_cd_size = (entry_count as u64)
            .checked_mul(CENTRAL_FIXED_SIZE as u64)
            .ok_or_else(|| {
                FormatError::invalid("central directory size overflows", Some(eocd_offset))
            })?;
        if minimum_cd_size > cd_size {
            return Err(FormatError::invalid(
                "central directory is too small for its entry count",
                Some(cd_offset),
            ));
        }

        let mut entries = Vec::with_capacity(entry_count);
        let mut cursor = cd_offset;
        let mut metadata_used = 0u64;
        for index in 0..entry_count {
            let id = EntryId(index as u32);
            let fixed_end = cursor
                .checked_add(CENTRAL_FIXED_SIZE as u64)
                .ok_or_else(|| {
                    FormatError::invalid_entry(
                        "central directory offset overflows",
                        Some(cursor),
                        id,
                    )
                })?;
            if fixed_end > cd_end {
                return Err(FormatError::invalid_entry(
                    "central directory is truncated before the declared entry count",
                    Some(cursor),
                    id,
                ));
            }
            let mut fixed = [0u8; CENTRAL_FIXED_SIZE];
            read_exact(input, cursor, &mut fixed)?;
            if read_u32(&fixed, 0) != CENTRAL_SIG {
                return Err(FormatError::invalid_entry(
                    "central directory entry signature mismatch",
                    Some(cursor),
                    id,
                ));
            }
            let version_made_by = read_u16(&fixed, 4);
            let flags = read_u16(&fixed, 8);
            let method_raw = read_u16(&fixed, 10);
            let crc = read_u32(&fixed, 16);
            let compressed_raw = read_u32(&fixed, 20);
            let uncompressed_raw = read_u32(&fixed, 24);
            let name_len = usize::from(read_u16(&fixed, 28));
            let extra_len = usize::from(read_u16(&fixed, 30));
            let comment_len = usize::from(read_u16(&fixed, 32));
            let disk_start = read_u16(&fixed, 34);
            let external_attributes = read_u32(&fixed, 38);
            let local_offset_raw = read_u32(&fixed, 42);

            if compressed_raw == ZIP64_SENTINEL_32
                || uncompressed_raw == ZIP64_SENTINEL_32
                || local_offset_raw == ZIP64_SENTINEL_32
            {
                return Err(FormatError::new(
                    FormatErrorKind::UnsupportedZip64,
                    Some(cursor),
                    Some(id),
                ));
            }
            if disk_start != 0 {
                return Err(FormatError::new(
                    FormatErrorKind::MultiDiskUnsupported,
                    Some(cursor),
                    Some(id),
                ));
            }
            if name_len == 0 {
                return Err(FormatError::invalid_entry(
                    "entry name is empty",
                    Some(cursor),
                    id,
                ));
            }
            if name_len > limits.max_name_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "name",
                        limit: limits.max_name_bytes as u64,
                    },
                    Some(cursor),
                    Some(id),
                ));
            }
            if extra_len > limits.max_extra_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "extra",
                        limit: limits.max_extra_bytes as u64,
                    },
                    Some(cursor),
                    Some(id),
                ));
            }
            if comment_len > limits.max_comment_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "comment",
                        limit: limits.max_comment_bytes as u64,
                    },
                    Some(cursor),
                    Some(id),
                ));
            }
            let variable_len = name_len
                .checked_add(extra_len)
                .and_then(|value| value.checked_add(comment_len))
                .ok_or_else(|| {
                    FormatError::invalid_entry(
                        "central directory variable fields overflow",
                        Some(cursor),
                        id,
                    )
                })?;
            let variable_start = fixed_end;
            let variable_end =
                variable_start
                    .checked_add(variable_len as u64)
                    .ok_or_else(|| {
                        FormatError::invalid_entry(
                            "central directory variable fields overflow",
                            Some(cursor),
                            id,
                        )
                    })?;
            if variable_end > cd_end {
                return Err(FormatError::invalid_entry(
                    "central directory variable fields exceed the directory",
                    Some(cursor),
                    id,
                ));
            }
            metadata_used = metadata_used
                .checked_add(variable_len as u64)
                .ok_or_else(|| {
                    FormatError::new(
                        FormatErrorKind::LimitExceeded {
                            resource: "metadata",
                            limit: limits.max_metadata_bytes,
                        },
                        Some(cursor),
                        Some(id),
                    )
                })?;
            if metadata_used > limits.max_metadata_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "metadata",
                        limit: limits.max_metadata_bytes,
                    },
                    Some(cursor),
                    Some(id),
                ));
            }
            let mut variable = vec![0u8; variable_len];
            read_exact(input, variable_start, &mut variable)?;
            let raw_name = variable[..name_len].to_vec();
            let extra = &variable[name_len..name_len + extra_len];
            let unicode_path = parse_central_extra(extra, &raw_name, cursor, id)?;
            let name_encoding = if flags & 0x0800 != 0 {
                NameEncoding::Utf8
            } else if raw_name.is_ascii() {
                NameEncoding::Ascii
            } else {
                NameEncoding::Unknown
            };
            let kind = classify_entry(version_made_by, external_attributes, &raw_name);
            entries.push(ArchiveEntry {
                id,
                raw_name,
                name_encoding,
                unicode_path,
                method: CompressionMethod::from_u16(method_raw),
                flags,
                crc32: crc,
                compressed_size: u64::from(compressed_raw),
                uncompressed_size: u64::from(uncompressed_raw),
                local_header_offset: u64::from(local_offset_raw),
                data_range: ByteRange { offset: 0, len: 0 },
                descriptor_kind: DescriptorKind::None,
                kind,
                external_attributes,
                version_made_by,
                decoded: false,
                has_integrity: true,
            });
            cursor = variable_end;
        }
        if cursor != cd_end {
            return Err(FormatError::invalid(
                "central directory has bytes beyond the declared entry count",
                Some(cursor),
            ));
        }

        let cd_range = ByteRange::new(cd_offset, cd_size).ok_or_else(|| {
            FormatError::invalid("central directory range overflows", Some(cd_offset))
        })?;
        let eocd_range = ByteRange::new(eocd_offset, file_len - eocd_offset)
            .ok_or_else(|| FormatError::invalid("EOCD range overflows", Some(eocd_offset)))?;
        let mut records = Vec::with_capacity(entries.len());
        for entry in &mut entries {
            let local_offset = entry.local_header_offset;
            let local_fixed_end = local_offset
                .checked_add(LOCAL_FIXED_SIZE as u64)
                .ok_or_else(|| {
                    FormatError::invalid_entry(
                        "local header offset overflows",
                        Some(local_offset),
                        entry.id,
                    )
                })?;
            if local_fixed_end > cd_offset {
                return Err(FormatError::invalid_entry(
                    "local header is outside the data area before the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let mut fixed = [0u8; LOCAL_FIXED_SIZE];
            read_exact(input, local_offset, &mut fixed)?;
            if read_u32(&fixed, 0) != LOCAL_SIG {
                return Err(FormatError::invalid_entry(
                    "local header signature mismatch",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let local_flags = read_u16(&fixed, 6);
            let local_method = read_u16(&fixed, 8);
            let local_crc = read_u32(&fixed, 14);
            let local_compressed = read_u32(&fixed, 18);
            let local_uncompressed = read_u32(&fixed, 22);
            let local_name_len = usize::from(read_u16(&fixed, 26));
            let local_extra_len = usize::from(read_u16(&fixed, 28));
            if local_flags != entry.flags || local_method != entry.method.as_u16() {
                return Err(FormatError::invalid_entry(
                    "local header flags or method disagree with the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let descriptor_present = local_flags & 0x0008 != 0;
            let local_values_ok = if descriptor_present {
                (local_crc == 0 || local_crc == entry.crc32)
                    && (local_compressed == 0
                        || u64::from(local_compressed) == entry.compressed_size)
                    && (local_uncompressed == 0
                        || u64::from(local_uncompressed) == entry.uncompressed_size)
            } else {
                local_crc == entry.crc32
                    && u64::from(local_compressed) == entry.compressed_size
                    && u64::from(local_uncompressed) == entry.uncompressed_size
            };
            if !local_values_ok {
                return Err(FormatError::invalid_entry(
                    "local header CRC or sizes disagree with the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            if local_name_len != entry.raw_name.len() {
                return Err(FormatError::invalid_entry(
                    "local header name length disagrees with the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            if local_extra_len > limits.max_extra_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "extra",
                        limit: limits.max_extra_bytes as u64,
                    },
                    Some(local_offset),
                    Some(entry.id),
                ));
            }
            metadata_used = metadata_used
                .checked_add(local_extra_len as u64)
                .ok_or_else(|| {
                    FormatError::new(
                        FormatErrorKind::LimitExceeded {
                            resource: "metadata",
                            limit: limits.max_metadata_bytes,
                        },
                        Some(local_offset),
                        Some(entry.id),
                    )
                })?;
            if metadata_used > limits.max_metadata_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "metadata",
                        limit: limits.max_metadata_bytes,
                    },
                    Some(local_offset),
                    Some(entry.id),
                ));
            }
            let variable_len = local_name_len.checked_add(local_extra_len).ok_or_else(|| {
                FormatError::invalid_entry(
                    "local variable fields overflow",
                    Some(local_offset),
                    entry.id,
                )
            })?;
            let data_offset = local_fixed_end
                .checked_add(variable_len as u64)
                .ok_or_else(|| {
                    FormatError::invalid_entry(
                        "local data offset overflows",
                        Some(local_offset),
                        entry.id,
                    )
                })?;
            if data_offset > cd_offset {
                return Err(FormatError::invalid_entry(
                    "local variable fields exceed the data area",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let mut variable = vec![0u8; variable_len];
            read_exact(input, local_fixed_end, &mut variable)?;
            if variable[..local_name_len] != entry.raw_name[..] {
                return Err(FormatError::invalid_entry(
                    "local header name disagrees with the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            validate_extra_structure(&variable[local_name_len..], local_offset, entry.id, true)?;
            let data_range =
                ByteRange::new(data_offset, entry.compressed_size).ok_or_else(|| {
                    FormatError::invalid_entry(
                        "compressed data range overflows",
                        Some(data_offset),
                        entry.id,
                    )
                })?;
            if data_range.end() > cd_offset {
                return Err(FormatError::invalid_entry(
                    "compressed data extends outside the input or into the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let (descriptor_kind, record_end) = if descriptor_present {
                parse_data_descriptor(input, data_range.end(), cd_offset, entry)?
            } else {
                (DescriptorKind::None, data_range.end())
            };
            let record_len = record_end.checked_sub(local_offset).ok_or_else(|| {
                FormatError::invalid_entry(
                    "entry record range underflows",
                    Some(local_offset),
                    entry.id,
                )
            })?;
            let record_range = ByteRange::new(local_offset, record_len).ok_or_else(|| {
                FormatError::invalid_entry(
                    "entry record range overflows",
                    Some(local_offset),
                    entry.id,
                )
            })?;
            if record_range.overlaps(&cd_range) || record_range.overlaps(&eocd_range) {
                return Err(FormatError::invalid_entry(
                    "entry record overlaps archive management records",
                    Some(local_offset),
                    entry.id,
                ));
            }
            if entry.method == CompressionMethod::Store
                && entry.compressed_size != entry.uncompressed_size
            {
                return Err(FormatError::invalid_entry(
                    "stored entry has different compressed and uncompressed sizes",
                    Some(local_offset),
                    entry.id,
                ));
            }
            entry.data_range = data_range;
            entry.descriptor_kind = descriptor_kind;
            records.push((record_range, entry.id));
        }
        records.sort_by_key(|(range, _)| range.offset());
        for pair in records.windows(2) {
            if pair[0].0.overlaps(&pair[1].0) {
                return Err(FormatError::invalid_entry(
                    "entry records overlap another entry",
                    Some(pair[1].0.offset()),
                    pair[1].1,
                ));
            }
        }
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    pub fn entry(&self, id: EntryId) -> Option<&ArchiveEntry> {
        self.entries.get(id.0 as usize)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn parse_data_descriptor(
    input: &dyn ArchiveInput,
    descriptor_start: u64,
    data_area_end: u64,
    entry: &ArchiveEntry,
) -> Result<(DescriptorKind, u64), FormatError> {
    let available = data_area_end.saturating_sub(descriptor_start);
    if available < 12 {
        return Err(FormatError::invalid_entry(
            "data descriptor is truncated",
            Some(descriptor_start),
            entry.id,
        ));
    }
    let read_len = usize::try_from(available.min(16)).map_err(|_| {
        FormatError::invalid_entry(
            "data descriptor length is not addressable",
            Some(descriptor_start),
            entry.id,
        )
    })?;
    let mut bytes = vec![0u8; read_len];
    read_exact(input, descriptor_start, &mut bytes)?;

    let crc_expected = entry.crc32;
    let compressed_expected = u32::try_from(entry.compressed_size).map_err(|_| {
        FormatError::new(
            FormatErrorKind::UnsupportedZip64,
            Some(descriptor_start),
            Some(entry.id),
        )
    })?;
    let uncompressed_expected = u32::try_from(entry.uncompressed_size).map_err(|_| {
        FormatError::new(
            FormatErrorKind::UnsupportedZip64,
            Some(descriptor_start),
            Some(entry.id),
        )
    })?;
    let without_signature = read_u32(&bytes, 0) == crc_expected
        && read_u32(&bytes, 4) == compressed_expected
        && read_u32(&bytes, 8) == uncompressed_expected;
    let with_signature = bytes.len() >= 16
        && read_u32(&bytes, 0) == DESCRIPTOR_SIG
        && read_u32(&bytes, 4) == crc_expected
        && read_u32(&bytes, 8) == compressed_expected
        && read_u32(&bytes, 12) == uncompressed_expected;
    match (with_signature, without_signature) {
        (true, false) => Ok((DescriptorKind::WithSignature, descriptor_start + 16)),
        (false, true) => Ok((DescriptorKind::WithoutSignature, descriptor_start + 12)),
        (true, true) => Err(FormatError::invalid_entry(
            "ambiguous data descriptor: both signed and unsigned candidates match",
            Some(descriptor_start),
            entry.id,
        )),
        (false, false) => Err(FormatError::invalid_entry(
            "data descriptor does not match the central directory values",
            Some(descriptor_start),
            entry.id,
        )),
    }
}

fn parse_central_extra(
    extra: &[u8],
    raw_name: &[u8],
    offset: u64,
    entry: EntryId,
) -> Result<UnicodePathState, FormatError> {
    validate_extra_structure(extra, offset, entry, true)?;
    let mut unicode_path = UnicodePathState::Absent;
    let mut cursor = 0usize;
    while cursor < extra.len() {
        let id = read_u16(extra, cursor);
        let len = usize::from(read_u16(extra, cursor + 2));
        let data_start = cursor + 4;
        let data = &extra[data_start..data_start + len];
        if id == UNICODE_PATH_EXTRA_ID {
            let candidate = parse_unicode_path(data, raw_name);
            unicode_path = match unicode_path {
                UnicodePathState::Absent => candidate,
                _ => UnicodePathState::Invalid(UnicodePathIssue::Duplicate),
            };
        }
        cursor = data_start + len;
    }
    Ok(unicode_path)
}

fn validate_extra_structure(
    extra: &[u8],
    offset: u64,
    entry: EntryId,
    reject_zip64: bool,
) -> Result<(), FormatError> {
    let mut cursor = 0usize;
    while cursor < extra.len() {
        if extra.len() - cursor < 4 {
            return Err(FormatError::invalid_entry(
                "truncated extra-field header",
                Some(offset),
                entry,
            ));
        }
        let id = read_u16(extra, cursor);
        let len = usize::from(read_u16(extra, cursor + 2));
        let end = cursor
            .checked_add(4)
            .and_then(|value| value.checked_add(len))
            .ok_or_else(|| {
                FormatError::invalid_entry("extra-field length overflows", Some(offset), entry)
            })?;
        if end > extra.len() {
            return Err(FormatError::invalid_entry(
                "truncated extra-field payload",
                Some(offset),
                entry,
            ));
        }
        if reject_zip64 && id == ZIP64_EXTRA_ID {
            return Err(FormatError::new(
                FormatErrorKind::UnsupportedZip64,
                Some(offset),
                Some(entry),
            ));
        }
        cursor = end;
    }
    Ok(())
}

fn parse_unicode_path(data: &[u8], raw_name: &[u8]) -> UnicodePathState {
    if data.len() < 5 {
        return UnicodePathState::Invalid(UnicodePathIssue::Malformed);
    }
    let version = data[0];
    if version != 1 {
        return UnicodePathState::Invalid(UnicodePathIssue::UnsupportedVersion(version));
    }
    let expected = read_u32(data, 1);
    let actual = crc32(raw_name);
    if expected != actual {
        return UnicodePathState::Invalid(UnicodePathIssue::NameCrcMismatch { expected, actual });
    }
    let name = &data[5..];
    if name.is_empty() {
        return UnicodePathState::Invalid(UnicodePathIssue::EmptyName);
    }
    if std::str::from_utf8(name).is_err() {
        return UnicodePathState::Invalid(UnicodePathIssue::InvalidUtf8);
    }
    UnicodePathState::Valid(name.to_vec())
}

fn classify_entry(version_made_by: u16, external_attributes: u32, raw_name: &[u8]) -> EntryKind {
    if raw_name.ends_with(b"/") {
        return EntryKind::Directory;
    }
    let host = (version_made_by >> 8) as u8;
    let unix_host = host == 3 || host == 19;
    let mode = external_attributes >> 16;
    let file_type = mode & 0o170_000;
    if unix_host && file_type != 0 {
        return match file_type {
            0o100_000 => EntryKind::File,
            0o040_000 => EntryKind::Directory,
            0o120_000 => EntryKind::Symlink,
            _ => EntryKind::Special,
        };
    }
    if external_attributes & 0x10 != 0 {
        EntryKind::Directory
    } else {
        EntryKind::File
    }
}

fn read_exact(input: &dyn ArchiveInput, offset: u64, buffer: &mut [u8]) -> Result<(), FormatError> {
    input.read_exact_at(offset, buffer).map_err(|error| {
        FormatError::new(
            FormatErrorKind::Io {
                offset: error.offset,
                message: error.message,
            },
            Some(offset),
            None,
        )
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::BytesInput;

    #[test]
    fn data_descriptor_matching_both_candidate_shapes_is_rejected_as_ambiguous() {
        let signature = DESCRIPTOR_SIG.to_le_bytes();
        let mut bytes = Vec::new();
        for _ in 0..4 {
            bytes.extend_from_slice(&signature);
        }
        let entry = ArchiveEntry {
            id: EntryId(0),
            raw_name: b"a".to_vec(),
            name_encoding: NameEncoding::Ascii,
            unicode_path: UnicodePathState::Absent,
            method: CompressionMethod::Store,
            flags: 0x0008,
            crc32: DESCRIPTOR_SIG,
            compressed_size: u64::from(DESCRIPTOR_SIG),
            uncompressed_size: u64::from(DESCRIPTOR_SIG),
            local_header_offset: 0,
            data_range: ByteRange { offset: 0, len: 0 },
            descriptor_kind: DescriptorKind::None,
            kind: EntryKind::File,
            external_attributes: 0,
            version_made_by: 0,
            decoded: false,
            has_integrity: true,
        };
        let error = parse_data_descriptor(&BytesInput::new(bytes), 0, 16, &entry).unwrap_err();
        assert!(matches!(
            error.kind,
            FormatErrorKind::InvalidHeader(reason) if reason.contains("ambiguous")
        ));
    }
}
