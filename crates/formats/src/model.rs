//! Shared archive metadata and method model used by all format readers.

use std::fmt;

use crate::range::ByteRange;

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
    Deflate64,
    Bzip2,
    Lzma,
    Xz,
    Zstd,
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
            9 => Self::Deflate64,
            12 => Self::Bzip2,
            14 => Self::Lzma,
            95 => Self::Xz,
            93 | 20 => Self::Zstd,
            other => Self::Other(other),
        }
    }

    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Store => 0,
            Self::Deflate => 8,
            Self::Deflate64 => 9,
            Self::Bzip2 => 12,
            Self::Lzma => 14,
            Self::Xz => 95,
            Self::Zstd => 93,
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
            Self::Deflate64 => f.write_str("deflate64"),
            Self::Bzip2 => f.write_str("bzip2"),
            Self::Lzma => f.write_str("lzma"),
            Self::Xz => f.write_str("xz"),
            Self::Zstd => f.write_str("zstd"),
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
    /// True when the central header used ZIP64 sentinels or a ZIP64 extra field.
    pub zip64: bool,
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
    /// Optional password bytes (UTF-16LE) for encrypted formats such as 7zAES.
    pub password: Option<Vec<u8>>,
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
            password: None,
        }
    }
}

/// Fully validated, immutable archive index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveIndex {
    pub(crate) entries: Vec<ArchiveEntry>,
}

impl ArchiveIndex {
    /// Build an index from already-normalized entries whose data ranges point
    /// into a decoded input buffer supplied by the caller. The archive facade
    /// uses this for non-ZIP adapters after validating and bounding them.
    #[doc(hidden)]
    pub fn from_normalized_entries(entries: Vec<ArchiveEntry>) -> Self {
        Self { entries }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_display_and_zip_numeric_mapping() {
        assert_eq!(CompressionMethod::from_u16(0), CompressionMethod::Store);
        assert_eq!(CompressionMethod::from_u16(8), CompressionMethod::Deflate);
        assert_eq!(CompressionMethod::from_u16(9), CompressionMethod::Deflate64);
        assert_eq!(CompressionMethod::from_u16(12), CompressionMethod::Bzip2);
        assert_eq!(CompressionMethod::from_u16(14), CompressionMethod::Lzma);
        assert_eq!(CompressionMethod::Store.as_u16(), 0);
        assert_eq!(CompressionMethod::Deflate.as_u16(), 8);
        assert_eq!(CompressionMethod::Deflate64.as_u16(), 9);
        assert_eq!(CompressionMethod::Deflate64.to_string(), "deflate64");
        assert_eq!(CompressionMethod::Other(12).as_u16(), 12);
        assert_eq!(CompressionMethod::Bzip2.as_u16(), 12);
        assert_eq!(CompressionMethod::Lzma.as_u16(), 14);
        assert_eq!(CompressionMethod::Lha(*b"-lh5-").to_string(), "-lh5-");
        assert_eq!(CompressionMethod::SevenZip(0).to_string(), "copy");
        assert_eq!(CompressionMethod::SevenZip(0x21).to_string(), "7z-21");
        assert_eq!(CompressionMethod::Rar(0).to_string(), "rar-store");
        assert_eq!(CompressionMethod::Rar(3).to_string(), "rar-m3");
        assert_eq!(CompressionMethod::Gzip.to_string(), "gzip");
    }

    #[test]
    fn default_limits_match_mobile_trial_values() {
        let limits = IndexLimits::default();
        assert_eq!(limits.max_entries, 10_000);
        assert_eq!(limits.max_metadata_bytes, 16 * 1024 * 1024);
        assert_eq!(limits.max_normalized_bytes, 512 * 1024 * 1024);
        let index = ArchiveIndex::from_normalized_entries(Vec::new());
        assert!(index.is_empty());
        assert_eq!(index.len(), 0);
        assert!(index.entry(EntryId(0)).is_none());
    }
}
