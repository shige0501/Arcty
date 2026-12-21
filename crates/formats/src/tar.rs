//! Streaming-friendly TAR parser for ustar archives, including the common GNU
//! long-name/long-link and POSIX pax extensions.
//!
//! The parser works on an in-memory byte slice, validates header checksums and
//! numeric fields, applies resource limits before allocating or accepting
//! declared data, and exposes raw name bytes and checked data ranges. It never
//! interprets a name as an output path and never touches the filesystem.

use std::fmt;
use std::ops::Range;

use crate::input::ArchiveInput;

pub use crate::zip::EntryKind;

const BLOCK_SIZE: usize = 512;

const NAME_OFFSET: usize = 0;
const NAME_LEN: usize = 100;
const MODE_OFFSET: usize = 100;
const MODE_LEN: usize = 8;
const UID_OFFSET: usize = 108;
const GID_OFFSET: usize = 116;
const SIZE_OFFSET: usize = 124;
const SIZE_LEN: usize = 12;
const MTIME_OFFSET: usize = 136;
const CHECKSUM_OFFSET: usize = 148;
const CHECKSUM_LEN: usize = 8;
const TYPEFLAG_OFFSET: usize = 156;
const LINKNAME_OFFSET: usize = 157;
const LINKNAME_LEN: usize = 100;
const MAGIC_OFFSET: usize = 257;
const MAGIC_LEN: usize = 6;
const PREFIX_OFFSET: usize = 345;
const PREFIX_LEN: usize = 155;
const POSIX_USTAR_MAGIC: &[u8; 6] = b"ustar\0";

/// Resource category reported by [`TarError::LimitExceeded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarResource {
    /// Number of archive entries returned by the parser.
    Entries,
    /// Cumulative payload bytes of GNU long-name/long-link and pax headers.
    MetadataBytes,
    /// Cumulative declared data bytes of returned archive entries.
    TotalDataBytes,
}

impl fmt::Display for TarResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entries => f.write_str("entries"),
            Self::MetadataBytes => f.write_str("metadata bytes"),
            Self::TotalDataBytes => f.write_str("total data bytes"),
        }
    }
}

/// Failure while parsing a TAR archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TarError {
    /// A header block was shorter than 512 bytes.
    TruncatedHeader {
        /// Offset of the incomplete header block.
        offset: usize,
        /// Number of input bytes available from `offset`.
        available: usize,
    },
    /// A header declared more data (or block padding) than the input contains.
    TruncatedData {
        /// Offset of the entry data, immediately after its header.
        offset: usize,
        /// Declared data size, or the padded extent when only padding is
        /// missing.
        declared: u64,
        /// Input bytes available from `offset`.
        available: u64,
    },
    /// The stored header checksum matched neither the unsigned nor the legacy
    /// signed byte sum.
    InvalidChecksum {
        /// Offset of the header block.
        offset: usize,
        /// Checksum stored in the header as an octal value.
        stored: u64,
        /// Sum treating every header byte as unsigned, with the checksum field
        /// replaced by spaces.
        unsigned: u32,
        /// Legacy sum treating header bytes as signed, with the checksum field
        /// replaced by spaces.
        signed: i64,
    },
    /// A numeric header field was not a valid, non-overflowing octal value.
    InvalidOctal {
        /// Offset of the offending byte (or field start on overflow).
        offset: usize,
        /// Name of the header field.
        field: &'static str,
    },
    /// The header or its metadata is structurally invalid.
    InvalidHeader {
        /// Offset of the header block or metadata payload.
        offset: usize,
        /// Short description of the problem.
        reason: &'static str,
    },
    /// A pax extended header record was malformed.
    InvalidPax {
        /// Offset of the malformed record or value.
        offset: usize,
        /// Short description of the problem.
        reason: &'static str,
    },
    /// A GNU sparse map, extent list, or real size was malformed.
    InvalidSparse {
        /// Offset of the sparse header or map that failed validation.
        offset: usize,
        /// Short description of the problem.
        reason: &'static str,
    },
    /// The input adapter failed while reading headers or metadata.
    Io { offset: u64, message: String },
    /// A configured resource limit would be exceeded.
    LimitExceeded {
        /// Which resource limit was hit.
        resource: TarResource,
        /// The configured limit.
        limit: u64,
    },
}

impl fmt::Display for TarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { offset, available } => write!(
                f,
                "truncated TAR header at offset {offset}: only {available} of {BLOCK_SIZE} bytes available"
            ),
            Self::TruncatedData {
                offset,
                declared,
                available,
            } => write!(
                f,
                "truncated TAR data at offset {offset}: declared {declared} bytes, {available} available"
            ),
            Self::InvalidChecksum {
                offset,
                stored,
                unsigned,
                signed,
            } => write!(
                f,
                "invalid TAR header checksum at offset {offset}: stored {stored:#o}, unsigned {unsigned:#o}, signed {signed}"
            ),
            Self::InvalidOctal { offset, field } => {
                write!(f, "invalid octal value in TAR {field} field at offset {offset}")
            }
            Self::InvalidHeader { offset, reason } => {
                write!(f, "invalid TAR header at offset {offset}: {reason}")
            }
            Self::InvalidPax { offset, reason } => {
                write!(f, "invalid pax extended header at offset {offset}: {reason}")
            }
            Self::InvalidSparse { offset, reason } => {
                write!(f, "invalid TAR sparse entry at offset {offset}: {reason}")
            }
            Self::Io { offset, message } => {
                write!(f, "TAR input I/O failed at offset {offset}: {message}")
            }
            Self::LimitExceeded { resource, limit } => {
                write!(f, "TAR limit exceeded for {resource} (limit {limit})")
            }
        }
    }
}

impl std::error::Error for TarError {}

/// Resource limits applied while parsing TAR metadata and declared data sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarLimits {
    /// Maximum number of returned entries. GNU/pax metadata headers do not
    /// count as entries.
    pub max_entries: usize,
    /// Maximum cumulative payload bytes of GNU long-name/long-link and pax
    /// extended headers.
    pub max_metadata_bytes: u64,
    /// Maximum cumulative declared data bytes of returned entries.
    pub max_total_data_bytes: u64,
}

impl Default for TarLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_metadata_bytes: 16 * 1024 * 1024,
            max_total_data_bytes: 1024 * 1024 * 1024,
        }
    }
}

/// One extent of a GNU sparse file: `length` stored bytes belong at logical
/// file offset `offset`. Bytes between extents are zero-filled holes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarSparseExtent {
    /// Logical offset in the expanded file.
    pub offset: u64,
    /// Number of stored bytes at `offset`.
    pub length: u64,
}

/// Validated GNU sparse map for one entry.
///
/// The extents are sorted, non-overlapping, and their lengths sum to the
/// number of stored payload bytes. Old GNU (`S`), pax 0.0/0.1, and pax 1.0
/// sparse headers are all normalized into this representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarSparseInfo {
    /// Stored extents in archive order.
    pub extents: Vec<TarSparseExtent>,
}

/// One parsed TAR entry. Names and link targets are raw bytes; path safety is
/// an extraction-policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    /// Effective raw name after applying ustar prefix, GNU long name, and pax
    /// `path` rules. No decoding, normalization, or safety filtering is done.
    pub raw_name: Vec<u8>,
    /// Effective raw link target after applying the ustar link-name field, GNU
    /// long link, and pax `linkpath` rules. Empty when the archive has none.
    pub link_name: Vec<u8>,
    /// Classified kind: regular file, directory, symlink, or special node.
    pub kind: EntryKind,
    /// Raw typeflag byte from the header (`0` includes legacy NUL typeflags).
    pub typeflag: u8,
    /// Permission and mode bits from the header.
    pub mode: u32,
    /// Numeric user identifier from the header.
    pub uid: u64,
    /// Numeric group identifier from the header.
    pub gid: u64,
    /// Modification time seconds from the header.
    pub mtime: u64,
    /// Effective logical data size after applying pax `size`. For a sparse
    /// entry this is the real (expanded) file size, including zero-filled
    /// holes, while `data_range` covers only the stored bytes.
    pub size: u64,
    /// Sparse extent map when this entry uses a GNU sparse format.
    pub sparse: Option<TarSparseInfo>,
    /// Offset of the 512-byte header block in the archive.
    pub header_offset: usize,
    /// Checked half-open range of this entry's data bytes in the archive.
    /// Padding after the data is not included.
    pub data_range: Range<usize>,
}

impl TarEntry {
    /// Borrow this entry's data from the archive bytes it was parsed from.
    /// Returns `None` if `archive` is not the archive or is too short.
    pub fn data<'a>(&self, archive: &'a [u8]) -> Option<&'a [u8]> {
        archive.get(self.data_range.clone())
    }

    /// True when this entry carries a GNU sparse map and must be expanded
    /// before its bytes are presented as file content.
    pub fn is_sparse(&self) -> bool {
        self.sparse.is_some()
    }

    /// Number of condensed payload bytes stored in the archive (excluding
    /// headers and, for pax 1.0, the in-band sparse map).
    pub fn stored_size(&self) -> u64 {
        self.data_range.end.saturating_sub(self.data_range.start) as u64
    }

    /// Expand the condensed `stored` bytes into the logical file content.
    ///
    /// Holes are zero-filled. `stored` must be exactly the bytes from
    /// [`Self::data_range`]. Returns an error for non-sparse entries, size
    /// mismatches, or outputs that cannot fit in memory.
    pub fn expand_sparse(&self, stored: &[u8]) -> Result<Vec<u8>, TarError> {
        let Some(sparse) = &self.sparse else {
            return Err(TarError::InvalidSparse {
                offset: self.header_offset,
                reason: "entry is not sparse",
            });
        };
        let invalid = |reason: &'static str| TarError::InvalidSparse {
            offset: self.header_offset,
            reason,
        };
        let total = usize::try_from(self.size).map_err(|_| invalid("sparse file is too large"))?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(total)
            .map_err(|_| invalid("sparse file is too large for memory"))?;
        output.resize(total, 0);
        let mut cursor = 0usize;
        for extent in &sparse.extents {
            let offset = usize::try_from(extent.offset)
                .map_err(|_| invalid("sparse extent is too large"))?;
            let length = usize::try_from(extent.length)
                .map_err(|_| invalid("sparse extent is too large"))?;
            let source_end = cursor
                .checked_add(length)
                .filter(|&end| end <= stored.len())
                .ok_or_else(|| invalid("stored sparse data is shorter than the map"))?;
            let target_end = offset
                .checked_add(length)
                .filter(|&end| end <= output.len())
                .ok_or_else(|| invalid("sparse extent exceeds the real size"))?;
            output[offset..target_end].copy_from_slice(&stored[cursor..source_end]);
            cursor = source_end;
        }
        if cursor != stored.len() {
            return Err(invalid("stored sparse data is longer than the map"));
        }
        Ok(output)
    }
}

/// Validated TAR archive metadata. Data bytes remain in the caller's input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarArchive {
    entries: Vec<TarEntry>,
}

impl TarArchive {
    /// Parse `input` as a TAR archive under `limits`.
    ///
    /// An empty input, an input ending at a 512-byte block boundary after a
    /// complete entry, and an archive starting with an all-zero end block are
    /// accepted as having no more entries. Bytes after the first all-zero
    /// block are ignored as end-of-archive padding. A non-empty partial block
    /// before the end marker is rejected as [`TarError::TruncatedHeader`].
    pub fn parse(input: &[u8], limits: &TarLimits) -> Result<Self, TarError> {
        Self::parse_reader(&SliceTarReader(input), limits)
    }

    /// Parse TAR metadata from a repeatable input adapter without reading
    /// member payloads. Headers, GNU/pax metadata and padding are validated;
    /// each returned entry points at its data range in the original input.
    pub fn parse_input(input: &dyn ArchiveInput, limits: &TarLimits) -> Result<Self, TarError> {
        Self::parse_reader(&InputTarReader(input), limits)
    }

    fn parse_reader<R: TarReader>(reader: &R, limits: &TarLimits) -> Result<Self, TarError> {
        let mut entries = Vec::new();
        let mut position = 0usize;
        let mut metadata_used = 0u64;
        let mut total_data = 0u64;
        let mut pending = PaxOverrides::default();
        let mut global = PaxOverrides::default();
        let mut gnu_longname: Option<Vec<u8>> = None;
        let mut gnu_longlink: Option<Vec<u8>> = None;

        loop {
            if position == reader.len() {
                break;
            }
            let available = reader.len().saturating_sub(position);
            if available < BLOCK_SIZE {
                return Err(TarError::TruncatedHeader {
                    offset: position,
                    available,
                });
            }
            let mut header_buf = [0u8; BLOCK_SIZE];
            reader.read_at(position, &mut header_buf)?;
            let header = &header_buf;
            if header.iter().all(|&byte| byte == 0) {
                // POSIX uses two zero blocks; some writers emit only one or add
                // record padding. Treat the first all-zero block as the end.
                break;
            }
            let header_offset = position;
            validate_checksum(header, header_offset)?;

            let typeflag = header[TYPEFLAG_OFFSET];
            let header_size = parse_octal(
                &header[SIZE_OFFSET..SIZE_OFFSET + SIZE_LEN],
                header_offset + SIZE_OFFSET,
                "size",
            )?;
            let data_start = position + BLOCK_SIZE;

            if matches!(typeflag, b'L' | b'K' | b'x' | b'g') {
                metadata_used = metadata_used
                    .checked_add(header_size)
                    .filter(|&total| total <= limits.max_metadata_bytes)
                    .ok_or(TarError::LimitExceeded {
                        resource: TarResource::MetadataBytes,
                        limit: limits.max_metadata_bytes,
                    })?;
                let (data_end, padded_end) = data_extent(data_start, header_size, reader.len())?;
                let mut payload = vec![0u8; data_end - data_start];
                reader.read_at(data_start, &mut payload)?;
                let payload = payload.as_slice();
                match typeflag {
                    b'L' => {
                        let name = trim_trailing_nuls(payload);
                        if name.is_empty() {
                            return Err(TarError::InvalidHeader {
                                offset: header_offset,
                                reason: "GNU long name is empty",
                            });
                        }
                        gnu_longname = Some(name.to_vec());
                    }
                    b'K' => {
                        gnu_longlink = Some(trim_trailing_nuls(payload).to_vec());
                    }
                    b'x' => parse_pax_records(payload, data_start, &mut pending, false)?,
                    b'g' => parse_pax_records(payload, data_start, &mut global, true)?,
                    _ => unreachable!("metadata typeflag was matched above"),
                }
                position = padded_end;
                continue;
            }

            let mode = parse_octal(
                &header[MODE_OFFSET..MODE_OFFSET + MODE_LEN],
                header_offset + MODE_OFFSET,
                "mode",
            )?;
            let uid = parse_octal(
                &header[UID_OFFSET..UID_OFFSET + 8],
                header_offset + UID_OFFSET,
                "uid",
            )?;
            let gid = parse_octal(
                &header[GID_OFFSET..GID_OFFSET + 8],
                header_offset + GID_OFFSET,
                "gid",
            )?;
            let mtime = parse_octal(
                &header[MTIME_OFFSET..MTIME_OFFSET + 12],
                header_offset + MTIME_OFFSET,
                "mtime",
            )?;

            let base_name = c_string(&header[NAME_OFFSET..NAME_OFFSET + NAME_LEN]);
            let prefix = if &header[MAGIC_OFFSET..MAGIC_OFFSET + MAGIC_LEN] == POSIX_USTAR_MAGIC {
                c_string(&header[PREFIX_OFFSET..PREFIX_OFFSET + PREFIX_LEN])
            } else {
                &[][..]
            };
            let joined_name = || {
                if prefix.is_empty() {
                    base_name.to_vec()
                } else {
                    let mut name = Vec::with_capacity(prefix.len() + 1 + base_name.len());
                    name.extend_from_slice(prefix);
                    name.push(b'/');
                    name.extend_from_slice(base_name);
                    name
                }
            };
            let sparse_fields = if pending.has_sparse_fields() {
                Some(&pending)
            } else if global.has_sparse_fields() {
                Some(&global)
            } else {
                None
            };
            let sparse_name = sparse_fields.and_then(|fields| fields.sparse_name.as_ref());
            // Precedence: per-entry pax, then GNU long name, then global pax,
            // then the ustar/v7 header fields. `GNU.sparse.name` replaces the
            // placeholder name of pax 0.1/1.0 sparse members.
            let raw_name = if let Some(name) = sparse_name {
                name.clone()
            } else if let Some(path) = &pending.path {
                path.clone()
            } else if let Some(name) = &gnu_longname {
                name.clone()
            } else if let Some(path) = &global.path {
                path.clone()
            } else {
                joined_name()
            };
            if raw_name.is_empty() {
                return Err(TarError::InvalidHeader {
                    offset: header_offset,
                    reason: "entry name is empty",
                });
            }
            let base_link = c_string(&header[LINKNAME_OFFSET..LINKNAME_OFFSET + LINKNAME_LEN]);
            let link_name = if let Some(link) = &pending.linkpath {
                link.clone()
            } else if let Some(link) = &gnu_longlink {
                link.clone()
            } else if let Some(link) = &global.linkpath {
                link.clone()
            } else {
                base_link.to_vec()
            };
            let pax_size = pending.size.or(global.size).unwrap_or(header_size);
            let parsed_sparse = parse_sparse_entry(
                reader,
                limits,
                header,
                header_offset,
                data_start,
                header_size,
                typeflag,
                sparse_fields,
            )?;
            let (size, kind, stored_start, stored_len, sparse_info) = match parsed_sparse {
                Some(parsed) => (
                    parsed.logical_size,
                    EntryKind::File,
                    parsed.data_start,
                    parsed.stored_len,
                    Some(parsed.info),
                ),
                None => {
                    let kind = match typeflag {
                        0 | b'0' => {
                            if raw_name.ends_with(b"/") {
                                EntryKind::Directory
                            } else {
                                EntryKind::File
                            }
                        }
                        b'5' => EntryKind::Directory,
                        b'2' => EntryKind::Symlink,
                        // POSIX contiguous files carry ordinary file data.
                        b'7' => EntryKind::File,
                        _ => EntryKind::Special,
                    };
                    (pax_size, kind, data_start, pax_size, None)
                }
            };

            if entries.len() >= limits.max_entries {
                return Err(TarError::LimitExceeded {
                    resource: TarResource::Entries,
                    limit: limits.max_entries as u64,
                });
            }
            total_data = total_data
                .checked_add(size)
                .filter(|&total| total <= limits.max_total_data_bytes)
                .ok_or(TarError::LimitExceeded {
                    resource: TarResource::TotalDataBytes,
                    limit: limits.max_total_data_bytes,
                })?;

            let (data_end, padded_end) = data_extent(stored_start, stored_len, reader.len())?;
            entries.push(TarEntry {
                raw_name,
                link_name,
                kind,
                typeflag,
                mode: mode as u32,
                uid,
                gid,
                mtime,
                size,
                sparse: sparse_info,
                header_offset,
                data_range: stored_start..data_end,
            });

            pending = PaxOverrides::default();
            gnu_longname = None;
            gnu_longlink = None;
            position = padded_end;
        }

        Ok(Self { entries })
    }

    /// Parsed entries in archive order.
    pub fn entries(&self) -> &[TarEntry] {
        &self.entries
    }

    /// Entry at zero-based archive position.
    pub fn entry(&self, index: usize) -> Option<&TarEntry> {
        self.entries.get(index)
    }

    /// Number of returned entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the archive has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate over entries in archive order.
    pub fn iter(&self) -> std::slice::Iter<'_, TarEntry> {
        self.entries.iter()
    }
}

impl<'a> IntoIterator for &'a TarArchive {
    type Item = &'a TarEntry;
    type IntoIter = std::slice::Iter<'a, TarEntry>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

trait TarReader {
    fn len(&self) -> usize;
    fn read_at(&self, offset: usize, buffer: &mut [u8]) -> Result<(), TarError>;
}

struct SliceTarReader<'a>(&'a [u8]);

impl TarReader for SliceTarReader<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn read_at(&self, offset: usize, buffer: &mut [u8]) -> Result<(), TarError> {
        let end = offset.checked_add(buffer.len()).ok_or(TarError::Io {
            offset: offset as u64,
            message: "offset overflows".to_owned(),
        })?;
        let source = self.0.get(offset..end).ok_or(TarError::TruncatedHeader {
            offset,
            available: self.0.len().saturating_sub(offset),
        })?;
        buffer.copy_from_slice(source);
        Ok(())
    }
}

struct InputTarReader<'a>(&'a dyn ArchiveInput);

impl TarReader for InputTarReader<'_> {
    fn len(&self) -> usize {
        usize::try_from(self.0.len()).unwrap_or(usize::MAX)
    }
    fn read_at(&self, offset: usize, buffer: &mut [u8]) -> Result<(), TarError> {
        self.0
            .read_exact_at(offset as u64, buffer)
            .map_err(|error| TarError::Io {
                offset: error.offset,
                message: error.message,
            })
    }
}

/// Result of parsing one GNU sparse header variant.
struct ParsedSparse {
    info: TarSparseInfo,
    logical_size: u64,
    data_start: usize,
    stored_len: u64,
}

#[allow(clippy::too_many_arguments)]
fn parse_sparse_entry<R: TarReader>(
    reader: &R,
    limits: &TarLimits,
    header: &[u8],
    header_offset: usize,
    data_start: usize,
    header_size: u64,
    typeflag: u8,
    fields: Option<&PaxOverrides>,
) -> Result<Option<ParsedSparse>, TarError> {
    if let Some(fields) = fields {
        if fields.sparse_major.is_some()
            || fields.sparse_minor.is_some()
            || fields.sparse_realsize.is_some()
        {
            return parse_pax10_sparse(
                reader,
                limits,
                fields,
                header_size,
                data_start,
                header_offset,
            )
            .map(Some);
        }
        if fields.sparse_size.is_some()
            || fields.sparse_map.is_some()
            || !fields.sparse_offsets.is_empty()
            || !fields.sparse_numbytes.is_empty()
        {
            return parse_pax_extended_sparse(fields, header_size, data_start, header_offset)
                .map(Some);
        }
    }
    if typeflag == b'S' {
        return parse_old_gnu_sparse(
            reader,
            limits,
            header,
            header_offset,
            data_start,
            header_size,
        )
        .map(Some);
    }
    Ok(None)
}

fn parse_old_gnu_sparse<R: TarReader>(
    reader: &R,
    limits: &TarLimits,
    header: &[u8],
    header_offset: usize,
    data_start: usize,
    header_size: u64,
) -> Result<ParsedSparse, TarError> {
    let mut extents = Vec::new();
    parse_gnu_extent_pairs(header, 386, 4, header_offset, &mut extents)?;
    let real_size = parse_octal(&header[483..495], header_offset + 483, "realsize")?;
    let mut is_extended = header[482] != 0;
    let mut extended_offset = data_start;
    let mut metadata_used = 0u64;
    while is_extended {
        metadata_used = metadata_used
            .checked_add(BLOCK_SIZE as u64)
            .filter(|&total| total <= limits.max_metadata_bytes)
            .ok_or(TarError::LimitExceeded {
                resource: TarResource::MetadataBytes,
                limit: limits.max_metadata_bytes,
            })?;
        let available = reader.len().saturating_sub(extended_offset);
        if available < BLOCK_SIZE {
            return Err(TarError::TruncatedHeader {
                offset: extended_offset,
                available,
            });
        }
        let mut block = [0u8; BLOCK_SIZE];
        reader.read_at(extended_offset, &mut block)?;
        parse_gnu_extent_pairs(&block, 0, 21, extended_offset, &mut extents)?;
        is_extended = block[504] != 0;
        extended_offset += BLOCK_SIZE;
    }
    let info = validate_sparse(extents, header_size, real_size, header_offset)?;
    Ok(ParsedSparse {
        info,
        logical_size: real_size,
        data_start: extended_offset,
        stored_len: header_size,
    })
}

fn parse_gnu_extent_pairs(
    block: &[u8],
    base: usize,
    count: usize,
    offset_base: usize,
    extents: &mut Vec<(u64, u64)>,
) -> Result<(), TarError> {
    for index in 0..count {
        let entry = base + index * 24;
        let offset = parse_octal(
            &block[entry..entry + 12],
            offset_base + entry,
            "sparse offset",
        )?;
        let length = parse_octal(
            &block[entry + 12..entry + 24],
            offset_base + entry + 12,
            "sparse size",
        )?;
        extents.push((offset, length));
    }
    Ok(())
}

fn parse_pax_extended_sparse(
    fields: &PaxOverrides,
    header_size: u64,
    data_start: usize,
    header_offset: usize,
) -> Result<ParsedSparse, TarError> {
    let invalid = |reason: &'static str| TarError::InvalidSparse {
        offset: header_offset,
        reason,
    };
    let real_size = fields
        .sparse_size
        .ok_or_else(|| invalid("pax sparse header has no GNU.sparse.size"))?;
    let (extents, raw_count) = if let Some(map) = &fields.sparse_map {
        if !fields.sparse_offsets.is_empty() || !fields.sparse_numbytes.is_empty() {
            return Err(invalid("pax sparse header mixes map and offset lists"));
        }
        (map.clone(), map.len())
    } else {
        if fields.sparse_offsets.len() != fields.sparse_numbytes.len() {
            return Err(invalid("pax sparse offset and size counts differ"));
        }
        let pairs = fields
            .sparse_offsets
            .iter()
            .copied()
            .zip(fields.sparse_numbytes.iter().copied())
            .collect::<Vec<_>>();
        (pairs, fields.sparse_offsets.len())
    };
    if let Some(expected) = fields.sparse_numblocks {
        if expected != raw_count as u64 {
            return Err(invalid("pax sparse block count does not match the map"));
        }
    }
    let info = validate_sparse(extents, header_size, real_size, header_offset)?;
    Ok(ParsedSparse {
        info,
        logical_size: real_size,
        data_start,
        stored_len: header_size,
    })
}

fn parse_pax10_sparse<R: TarReader>(
    reader: &R,
    limits: &TarLimits,
    fields: &PaxOverrides,
    header_size: u64,
    data_start: usize,
    header_offset: usize,
) -> Result<ParsedSparse, TarError> {
    let invalid = |reason: &'static str| TarError::InvalidSparse {
        offset: header_offset,
        reason,
    };
    if fields.sparse_major != Some(1) || fields.sparse_minor != Some(0) {
        return Err(invalid("unsupported GNU sparse pax version"));
    }
    if fields.sparse_map.is_some()
        || !fields.sparse_offsets.is_empty()
        || !fields.sparse_numbytes.is_empty()
        || fields.sparse_size.is_some()
    {
        return Err(invalid("pax sparse header mixes format versions"));
    }
    let real_size = fields
        .sparse_realsize
        .ok_or_else(|| invalid("pax sparse 1.0 header has no GNU.sparse.realsize"))?;
    // Validate that the whole in-band map and payload region exists before
    // reading the map block by block.
    data_extent(data_start, header_size, reader.len())?;
    let region_len =
        usize::try_from(header_size).map_err(|_| invalid("pax sparse data is too large"))?;
    let max_metadata = usize::try_from(limits.max_metadata_bytes).unwrap_or(usize::MAX);
    let mut buffer = Vec::new();
    let mut cursor = 0usize;
    let count = read_sparse_map_line(
        reader,
        limits,
        data_start,
        region_len,
        max_metadata,
        &mut buffer,
        &mut cursor,
        header_offset,
    )?;
    if count > (region_len as u64) / 4 {
        return Err(invalid(
            "GNU sparse 1.0 map entry count exceeds the data area",
        ));
    }
    let count_usize =
        usize::try_from(count).map_err(|_| invalid("GNU sparse 1.0 map is too large"))?;
    let mut extents = Vec::new();
    extents
        .try_reserve_exact(count_usize)
        .map_err(|_| invalid("GNU sparse 1.0 map is too large for memory"))?;
    for _ in 0..count_usize {
        let offset = read_sparse_map_line(
            reader,
            limits,
            data_start,
            region_len,
            max_metadata,
            &mut buffer,
            &mut cursor,
            header_offset,
        )?;
        let length = read_sparse_map_line(
            reader,
            limits,
            data_start,
            region_len,
            max_metadata,
            &mut buffer,
            &mut cursor,
            header_offset,
        )?;
        extents.push((offset, length));
    }
    if let Some(expected) = fields.sparse_numblocks {
        if expected != count {
            return Err(invalid("pax sparse block count does not match the map"));
        }
    }
    let padded = cursor
        .checked_add(BLOCK_SIZE - 1)
        .map(|value| value & !(BLOCK_SIZE - 1))
        .ok_or_else(|| invalid("GNU sparse 1.0 map size overflows"))?;
    if padded > region_len {
        return Err(invalid("GNU sparse 1.0 map padding exceeds the data area"));
    }
    if padded as u64 > limits.max_metadata_bytes {
        return Err(TarError::LimitExceeded {
            resource: TarResource::MetadataBytes,
            limit: limits.max_metadata_bytes,
        });
    }
    while buffer.len() < padded {
        let remaining = (region_len - buffer.len())
            .min(BLOCK_SIZE)
            .min(max_metadata - buffer.len());
        if remaining == 0 {
            return Err(invalid("truncated GNU sparse 1.0 map padding"));
        }
        let mut chunk = vec![0u8; remaining];
        reader.read_at(data_start + buffer.len(), &mut chunk)?;
        buffer.extend_from_slice(&chunk);
    }
    if buffer[cursor..padded].iter().any(|&byte| byte != 0) {
        return Err(invalid("GNU sparse 1.0 map padding is not zero"));
    }
    let stored_len = header_size - padded as u64;
    let info = validate_sparse(extents, stored_len, real_size, header_offset)?;
    Ok(ParsedSparse {
        info,
        logical_size: real_size,
        data_start: data_start + padded,
        stored_len,
    })
}

#[allow(clippy::too_many_arguments)]
fn read_sparse_map_line<R: TarReader>(
    reader: &R,
    limits: &TarLimits,
    data_start: usize,
    region_len: usize,
    max_metadata: usize,
    buffer: &mut Vec<u8>,
    cursor: &mut usize,
    header_offset: usize,
) -> Result<u64, TarError> {
    loop {
        if let Some(relative) = buffer[*cursor..].iter().position(|&byte| byte == b'\n') {
            let line = &buffer[*cursor..*cursor + relative];
            let value = parse_decimal(line).ok_or(TarError::InvalidSparse {
                offset: header_offset,
                reason: "invalid GNU sparse 1.0 map number",
            })?;
            *cursor += relative + 1;
            return Ok(value);
        }
        if buffer.len() >= region_len {
            return Err(TarError::InvalidSparse {
                offset: header_offset,
                reason: "truncated GNU sparse 1.0 map",
            });
        }
        if buffer.len() >= max_metadata {
            return Err(TarError::LimitExceeded {
                resource: TarResource::MetadataBytes,
                limit: limits.max_metadata_bytes,
            });
        }
        let remaining = (region_len - buffer.len())
            .min(BLOCK_SIZE)
            .min(max_metadata - buffer.len());
        let mut chunk = vec![0u8; remaining];
        reader.read_at(data_start + buffer.len(), &mut chunk)?;
        buffer.extend_from_slice(&chunk);
    }
}

fn validate_sparse(
    extents: Vec<(u64, u64)>,
    stored_size: u64,
    real_size: u64,
    offset: usize,
) -> Result<TarSparseInfo, TarError> {
    let invalid = |reason: &'static str| TarError::InvalidSparse { offset, reason };
    let mut normalized = Vec::with_capacity(extents.len());
    let mut total = 0u64;
    let mut previous_end = 0u64;
    for (start, length) in extents {
        if length == 0 {
            continue;
        }
        let end = start
            .checked_add(length)
            .ok_or_else(|| invalid("sparse extent overflows"))?;
        if end > real_size {
            return Err(invalid("sparse extent exceeds the real size"));
        }
        if start < previous_end {
            return Err(invalid("sparse extents overlap or are out of order"));
        }
        total = total
            .checked_add(length)
            .ok_or_else(|| invalid("sparse extent sizes overflow"))?;
        previous_end = end;
        normalized.push(TarSparseExtent {
            offset: start,
            length,
        });
    }
    if total != stored_size {
        return Err(invalid("sparse extent sizes do not match stored data"));
    }
    Ok(TarSparseInfo {
        extents: normalized,
    })
}

/// Per-entry pax overrides or the current global pax state.
#[derive(Debug, Default)]
struct PaxOverrides {
    path: Option<Vec<u8>>,
    linkpath: Option<Vec<u8>>,
    size: Option<u64>,
    sparse_name: Option<Vec<u8>>,
    sparse_size: Option<u64>,
    sparse_realsize: Option<u64>,
    sparse_numblocks: Option<u64>,
    sparse_major: Option<u64>,
    sparse_minor: Option<u64>,
    sparse_map: Option<Vec<(u64, u64)>>,
    sparse_offsets: Vec<u64>,
    sparse_numbytes: Vec<u64>,
}

impl PaxOverrides {
    fn has_sparse_fields(&self) -> bool {
        self.sparse_size.is_some()
            || self.sparse_realsize.is_some()
            || self.sparse_numblocks.is_some()
            || self.sparse_major.is_some()
            || self.sparse_minor.is_some()
            || self.sparse_map.is_some()
            || !self.sparse_offsets.is_empty()
            || !self.sparse_numbytes.is_empty()
    }
}

fn validate_checksum(header: &[u8], offset: usize) -> Result<(), TarError> {
    let stored = parse_octal(
        &header[CHECKSUM_OFFSET..CHECKSUM_OFFSET + CHECKSUM_LEN],
        offset + CHECKSUM_OFFSET,
        "checksum",
    )?;
    let mut unsigned = 0u32;
    let mut signed = 0i64;
    for (index, &byte) in header.iter().enumerate() {
        let value = if (CHECKSUM_OFFSET..CHECKSUM_OFFSET + CHECKSUM_LEN).contains(&index) {
            b' '
        } else {
            byte
        };
        unsigned += u32::from(value);
        signed += i64::from(value as i8);
    }
    let signed_matches = signed >= 0 && stored == signed as u64;
    if stored == u64::from(unsigned) || signed_matches {
        Ok(())
    } else {
        Err(TarError::InvalidChecksum {
            offset,
            stored,
            unsigned,
            signed,
        })
    }
}

/// Parse an ASCII octal field. Leading spaces and trailing spaces/NULs are
/// ignored; an all-blank field is zero. Embedded or non-octal bytes are
/// rejected, as are values that overflow `u64`.
fn parse_octal(field: &[u8], field_offset: usize, name: &'static str) -> Result<u64, TarError> {
    if field.first().is_some_and(|byte| byte & 0x80 != 0) {
        // GNU base-256 extension: the high bit marks binary, bit 6 of the
        // first byte is the sign bit. Negative values are not representable
        // in this parser's unsigned numeric fields.
        if field[0] & 0x40 != 0 {
            return Err(TarError::InvalidOctal {
                offset: field_offset,
                field: name,
            });
        }
        let mut value = u64::from(field[0] & 0x3F);
        for (index, &byte) in field[1..].iter().enumerate() {
            value = value
                .checked_mul(256)
                .and_then(|current| current.checked_add(u64::from(byte)))
                .ok_or(TarError::InvalidOctal {
                    offset: field_offset + 1 + index,
                    field: name,
                })?;
        }
        return Ok(value);
    }
    let mut end = field.len();
    while end > 0 && matches!(field[end - 1], 0 | b' ') {
        end -= 1;
    }
    let mut start = 0usize;
    while start < end && field[start] == b' ' {
        start += 1;
    }
    if start == end {
        return Ok(0);
    }
    let mut value = 0u64;
    for (index, &byte) in field[start..end].iter().enumerate() {
        let offset = field_offset + start + index;
        if !(b'0'..=b'7').contains(&byte) {
            return Err(TarError::InvalidOctal {
                offset,
                field: name,
            });
        }
        value = value
            .checked_mul(8)
            .and_then(|current| current.checked_add(u64::from(byte - b'0')))
            .ok_or(TarError::InvalidOctal {
                offset: field_offset + start,
                field: name,
            })?;
    }
    Ok(value)
}

/// Compute and validate the unpadded and 512-byte-padded end offsets of an
/// entry's data area.
fn data_extent(data_start: usize, size: u64, input_len: usize) -> Result<(usize, usize), TarError> {
    let input_len_u64 = input_len as u64;
    let available = (input_len - data_start) as u64;
    let truncated = |declared: u64| TarError::TruncatedData {
        offset: data_start,
        declared,
        available,
    };
    let data_end_u64 = (data_start as u64)
        .checked_add(size)
        .filter(|&end| end <= input_len_u64)
        .ok_or_else(|| truncated(size))?;
    let padded_size = size
        .checked_add((BLOCK_SIZE as u64) - 1)
        .map(|value| value & !((BLOCK_SIZE as u64) - 1))
        .ok_or_else(|| truncated(size))?;
    let padded_end_u64 = (data_start as u64)
        .checked_add(padded_size)
        .filter(|&end| end <= input_len_u64)
        .ok_or_else(|| truncated(padded_size))?;
    // Both endpoints were checked against `input_len`, so these conversions
    // are exact and the ranges are in bounds.
    Ok((data_end_u64 as usize, padded_end_u64 as usize))
}

fn c_string(field: &[u8]) -> &[u8] {
    match field.iter().position(|&byte| byte == 0) {
        Some(end) => &field[..end],
        None => field,
    }
}

fn trim_trailing_nuls(bytes: &[u8]) -> &[u8] {
    match bytes.iter().rposition(|&byte| byte != 0) {
        Some(end) => &bytes[..=end],
        None => &[],
    }
}

fn parse_pax_records(
    data: &[u8],
    data_offset: usize,
    target: &mut PaxOverrides,
    global: bool,
) -> Result<(), TarError> {
    let mut cursor = 0usize;
    while cursor < data.len() {
        let record_start = cursor;
        let rest = &data[cursor..];
        let error = |reason: &'static str| TarError::InvalidPax {
            offset: data_offset + record_start,
            reason,
        };
        let Some(space) = rest.iter().position(|&byte| byte == b' ') else {
            return Err(error("pax record has no length delimiter"));
        };
        if space == 0 {
            return Err(error("pax record length is empty"));
        }
        let mut length = 0usize;
        for &byte in &rest[..space] {
            if !byte.is_ascii_digit() {
                return Err(error("pax record length is not decimal"));
            }
            length = length
                .checked_mul(10)
                .and_then(|value| value.checked_add(usize::from(byte - b'0')))
                .ok_or_else(|| error("pax record length overflows"))?;
        }
        if length > rest.len() {
            return Err(error("pax record extends past header data"));
        }
        if length < space + 3 {
            return Err(error("pax record is too short"));
        }
        let record = &rest[..length];
        if record.last() != Some(&b'\n') {
            return Err(error("pax record is not newline terminated"));
        }
        let body = &record[space + 1..length - 1];
        let Some(equals) = body.iter().position(|&byte| byte == b'=') else {
            return Err(error("pax record has no keyword separator"));
        };
        let keyword = &body[..equals];
        let value = &body[equals + 1..];
        if keyword.is_empty() {
            return Err(error("pax keyword is empty"));
        }
        apply_pax_record(keyword, value, data_offset + record_start, target, global)?;
        cursor += length;
    }
    Ok(())
}

fn apply_pax_record(
    keyword: &[u8],
    value: &[u8],
    record_offset: usize,
    target: &mut PaxOverrides,
    global: bool,
) -> Result<(), TarError> {
    match keyword {
        b"path" => {
            if global && value.is_empty() {
                target.path = None;
            } else {
                target.path = Some(value.to_vec());
            }
        }
        b"linkpath" => {
            if global && value.is_empty() {
                target.linkpath = None;
            } else {
                target.linkpath = Some(value.to_vec());
            }
        }
        b"size" => {
            if global && value.is_empty() {
                target.size = None;
            } else {
                let size = parse_decimal(value).ok_or(TarError::InvalidPax {
                    offset: record_offset,
                    reason: "invalid pax size value",
                })?;
                target.size = Some(size);
            }
        }
        b"GNU.sparse.name" => {
            if global && value.is_empty() {
                target.sparse_name = None;
            } else {
                target.sparse_name = Some(value.to_vec());
            }
        }
        b"GNU.sparse.size" => {
            target.sparse_size = if global && value.is_empty() {
                None
            } else {
                Some(sparse_decimal(value, record_offset, "GNU.sparse.size")?)
            };
        }
        b"GNU.sparse.realsize" => {
            target.sparse_realsize = if global && value.is_empty() {
                None
            } else {
                Some(sparse_decimal(value, record_offset, "GNU.sparse.realsize")?)
            };
        }
        b"GNU.sparse.numblocks" => {
            target.sparse_numblocks = if global && value.is_empty() {
                None
            } else {
                Some(sparse_decimal(
                    value,
                    record_offset,
                    "GNU.sparse.numblocks",
                )?)
            };
        }
        b"GNU.sparse.major" => {
            target.sparse_major = Some(sparse_decimal(value, record_offset, "GNU.sparse.major")?);
        }
        b"GNU.sparse.minor" => {
            target.sparse_minor = Some(sparse_decimal(value, record_offset, "GNU.sparse.minor")?);
        }
        b"GNU.sparse.offset" => {
            target
                .sparse_offsets
                .push(sparse_decimal(value, record_offset, "GNU.sparse.offset")?);
        }
        b"GNU.sparse.numbytes" => {
            target.sparse_numbytes.push(sparse_decimal(
                value,
                record_offset,
                "GNU.sparse.numbytes",
            )?);
        }
        b"GNU.sparse.map" => {
            let mut extents = Vec::new();
            if !value.is_empty() {
                for field in value.split(|&byte| byte == b',') {
                    let number = sparse_decimal(field, record_offset, "GNU.sparse.map")?;
                    extents.push(number);
                }
            }
            if extents.len() % 2 != 0 {
                return Err(TarError::InvalidPax {
                    offset: record_offset,
                    reason: "GNU.sparse.map has an odd number of values",
                });
            }
            let mut pairs = Vec::with_capacity(extents.len() / 2);
            for index in (0..extents.len()).step_by(2) {
                pairs.push((extents[index], extents[index + 1]));
            }
            target.sparse_map = Some(pairs);
        }
        // Unknown keywords are ignored after the record framing is validated.
        _ => {}
    }
    Ok(())
}

fn sparse_decimal(value: &[u8], offset: usize, _key: &'static str) -> Result<u64, TarError> {
    parse_decimal(value).ok_or(TarError::InvalidPax {
        offset,
        reason: "invalid GNU sparse value",
    })
}

fn parse_decimal(value: &[u8]) -> Option<u64> {
    if value.is_empty() {
        return None;
    }
    let mut result = 0u64;
    for &byte in value {
        if !byte.is_ascii_digit() {
            return None;
        }
        result = result
            .checked_mul(10)?
            .checked_add(u64::from(byte - b'0'))?;
    }
    Some(result)
}
