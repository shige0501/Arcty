//! Internal normalized payloads produced by non-ZIP format adapters.
//!
//! This initial multi-format layer materializes decoded payloads into a bounded
//! in-memory buffer and feeds them through the same plan/job/workspace safety
//! engine as ZIP. Unsupported compressed entries remain listed with no data so
//! planning rejects them explicitly by entry ID.

use std::sync::Arc;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, BytesInput, CompressionMethod,
    DescriptorKind, EntryId, EntryKind, FormatError, FormatErrorKind, IndexLimits, NameEncoding,
    UnicodePathState,
};

use crate::error::{ArchiveError, ErrorStage};

pub(crate) struct NormalizedEntry {
    pub raw_name: Vec<u8>,
    pub name_encoding: NameEncoding,
    pub kind: EntryKind,
    pub method: CompressionMethod,
    pub encrypted: bool,
    pub crc32: Option<u32>,
    pub declared_size: Option<u64>,
    pub data: Option<Vec<u8>>,
}

pub(crate) struct NormalizedArchive {
    pub entries: Vec<NormalizedEntry>,
    pub warnings: Vec<String>,
}

pub(crate) struct NormalizedParts {
    pub input: Arc<dyn ArchiveInput>,
    pub index: ArchiveIndex,
    pub warnings: Vec<String>,
}

/// Build a validated normalized index and its decoded input buffer.
///
/// Every supported entry is copied into one bounded buffer; entries without a
/// payload stay listed with `decoded = false` so planning rejects them with an
/// explicit method/encryption error. Limits are checked before reserving the
/// buffer so an adapter cannot bypass `max_normalized_bytes`.
pub(crate) fn build(
    archive: NormalizedArchive,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<NormalizedParts, ArchiveError> {
    if archive.entries.len() > limits.max_entries {
        return Err(ArchiveError::from_format(
            stage,
            FormatError {
                kind: FormatErrorKind::LimitExceeded {
                    resource: "entries",
                    limit: limits.max_entries as u64,
                },
                offset: None,
                entry: None,
            },
        ));
    }
    let mut total = 0u64;
    for entry in &archive.entries {
        if let Some(data) = &entry.data {
            total = total
                .checked_add(data.len() as u64)
                .filter(|&value| value <= limits.max_normalized_bytes)
                .ok_or_else(|| {
                    ArchiveError::from_format(
                        stage,
                        FormatError {
                            kind: FormatErrorKind::LimitExceeded {
                                resource: "normalized_bytes",
                                limit: limits.max_normalized_bytes,
                            },
                            offset: None,
                            entry: None,
                        },
                    )
                })?;
        }
    }
    let capacity = usize::try_from(total).map_err(|_| {
        ArchiveError::from_format(
            stage,
            FormatError {
                kind: FormatErrorKind::LimitExceeded {
                    resource: "normalized_bytes",
                    limit: limits.max_normalized_bytes,
                },
                offset: None,
                entry: None,
            },
        )
    })?;
    let mut buffer = Vec::new();
    buffer.try_reserve(capacity).map_err(|error| {
        ArchiveError::from_format(
            stage,
            FormatError {
                kind: FormatErrorKind::Io {
                    offset: 0,
                    message: format!("could not reserve normalized archive buffer: {error}"),
                },
                offset: None,
                entry: None,
            },
        )
    })?;
    let mut entries = Vec::with_capacity(archive.entries.len());
    for (index, entry) in archive.entries.into_iter().enumerate() {
        let id = EntryId(index as u32);
        let mut flags = 0u16;
        if entry.encrypted {
            flags |= 0x0001;
        }
        if entry.name_encoding == NameEncoding::Utf8 {
            flags |= 0x0800;
        }
        let method = if entry.data.is_none()
            && !entry.encrypted
            && matches!(
                entry.method,
                CompressionMethod::Store
                    | CompressionMethod::Deflate
                    | CompressionMethod::Deflate64
            ) {
            // An adapter without payload must never look like a directly
            // decodable Store/Deflate entry.
            CompressionMethod::Other(u16::MAX)
        } else {
            entry.method
        };
        let (data_range, decoded, has_integrity, crc32_value, uncompressed_size, compressed_size) =
            if let Some(data) = entry.data {
                let start = buffer.len() as u64;
                let len = data.len() as u64;
                let expected_crc = entry.crc32;
                let actual_crc = expected_crc.unwrap_or_else(|| crc32(&data));
                buffer.extend_from_slice(&data);
                (
                    ByteRange::new(start, len).expect("buffer range is bounded"),
                    true,
                    expected_crc.is_some(),
                    actual_crc,
                    len,
                    len,
                )
            } else {
                let size = entry.declared_size.unwrap_or(0);
                (
                    ByteRange::new(buffer.len() as u64, 0).expect("empty range"),
                    false,
                    entry.crc32.is_some(),
                    entry.crc32.unwrap_or(0),
                    size,
                    0,
                )
            };
        entries.push(ArchiveEntry {
            id,
            raw_name: entry.raw_name,
            name_encoding: entry.name_encoding,
            unicode_path: UnicodePathState::Absent,
            method,
            flags,
            crc32: crc32_value,
            compressed_size,
            uncompressed_size,
            local_header_offset: 0,
            data_range,
            descriptor_kind: DescriptorKind::None,
            kind: entry.kind,
            external_attributes: 0,
            version_made_by: 0,
            decoded,
            has_integrity,
            zip64: false,
        });
    }
    Ok(NormalizedParts {
        input: Arc::new(BytesInput::new(buffer)),
        index: ArchiveIndex::from_normalized_entries(entries),
        warnings: archive.warnings,
    })
}
