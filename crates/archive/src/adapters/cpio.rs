//! CPIO `newc` / `crc` adapter for `.cpio`, `.newc` and initramfs images.

use std::path::Path;
use std::sync::Arc;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, CompressionMethod, CpioArchive, CpioLimits,
    DescriptorKind, EntryId, EntryKind, IndexLimits, UnicodePathState,
};

use super::{format_data, name_encoding, SliceInput};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::NormalizedParts;
use crate::normalized::{NormalizedArchive, NormalizedEntry};

pub(super) fn looks_like_cpio(bytes: &[u8]) -> bool {
    bytes.starts_with(b"070701")
        || bytes.starts_with(b"070702")
        || bytes.starts_with(b"070707")
        || bytes.starts_with(&[0xc7, 0x71])
        || bytes.starts_with(&[0x71, 0xc7])
}

pub(super) fn is_cpio_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.ends_with(".cpio")
        || name.ends_with(".newc")
        || name == "initramfs"
        || name.ends_with(".initramfs")
        || name.ends_with(".cpio.newc")
}

pub(super) fn normalize_cpio(
    bytes: &[u8],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let input = SliceInput(bytes);
    let cpio_limits = CpioLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_name_bytes: limits.max_name_bytes,
    };
    let archive = CpioArchive::parse(&input, &cpio_limits)
        .map_err(|error| ArchiveError::from_format(stage, error))?;
    let mut entries = Vec::with_capacity(archive.entries().len());
    for entry in archive.entries() {
        let (data, crc32_value) = if entry.kind == EntryKind::File {
            let start = usize::try_from(entry.data_range.offset()).map_err(|_| {
                format_data(
                    stage,
                    "CPIO data offset does not fit address space".to_owned(),
                )
            })?;
            let end = usize::try_from(entry.data_range.end()).map_err(|_| {
                format_data(stage, "CPIO data end does not fit address space".to_owned())
            })?;
            let slice = bytes.get(start..end).ok_or_else(|| {
                format_data(stage, "CPIO data range lies outside input".to_owned())
            })?;
            let crc32_value = entry.checksum.map(|_| crc32(slice));
            (Some(slice.to_vec()), crc32_value)
        } else {
            (Some(Vec::new()), None)
        };
        entries.push(NormalizedEntry {
            name_encoding: name_encoding(&entry.raw_name),
            raw_name: entry.raw_name.clone(),
            kind: entry.kind,
            method: CompressionMethod::Store,
            encrypted: false,
            crc32: crc32_value,
            declared_size: Some(entry.size),
            data,
        });
    }
    Ok((
        ArchiveFormat::Cpio,
        NormalizedArchive {
            entries,
            warnings: Vec::new(),
        },
    ))
}

/// Parse CPIO directly from its input adapter. Member payloads stay in the
/// original input and are read only when selected for extraction.
pub(crate) fn open_cpio(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, ArchiveIndex), ArchiveError> {
    let cpio_limits = CpioLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_name_bytes: limits.max_name_bytes,
    };
    let archive = CpioArchive::parse(input, &cpio_limits)
        .map_err(|error| ArchiveError::from_format(stage, error))?;
    let entries = archive
        .entries()
        .iter()
        .enumerate()
        .map(|(index, entry)| ArchiveEntry {
            id: EntryId(index as u32),
            raw_name: entry.raw_name.clone(),
            name_encoding: name_encoding(&entry.raw_name),
            unicode_path: UnicodePathState::Absent,
            method: CompressionMethod::Store,
            flags: 0,
            crc32: 0,
            compressed_size: entry.size,
            uncompressed_size: entry.size,
            local_header_offset: 0,
            data_range: entry.data_range,
            descriptor_kind: DescriptorKind::None,
            kind: entry.kind,
            external_attributes: entry.mode,
            version_made_by: 0,
            decoded: false,
            has_integrity: false,
            zip64: false,
        })
        .collect();
    Ok((
        ArchiveFormat::Cpio,
        ArchiveIndex::from_normalized_entries(entries),
    ))
}

/// Index CPIO directly from a decoded spool/input. Used by `.cpio.gz`
/// composite detection: the GZIP spool is the CPIO byte stream.
pub(crate) fn open_cpio_spooled(
    input: Arc<dyn ArchiveInput>,
    format: ArchiveFormat,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let (_cpio_format, index) = open_cpio(&*input, limits, stage)?;
    Ok(crate::archive::Archive::from_parts(
        format,
        NormalizedParts {
            input,
            index,
            warnings: Vec::new(),
        },
    ))
}
