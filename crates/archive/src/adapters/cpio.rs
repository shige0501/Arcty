//! CPIO `newc` / `crc` adapter for `.cpio`, `.newc` and initramfs images.

use std::path::Path;

use arcty_codecs::crc32::crc32;
use arcty_formats::{CompressionMethod, CpioArchive, CpioLimits, EntryKind, IndexLimits};

use super::{format_data, name_encoding, SliceInput};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry};

pub(super) fn looks_like_cpio(bytes: &[u8]) -> bool {
    bytes.starts_with(b"070701") || bytes.starts_with(b"070702")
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
