//! Unix ar adapter for `.ar`, `.deb` and static library `.a` archives.

use std::path::Path;

use arcty_formats::{ArArchive, ArLimits, CompressionMethod, EntryKind, IndexLimits};

use super::{format_data, name_encoding, SliceInput};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry};

pub(super) fn looks_like_ar(bytes: &[u8]) -> bool {
    bytes.starts_with(b"!<arch>\n")
}

pub(super) fn is_ar_name(path: &Path) -> bool {
    path.extension()
        .map(|ext| {
            let ext = ext.to_string_lossy().to_ascii_lowercase();
            matches!(ext.as_str(), "ar" | "deb" | "a" | "udeb")
        })
        .unwrap_or(false)
}

pub(super) fn normalize_ar(
    bytes: &[u8],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let input = SliceInput(bytes);
    let ar_limits = ArLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_name_bytes: limits.max_name_bytes,
        ..ArLimits::default()
    };
    let archive = ArArchive::parse(&input, &ar_limits)
        .map_err(|error| ArchiveError::from_format(stage, error))?;
    let is_deb = archive
        .entries()
        .iter()
        .any(|entry| entry.raw_name == b"debian-binary");
    let mut entries = Vec::with_capacity(archive.entries().len());
    for entry in archive.entries() {
        let start = usize::try_from(entry.data_range.offset()).map_err(|_| {
            format_data(
                stage,
                "ar data offset does not fit address space".to_owned(),
            )
        })?;
        let end = usize::try_from(entry.data_range.end())
            .map_err(|_| format_data(stage, "ar data end does not fit address space".to_owned()))?;
        let data = bytes
            .get(start..end)
            .ok_or_else(|| format_data(stage, "ar data range lies outside input".to_owned()))?;
        entries.push(NormalizedEntry {
            name_encoding: name_encoding(&entry.raw_name),
            raw_name: entry.raw_name.clone(),
            kind: EntryKind::File,
            method: CompressionMethod::Store,
            encrypted: false,
            crc32: None,
            declared_size: Some(entry.size),
            data: Some(data.to_vec()),
        });
    }
    Ok((
        if is_deb {
            ArchiveFormat::Deb
        } else {
            ArchiveFormat::Ar
        },
        NormalizedArchive {
            entries,
            warnings: Vec::new(),
        },
    ))
}
