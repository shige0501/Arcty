//! TAR adapter: parse TAR bytes into normalized entries.

use std::path::Path;
use std::sync::Arc;

use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, IndexLimits, TarArchive, TarError, TarLimits, UnicodePathState,
};

use super::name_encoding;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry, NormalizedParts};

fn normalized_tar_entries(tar: &TarArchive, bytes: &[u8]) -> Vec<NormalizedEntry> {
    tar.entries()
        .iter()
        .map(|entry| {
            let data = if entry.kind == EntryKind::File {
                entry.data(bytes).unwrap_or(&[]).to_vec()
            } else {
                Vec::new()
            };
            NormalizedEntry {
                raw_name: entry.raw_name.clone(),
                name_encoding: name_encoding(&entry.raw_name),
                kind: entry.kind,
                method: CompressionMethod::Store,
                encrypted: false,
                crc32: None,
                declared_size: Some(entry.size),
                data: Some(data),
            }
        })
        .collect()
}

pub(super) fn is_tar_name(path: &Path) -> bool {
    path.file_name()
        .map(|name| {
            name.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar")
        })
        .unwrap_or(false)
}

pub(crate) fn tar_limits(limits: &IndexLimits) -> TarLimits {
    TarLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        // TAR payloads are lazy input ranges; the plan enforces output limits.
        max_total_data_bytes: u64::MAX,
    }
}

/// Parse TAR metadata directly from the input adapter without reading member
/// payloads or buffering the whole archive. Entries reference original ranges.
pub(crate) fn open_tar_direct(
    original_input: Arc<dyn ArchiveInput>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<NormalizedParts, ArchiveError> {
    let tar = TarArchive::parse_input(&*original_input, &tar_limits(limits))
        .map_err(|error| format_tar(stage, error))?;
    let mut entries = Vec::with_capacity(tar.entries().len());
    for (index, entry) in tar.entries().iter().enumerate() {
        let len = entry.data_range.end.saturating_sub(entry.data_range.start) as u64;
        let data_range = ByteRange::new(entry.data_range.start as u64, len)
            .ok_or_else(|| super::format_data(stage, "TAR data range overflows".to_owned()))?;
        entries.push(ArchiveEntry {
            id: EntryId(index as u32),
            raw_name: entry.raw_name.clone(),
            name_encoding: name_encoding(&entry.raw_name),
            unicode_path: UnicodePathState::Absent,
            method: CompressionMethod::Store,
            flags: 0,
            crc32: 0,
            compressed_size: entry.size,
            uncompressed_size: entry.size,
            local_header_offset: entry.header_offset as u64,
            data_range,
            descriptor_kind: DescriptorKind::None,
            kind: entry.kind,
            external_attributes: entry.mode,
            version_made_by: 0,
            decoded: false,
            has_integrity: false,
            zip64: false,
        });
    }
    Ok(NormalizedParts {
        input: original_input,
        index: ArchiveIndex::from_normalized_entries(entries),
        warnings: Vec::new(),
    })
}

/// Parse a plain TAR index and point each file directly at its original input
/// range. No payload bytes are copied into the normalized buffer, so selecting
/// one entry only streams that entry from the file adapter.
pub(crate) fn normalize_tar_lazy_if_valid(
    bytes: &[u8],
    original_input: Arc<dyn ArchiveInput>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<Option<NormalizedParts>, ArchiveError> {
    let Ok(tar) = TarArchive::parse(bytes, &tar_limits(limits)) else {
        return Ok(None);
    };
    let mut entries = Vec::with_capacity(tar.entries().len());
    for (index, entry) in tar.entries().iter().enumerate() {
        let len = entry.data_range.end.saturating_sub(entry.data_range.start) as u64;
        let data_range = ByteRange::new(entry.data_range.start as u64, len)
            .ok_or_else(|| super::format_data(stage, "TAR data range overflows".to_owned()))?;
        let id = EntryId(index as u32);
        entries.push(ArchiveEntry {
            id,
            raw_name: entry.raw_name.clone(),
            name_encoding: name_encoding(&entry.raw_name),
            unicode_path: UnicodePathState::Absent,
            method: CompressionMethod::Store,
            flags: 0,
            crc32: 0,
            compressed_size: entry.size,
            uncompressed_size: entry.size,
            local_header_offset: entry.header_offset as u64,
            data_range,
            descriptor_kind: DescriptorKind::None,
            kind: entry.kind,
            external_attributes: entry.mode,
            version_made_by: 0,
            decoded: false,
            has_integrity: false,
            zip64: false,
        });
    }
    Ok(Some(NormalizedParts {
        input: original_input,
        index: ArchiveIndex::from_normalized_entries(entries),
        warnings: Vec::new(),
    }))
}

pub(super) fn normalize_tar(
    bytes: &[u8],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<NormalizedArchive, ArchiveError> {
    let tar =
        TarArchive::parse(bytes, &tar_limits(limits)).map_err(|error| format_tar(stage, error))?;
    Ok(NormalizedArchive {
        entries: normalized_tar_entries(&tar, bytes),
        warnings: Vec::new(),
    })
}

fn format_tar(stage: ErrorStage, error: TarError) -> ArchiveError {
    super::format_data(stage, format!("TAR: {error}"))
}

/// Cheap first-block check used by the GZIP spool path before committing to a
/// TAR index. A full parse still validates checksums and every header.
/// Probe a plain TAR without reading its full contents into memory.
pub(crate) fn probe_tar_direct(
    input: &dyn arcty_formats::ArchiveInput,
    limits: &arcty_formats::IndexLimits,
    stage: ErrorStage,
) -> Result<usize, ArchiveError> {
    let tar = TarArchive::parse_input(input, &tar_limits(limits))
        .map_err(|error| format_tar(stage, error))?;
    Ok(tar.entries().len())
}

pub(crate) fn looks_like_tar_header(block: &[u8]) -> bool {
    if block.len() < 512 {
        return false;
    }
    if &block[257..262] == b"ustar" {
        return true;
    }
    let stored = std::str::from_utf8(&block[148..156]).ok().and_then(|text| {
        u64::from_str_radix(text.trim_matches(|c: char| c == ' ' || c == '\0'), 8).ok()
    });
    let Some(stored) = stored else { return false };
    let unsigned: u64 = block
        .iter()
        .enumerate()
        .map(|(index, &byte)| {
            if (148..156).contains(&index) {
                u64::from(b' ')
            } else {
                u64::from(byte)
            }
        })
        .sum();
    if stored == unsigned {
        return true;
    }
    let signed: i64 = block
        .iter()
        .enumerate()
        .map(|(index, &byte)| {
            if (148..156).contains(&index) {
                i64::from(b' ')
            } else {
                i64::from(byte as i8)
            }
        })
        .sum();
    stored == signed as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_tar_extension_case_insensitively() {
        assert!(is_tar_name(Path::new("archive.tar")));
        assert!(is_tar_name(Path::new("ARCHIVE.TAR")));
        assert!(!is_tar_name(Path::new("archive.tar.gz")));
    }
}
