//! TAR adapter: parse TAR bytes into normalized entries.

use std::path::Path;

use arcty_formats::{CompressionMethod, EntryKind, IndexLimits, TarArchive, TarError, TarLimits};

use super::name_encoding;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry};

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

pub(super) fn tar_limits(limits: &IndexLimits) -> TarLimits {
    TarLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_total_data_bytes: limits.max_normalized_bytes,
    }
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
