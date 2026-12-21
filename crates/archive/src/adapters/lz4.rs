//! LZ4 frame adapter for `.lz4` and composite `.tar.lz4` / `.tlz4` archives.

use std::path::Path;

use arcty_codecs::crc32::crc32;
use arcty_codecs::lz4::decompress_lz4;
use arcty_formats::{CompressionMethod, EntryKind, IndexLimits};

use super::{format_data, name_encoding};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry};

pub(super) fn looks_like_lz4(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    magic == 0x184D_2204 || (0x184D_2A50..=0x184D_2A5F).contains(&magic)
}

pub(super) fn is_lz4_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.ends_with(".lz4") || name.ends_with(".tlz4")
}

fn is_tar_lz4_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.ends_with(".tar.lz4") || name.ends_with(".tlz4")
}

pub(super) fn normalize_lz4(
    bytes: &[u8],
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let output = decompress_lz4(bytes, limits.max_normalized_bytes)
        .map_err(|error| format_data(stage, format!("LZ4: {error}")))?;
    match super::tar::normalize_tar(&output, limits, stage) {
        Ok(normalized) => Ok((ArchiveFormat::TarLz4, normalized)),
        Err(tar_error) => {
            if path_hint.is_some_and(is_tar_lz4_name) {
                return Err(tar_error);
            }
            let raw_name = path_hint
                .and_then(|path| path.file_name())
                .map(|name| {
                    let text = name.to_string_lossy();
                    let text = text
                        .strip_suffix(".lz4")
                        .or_else(|| text.strip_suffix(".LZ4"))
                        .unwrap_or(&text);
                    text.as_bytes().to_vec()
                })
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| b"data".to_vec());
            let crc32_value = Some(crc32(&output));
            let size = output.len() as u64;
            Ok((
                ArchiveFormat::Lz4,
                NormalizedArchive {
                    entries: vec![NormalizedEntry {
                        name_encoding: name_encoding(&raw_name),
                        raw_name,
                        kind: EntryKind::File,
                        method: CompressionMethod::Store,
                        encrypted: false,
                        crc32: crc32_value,
                        declared_size: Some(size),
                        data: Some(output),
                    }],
                    warnings: Vec::new(),
                },
            ))
        }
    }
}
