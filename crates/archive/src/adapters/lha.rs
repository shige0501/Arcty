//! LHA/LZH adapter: header levels 0-2 and supported static-Huffman methods.

use std::path::Path;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    CompressionMethod, EntryKind, IndexLimits, LhaArchive, LhaDecodeError, LhaError, LhaLimits,
};

use super::{format_data, name_encoding, SliceInput};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry};

pub(super) fn looks_like_lha(bytes: &[u8]) -> bool {
    bytes.len() >= 22
        && bytes[2] == b'-'
        && bytes[6] == b'-'
        && matches!(bytes[20], 0..=2)
        && bytes[3..6].iter().all(|byte| byte.is_ascii_alphanumeric())
}

pub(super) fn is_lha_name(path: &Path) -> bool {
    path.file_name()
        .map(|name| {
            let name = name.to_string_lossy().to_ascii_lowercase();
            name.ends_with(".lzh") || name.ends_with(".lha")
        })
        .unwrap_or(false)
}

pub(super) fn normalize_lha(
    bytes: &[u8],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let input = SliceInput(bytes);
    let lha_limits = LhaLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_name_bytes: limits.max_name_bytes,
        ..LhaLimits::default()
    };
    let archive =
        LhaArchive::parse(&input, &lha_limits).map_err(|error| format_lha(stage, error))?;
    let mut entries = Vec::with_capacity(archive.entries().len());
    let mut warnings = Vec::new();
    for entry in archive.entries() {
        let method = CompressionMethod::Lha(entry.method.id());
        let mut data = None;
        let mut crc32_value = None;
        if entry.kind == EntryKind::File {
            if entry.method.is_supported() {
                let start = usize::try_from(entry.data_range.offset()).map_err(|_| {
                    format_data(
                        stage,
                        "LHA data offset does not fit address space".to_owned(),
                    )
                })?;
                let end = usize::try_from(entry.data_range.end()).map_err(|_| {
                    format_data(stage, "LHA data end does not fit address space".to_owned())
                })?;
                let compressed = bytes.get(start..end).ok_or_else(|| {
                    format_data(stage, "LHA data range lies outside input".to_owned())
                })?;
                match entry.decode_with_limit(compressed, limits.max_normalized_bytes) {
                    Ok(decoded) => {
                        crc32_value = Some(crc32(&decoded));
                        data = Some(decoded);
                    }
                    Err(LhaDecodeError::UnsupportedMethod(_)) => {
                        warnings.push(format!("entry {}: unsupported LHA method", entry.id.0));
                    }
                    Err(error) => return Err(format_data(stage, format!("LHA: {error}"))),
                }
            } else {
                warnings.push(format!(
                    "entry {}: unsupported LHA method {}",
                    entry.id.0, entry.method
                ));
            }
        } else {
            data = Some(Vec::new());
        }
        // Older LHA headers use 0xFF as the path separator. Shift-JIS trail
        // bytes never take 0xFF, so normalizing it before charset decoding is
        // safe and lets level-0/1 directory entries share the common policy.
        let raw_name: Vec<u8> = entry
            .raw_name
            .iter()
            .map(|&byte| if byte == 0xFF { b'/' } else { byte })
            .collect();
        entries.push(NormalizedEntry {
            name_encoding: name_encoding(&raw_name),
            raw_name,
            kind: entry.kind,
            method,
            encrypted: false,
            crc32: crc32_value,
            declared_size: Some(entry.original_size),
            data,
        });
    }
    Ok((ArchiveFormat::Lha, NormalizedArchive { entries, warnings }))
}

fn format_lha(stage: ErrorStage, error: LhaError) -> ArchiveError {
    format_data(stage, format!("LHA: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_lha_method_header_shape_and_extensions() {
        let mut header = [0u8; 22];
        header[2..7].copy_from_slice(b"-lh5-");
        header[20] = 2;
        assert!(looks_like_lha(&header));
        header[20] = 3;
        assert!(!looks_like_lha(&header));
        assert!(is_lha_name(Path::new("archive.LZH")));
        assert!(is_lha_name(Path::new("archive.lha")));
        assert!(!is_lha_name(Path::new("archive.zip")));
    }
}
