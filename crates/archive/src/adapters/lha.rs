//! LHA/LZH adapter: header levels 0-2 and supported static-Huffman methods.

use std::path::Path;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, IndexLimits, LhaArchive, LhaDecodeError, LhaError, LhaLimits,
    UnicodePathState,
};

use super::{format_data, name_encoding, SliceInput};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry, NormalizedParts};
use crate::spool;

pub(crate) fn looks_like_lha(bytes: &[u8]) -> bool {
    bytes.len() >= 22
        && bytes[2] == b'-'
        && bytes[6] == b'-'
        && matches!(bytes[20], 0..=3)
        && bytes[3..6].iter().all(|byte| byte.is_ascii_alphanumeric())
}

pub(crate) fn is_lha_name(path: &Path) -> bool {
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

/// Parse LHA headers directly from the input and decode each supported file
/// entry on demand into a disk spool. No decoded payload stays in memory after
/// its entry is written; selected extraction streams spool ranges.
pub(crate) fn open_lha_spooled(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let lha_limits = LhaLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_name_bytes: limits.max_name_bytes,
        ..LhaLimits::default()
    };
    let archive =
        LhaArchive::parse(input, &lha_limits).map_err(|error| format_lha(stage, error))?;
    let (mut spool_file, spool_path) = spool::create_spool()
        .map_err(|error| format_data(stage, format!("could not create LHA spool: {error}")))?;
    let mut spool_offset = 0u64;
    let mut entries = Vec::with_capacity(archive.entries().len());
    let mut warnings = Vec::new();
    for (index, entry) in archive.entries().iter().enumerate() {
        let raw_name: Vec<u8> = entry
            .raw_name
            .iter()
            .map(|&byte| if byte == 0xFF { b'/' } else { byte })
            .collect();
        let mut method = CompressionMethod::Lha(entry.method.id());
        let mut data_range = ByteRange::new(0, 0).expect("empty byte range");
        let mut crc32_value = 0u32;
        let mut has_integrity = false;
        let mut uncompressed_size = entry.original_size;
        if entry.kind == EntryKind::File && entry.method.is_supported() {
            let compressed_len = usize::try_from(entry.data_range.len()).map_err(|_| {
                format_data(stage, "LHA compressed range is not addressable".to_owned())
            })?;
            let mut compressed = vec![0u8; compressed_len];
            input
                .read_exact_at(entry.data_range.offset(), &mut compressed)
                .map_err(|error| {
                    format_data(stage, format!("could not read LHA entry data: {error}"))
                })?;
            match entry.decode_with_limit(&compressed, limits.max_normalized_bytes) {
                Ok(decoded) => {
                    use std::io::Write;
                    spool_file.write_all(&decoded).map_err(|error| {
                        format_data(stage, format!("could not write LHA spool: {error}"))
                    })?;
                    let len = decoded.len() as u64;
                    data_range = ByteRange::new(spool_offset, len).ok_or_else(|| {
                        format_data(stage, "LHA spool range overflows".to_owned())
                    })?;
                    spool_offset += len;
                    uncompressed_size = len;
                    crc32_value = crc32(&decoded);
                    has_integrity = true;
                    method = CompressionMethod::Store;
                }
                Err(LhaDecodeError::UnsupportedMethod(_)) => {
                    warnings.push(format!("entry {}: unsupported LHA method", entry.id.0));
                }
                Err(error) => {
                    spool::remove_spool_path(&spool_path);
                    return Err(format_data(stage, format!("LHA: {error}")));
                }
            }
        } else if entry.kind == EntryKind::File {
            warnings.push(format!(
                "entry {}: unsupported LHA method {}",
                entry.id.0, entry.method
            ));
        }
        entries.push(ArchiveEntry {
            id: EntryId(index as u32),
            raw_name: raw_name.clone(),
            name_encoding: name_encoding(&raw_name),
            unicode_path: UnicodePathState::Absent,
            method,
            flags: 0,
            crc32: crc32_value,
            compressed_size: uncompressed_size,
            uncompressed_size,
            local_header_offset: 0,
            data_range,
            descriptor_kind: DescriptorKind::None,
            kind: entry.kind,
            external_attributes: 0,
            version_made_by: 0,
            decoded: false,
            has_integrity,
            zip64: false,
        });
    }
    let spool_input = match spool::finish_spool(spool_file, spool_path.clone()) {
        Ok(input) => input,
        Err(error) => {
            spool::remove_spool_path(&spool_path);
            return Err(format_data(
                stage,
                format!("could not seal LHA spool: {error}"),
            ));
        }
    };
    Ok(crate::archive::Archive::from_parts(
        ArchiveFormat::Lha,
        NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(entries),
            warnings,
        },
    ))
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
        header[20] = 4;
        assert!(!looks_like_lha(&header));
        assert!(is_lha_name(Path::new("archive.LZH")));
        assert!(is_lha_name(Path::new("archive.lha")));
        assert!(!is_lha_name(Path::new("archive.zip")));
    }
}
