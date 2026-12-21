//! 7z adapter: decode supported entries into normalized payloads.

use arcty_formats::{
    CompressionMethod, EntryKind, FormatErrorKind, IndexLimits, SevenZArchive, SevenZEntryKind,
    SevenZLimits, SevenZMethod,
};

use super::{name_encoding, SliceInput};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry};

pub(super) fn normalize_sevenz(
    bytes: &[u8],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let input = SliceInput(bytes);
    let sevenz_limits = SevenZLimits {
        max_entries: limits.max_entries,
        max_packed_stream_size: limits.max_normalized_bytes,
        max_unpacked_size: limits.max_normalized_bytes,
        max_output_size: limits.max_normalized_bytes,
        max_header_unpacked: SevenZLimits::default()
            .max_header_unpacked
            .min(limits.max_normalized_bytes),
        ..SevenZLimits::default()
    };
    let archive = SevenZArchive::open(&input, &sevenz_limits)
        .map_err(|error| ArchiveError::from_format(stage, error))?;
    let mut entries = Vec::with_capacity(archive.entries().len());
    let mut warnings = Vec::new();
    for entry in archive.entries() {
        let kind = match entry.kind {
            SevenZEntryKind::File => EntryKind::File,
            SevenZEntryKind::Directory => EntryKind::Directory,
            SevenZEntryKind::Anti => EntryKind::Special,
        };
        let method = entry
            .method
            .map(sevenz_method)
            .unwrap_or(CompressionMethod::Store);
        let mut encrypted = false;
        let mut data = None;
        let mut crc32 = None;
        if kind == EntryKind::File {
            if entry.has_stream {
                match archive.read_entry_with_budget(&input, entry.id, limits.max_normalized_bytes)
                {
                    Ok(decoded) => {
                        crc32 = entry.crc32;
                        data = Some(decoded);
                    }
                    Err(error)
                        if matches!(
                            error.kind,
                            FormatErrorKind::UnsupportedMethod(_)
                                | FormatErrorKind::UnsupportedFeature(_)
                                | FormatErrorKind::MissingVolume
                                | FormatErrorKind::Encrypted
                        ) =>
                    {
                        encrypted = matches!(error.kind, FormatErrorKind::Encrypted);
                        warnings.push(format!("entry {}: {error}", entry.id.0));
                    }
                    Err(error) => return Err(ArchiveError::from_format(stage, error)),
                }
            } else {
                crc32 = entry.crc32;
                data = Some(Vec::new());
            }
        } else {
            data = Some(Vec::new());
        }
        let raw_name = entry.name.as_bytes().to_vec();
        entries.push(NormalizedEntry {
            name_encoding: name_encoding(&raw_name),
            raw_name,
            kind,
            method,
            encrypted,
            crc32,
            declared_size: Some(entry.size),
            data,
        });
    }
    Ok((
        ArchiveFormat::SevenZ,
        NormalizedArchive { entries, warnings },
    ))
}

pub(super) fn sevenz_method(method: SevenZMethod) -> CompressionMethod {
    match method {
        SevenZMethod::Copy => CompressionMethod::SevenZip(0),
        SevenZMethod::Lzma => CompressionMethod::SevenZip(0x03_01_01),
        SevenZMethod::Lzma2 => CompressionMethod::SevenZip(0x21),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_supported_7z_method_ids() {
        assert_eq!(
            sevenz_method(SevenZMethod::Copy),
            CompressionMethod::SevenZip(0)
        );
        assert_eq!(
            sevenz_method(SevenZMethod::Lzma),
            CompressionMethod::SevenZip(0x03_01_01)
        );
        assert_eq!(
            sevenz_method(SevenZMethod::Lzma2),
            CompressionMethod::SevenZip(0x21)
        );
    }
}
