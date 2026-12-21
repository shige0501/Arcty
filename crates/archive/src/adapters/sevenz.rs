//! 7z adapter: decode supported entries into normalized payloads.

use std::collections::HashMap;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    CompressionMethod, EntryId, EntryKind, FormatError, FormatErrorKind, IndexLimits,
    SevenZArchive, SevenZEntry, SevenZEntryKind, SevenZLimits, SevenZMethod,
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
    let mut folder_cache: HashMap<usize, Vec<u8>> = HashMap::new();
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
                match decode_entry_cached(
                    &archive,
                    &input,
                    entry,
                    limits.max_normalized_bytes,
                    &mut folder_cache,
                ) {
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

/// Decode each solid folder at most once, then verify and copy only the
/// requested substream. Decoding the folder per entry is quadratic for a
/// solid archive that contains many small files.
fn entry_format_error(kind: FormatErrorKind, id: EntryId) -> FormatError {
    FormatError {
        kind,
        offset: None,
        entry: Some(id),
    }
}

fn decode_entry_cached(
    archive: &SevenZArchive,
    input: &SliceInput,
    entry: &SevenZEntry,
    budget: u64,
    folder_cache: &mut HashMap<usize, Vec<u8>>,
) -> Result<Vec<u8>, FormatError> {
    let Some(folder_index) = entry.folder_index else {
        return Err(entry_format_error(
            FormatErrorKind::InvalidData("7z file entry has no folder".to_owned()),
            entry.id,
        ));
    };
    if let std::collections::hash_map::Entry::Vacant(slot) = folder_cache.entry(folder_index) {
        let decoded = archive.decode_folder_with_budget(input, folder_index, budget)?;
        slot.insert(decoded);
    }
    let full = &folder_cache[&folder_index];
    let start = usize::try_from(entry.offset_in_folder).map_err(|_| {
        entry_format_error(
            FormatErrorKind::InvalidData("7z entry offset does not fit address space".to_owned()),
            entry.id,
        )
    })?;
    let length = usize::try_from(entry.size).map_err(|_| {
        entry_format_error(
            FormatErrorKind::InvalidData("7z entry size does not fit address space".to_owned()),
            entry.id,
        )
    })?;
    let end = start.checked_add(length).ok_or_else(|| {
        entry_format_error(
            FormatErrorKind::InvalidData("7z entry range overflows".to_owned()),
            entry.id,
        )
    })?;
    let slice = full.get(start..end).ok_or_else(|| {
        entry_format_error(
            FormatErrorKind::InvalidData(
                "7z entry range lies outside its folder output".to_owned(),
            ),
            entry.id,
        )
    })?;
    if let Some(expected) = entry.crc32 {
        let actual = crc32(slice);
        if actual != expected {
            return Err(entry_format_error(
                FormatErrorKind::ChecksumMismatch { expected, actual },
                entry.id,
            ));
        }
    }
    Ok(slice.to_vec())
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
