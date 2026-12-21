//! 7z adapter: decode supported entries into normalized payloads.

use std::collections::HashMap;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, FormatError, FormatErrorKind, IndexLimits, SevenZArchive, SevenZEntry,
    SevenZEntryKind, SevenZLimits, SevenZMethod, UnicodePathState,
};

use super::{format_data, name_encoding, SliceInput};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry, NormalizedParts};
use crate::spool;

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
        password: limits.password.clone(),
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

/// Open 7z headers directly from the input, decode each folder once into a
/// disk spool, and expose every file entry as a lazy spool range. The folder
/// payload is the only in-memory decode buffer and is dropped after writing.
pub(crate) fn open_sevenz_spooled(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
    zstd_dictionary: Option<&[u8]>,
) -> Result<crate::archive::Archive, ArchiveError> {
    let sevenz_limits = SevenZLimits {
        max_entries: limits.max_entries,
        max_packed_stream_size: limits.max_normalized_bytes,
        max_unpacked_size: limits.max_normalized_bytes,
        max_output_size: limits.max_normalized_bytes,
        max_header_unpacked: SevenZLimits::default()
            .max_header_unpacked
            .min(limits.max_normalized_bytes),
        zstd_dictionary: zstd_dictionary.map(|dict| std::sync::Arc::new(dict.to_vec())),
        password: limits.password.clone(),
        ..SevenZLimits::default()
    };
    let archive = SevenZArchive::open(input, &sevenz_limits)
        .map_err(|error| ArchiveError::from_format(stage, error))?;
    let (mut spool_file, spool_path): (std::fs::File, std::path::PathBuf) =
        spool::create_spool()
            .map_err(|error| format_data(stage, format!("could not create 7z spool: {error}")))?;
    let mut spool_offset = 0u64;
    let mut folders: HashMap<usize, Result<(u64, u64), FormatError>> = HashMap::new();
    let mut entries = Vec::with_capacity(archive.entries().len());
    let mut warnings = Vec::new();
    for entry in archive.entries() {
        let kind = match entry.kind {
            SevenZEntryKind::File => EntryKind::File,
            SevenZEntryKind::Directory => EntryKind::Directory,
            SevenZEntryKind::Anti => EntryKind::Special,
        };
        let raw_name = entry.name.as_bytes().to_vec();
        let method: CompressionMethod;
        let mut encrypted = false;
        let mut data_range = ByteRange::new(0, 0).expect("empty byte range");
        let mut crc32_value = 0u32;
        let mut has_integrity = false;
        let mut uncompressed_size = entry.size;
        if kind == EntryKind::File && entry.has_stream {
            let Some(folder_index) = entry.folder_index else {
                return Err(ArchiveError::from_format(
                    stage,
                    entry_format_error(
                        FormatErrorKind::InvalidData("7z file entry has no folder".to_owned()),
                        entry.id,
                    ),
                ));
            };
            if let std::collections::hash_map::Entry::Vacant(slot) = folders.entry(folder_index) {
                let result = match archive.decode_folder_with_budget(
                    input,
                    folder_index,
                    limits.max_normalized_bytes,
                ) {
                    Ok(full) => {
                        use std::io::Write;
                        if let Err(error) = spool_file.write_all(&full) {
                            spool::remove_spool_path(&spool_path);
                            return Err(format_data(
                                stage,
                                format!("could not write 7z spool: {error}"),
                            ));
                        }
                        let len = full.len() as u64;
                        let base = spool_offset;
                        spool_offset += len;
                        Ok((base, len))
                    }
                    Err(error) => Err(error),
                };
                slot.insert(result);
            }
            match &folders[&folder_index] {
                Ok((base, folder_len)) => {
                    let Some(end_offset) = entry.offset_in_folder.checked_add(entry.size) else {
                        return Err(ArchiveError::from_format(
                            stage,
                            entry_format_error(
                                FormatErrorKind::InvalidData("7z entry range overflows".to_owned()),
                                entry.id,
                            ),
                        ));
                    };
                    if end_offset > *folder_len {
                        return Err(ArchiveError::from_format(
                            stage,
                            entry_format_error(
                                FormatErrorKind::InvalidData(
                                    "7z entry range lies outside its folder output".to_owned(),
                                ),
                                entry.id,
                            ),
                        ));
                    }
                    let base_offset =
                        base.checked_add(entry.offset_in_folder).ok_or_else(|| {
                            ArchiveError::from_format(
                                stage,
                                entry_format_error(
                                    FormatErrorKind::InvalidData(
                                        "7z spool offset overflows".to_owned(),
                                    ),
                                    entry.id,
                                ),
                            )
                        })?;
                    data_range = ByteRange::new(base_offset, entry.size).ok_or_else(|| {
                        ArchiveError::from_format(
                            stage,
                            entry_format_error(
                                FormatErrorKind::InvalidData("7z spool range overflows".to_owned()),
                                entry.id,
                            ),
                        )
                    })?;
                    method = CompressionMethod::Store;
                    has_integrity = entry.crc32.is_some();
                    crc32_value = entry.crc32.unwrap_or(0);
                    uncompressed_size = entry.size;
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
                    method = CompressionMethod::Other(u16::MAX);
                    has_integrity = false;
                    crc32_value = 0;
                }
                Err(error) => {
                    spool::remove_spool_path(&spool_path);
                    return Err(ArchiveError::from_format(stage, error.clone()));
                }
            }
        } else if kind == EntryKind::File {
            method = CompressionMethod::Store;
            has_integrity = entry.crc32.is_some();
            crc32_value = entry.crc32.unwrap_or(0);
        } else {
            method = CompressionMethod::Store;
            uncompressed_size = entry.size;
        }
        entries.push(ArchiveEntry {
            id: entry.id,
            raw_name: raw_name.clone(),
            name_encoding: name_encoding(&raw_name),
            unicode_path: UnicodePathState::Absent,
            method,
            flags: 0x0800 | if encrypted { 0x0001 } else { 0 },
            crc32: crc32_value,
            compressed_size: uncompressed_size,
            uncompressed_size,
            local_header_offset: 0,
            data_range,
            descriptor_kind: DescriptorKind::None,
            kind,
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
                format!("could not seal 7z spool: {error}"),
            ));
        }
    };
    Ok(crate::archive::Archive::from_parts(
        ArchiveFormat::SevenZ,
        NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(entries),
            warnings,
        },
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
        SevenZMethod::BcjX86 => CompressionMethod::SevenZip(0x03_03_01_03),
        SevenZMethod::Bcj2 => CompressionMethod::SevenZip(0x03_03_01_1b),
        SevenZMethod::BcjArm => CompressionMethod::SevenZip(0x03_03_05_01),
        SevenZMethod::BcjArmThumb => CompressionMethod::SevenZip(0x03_03_07_01),
        SevenZMethod::BcjPowerPc => CompressionMethod::SevenZip(0x03_03_02_05),
        SevenZMethod::BcjSparc => CompressionMethod::SevenZip(0x03_03_08_05),
        SevenZMethod::BcjIa64 => CompressionMethod::SevenZip(0x03_03_04_01),
        SevenZMethod::Delta => CompressionMethod::SevenZip(0x03),
        SevenZMethod::Aes => CompressionMethod::SevenZip(0x06_f1_07_01),
        SevenZMethod::Ppmd => CompressionMethod::SevenZip(0x03_04_01),
        SevenZMethod::Bzip2 => CompressionMethod::SevenZip(0x04_02_02),
        SevenZMethod::Deflate => CompressionMethod::SevenZip(0x04_01_08),
        SevenZMethod::Zstd => CompressionMethod::SevenZip(0x04_f7_11_01),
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
