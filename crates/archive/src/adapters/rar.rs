//! RAR5 adapter: plaintext headers and Store entries.

use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, IndexLimits, RarArchive, RarEntryKind, RarError, RarLimits, RarMethod,
    UnicodePathState,
};

use super::{format_data, name_encoding, SliceInput};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry};

pub(super) fn normalize_rar(
    bytes: &[u8],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let input = SliceInput(bytes);
    let rar_limits = RarLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_name_bytes: limits.max_name_bytes,
        max_data_bytes: limits.max_normalized_bytes,
        ..RarLimits::default()
    };
    let archive =
        RarArchive::parse(&input, &rar_limits).map_err(|error| format_rar(stage, error))?;
    let mut entries = Vec::with_capacity(archive.entries().len());
    let mut warnings = Vec::new();
    if archive.is_solid() {
        warnings.push("RAR5 archive is solid; only listing is available".to_owned());
    }
    if archive.is_multivolume() {
        warnings.push("RAR5 archive is multi-volume; extraction is unavailable".to_owned());
    }
    for entry in archive.entries() {
        let kind = match entry.kind {
            RarEntryKind::File => EntryKind::File,
            RarEntryKind::Directory => EntryKind::Directory,
            RarEntryKind::Symlink | RarEntryKind::HardLink => EntryKind::Symlink,
            RarEntryKind::Special | RarEntryKind::Service => EntryKind::Special,
        };
        let encrypted = entry.encrypted;
        let method = CompressionMethod::Rar(entry.method.as_u8());
        let can_extract = entry.kind == RarEntryKind::File
            && !encrypted
            && !archive.is_solid()
            && !archive.is_multivolume()
            && !entry.is_split()
            && entry.method == RarMethod::Store;
        let data = if kind == EntryKind::File {
            if can_extract {
                match archive.extract_entry(entry, &rar_limits) {
                    Ok(data) => Some(data),
                    Err(error) => {
                        warnings.push(format!("entry {}: {error}", entry.id));
                        None
                    }
                }
            } else {
                None
            }
        } else {
            Some(Vec::new())
        };
        let crc32 = if kind == EntryKind::File && data.is_some() {
            entry.crc32
        } else {
            None
        };
        entries.push(NormalizedEntry {
            raw_name: entry.raw_name.clone(),
            name_encoding: name_encoding(&entry.raw_name),
            kind,
            method,
            encrypted,
            crc32,
            declared_size: entry.size,
            data,
        });
    }
    Ok((ArchiveFormat::Rar, NormalizedArchive { entries, warnings }))
}

fn format_rar(stage: ErrorStage, error: RarError) -> ArchiveError {
    format_data(stage, format!("RAR: {error}"))
}

/// Parse RAR5 headers directly from the input. Store entries become lazy
/// ranges; compressed, encrypted, solid and split entries remain listed with
/// their original method so planning rejects them explicitly.
pub(crate) fn open_rar(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, ArchiveIndex), ArchiveError> {
    let rar_limits = RarLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_name_bytes: limits.max_name_bytes,
        ..RarLimits::default()
    };
    let archive =
        RarArchive::parse(input, &rar_limits).map_err(|error| format_rar(stage, error))?;
    let entries = archive
        .entries()
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let kind = match entry.kind {
                RarEntryKind::File => EntryKind::File,
                RarEntryKind::Directory => EntryKind::Directory,
                RarEntryKind::Symlink => EntryKind::Symlink,
                RarEntryKind::HardLink | RarEntryKind::Special | RarEntryKind::Service => {
                    EntryKind::Special
                }
            };
            let can_stream = kind == EntryKind::File
                && entry.method == RarMethod::Store
                && !entry.encrypted
                && !entry.is_split()
                && !entry.is_solid()
                && !archive.is_solid()
                && !archive.is_multivolume()
                && entry.data_range.is_some();
            let data_range = entry
                .data_range
                .unwrap_or_else(|| ByteRange::new(0, 0).expect("empty byte range"));
            let (method, decoded, has_integrity, crc32, uncompressed_size) = if can_stream {
                (
                    CompressionMethod::Store,
                    false,
                    entry.crc32.is_some(),
                    entry.crc32.unwrap_or(0),
                    entry.size.unwrap_or(data_range.len()),
                )
            } else {
                (
                    CompressionMethod::Rar(entry.method.as_u8()),
                    false,
                    false,
                    0,
                    entry.size.unwrap_or(data_range.len()),
                )
            };
            ArchiveEntry {
                id: EntryId(index as u32),
                raw_name: entry.raw_name.clone(),
                name_encoding: name_encoding(&entry.raw_name),
                unicode_path: UnicodePathState::Absent,
                method,
                flags: 0x0800 | if entry.encrypted { 0x0001 } else { 0 },
                crc32,
                compressed_size: data_range.len(),
                uncompressed_size,
                local_header_offset: entry.header_offset,
                data_range,
                descriptor_kind: DescriptorKind::None,
                kind,
                external_attributes: 0,
                version_made_by: 0,
                decoded,
                has_integrity,
                zip64: false,
            }
        })
        .collect();
    Ok((
        ArchiveFormat::Rar,
        ArchiveIndex::from_normalized_entries(entries),
    ))
}
