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

/// Parse RAR 4.x plaintext headers and expose Store entries as lazy ranges.
/// Compressed entries remain listed with their original method so planning
/// rejects them explicitly. Encrypted, split, solid and multi-volume headers
/// are rejected during open.
#[allow(clippy::chunks_exact_to_as_chunks)]
pub(crate) fn open_rar4(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, ArchiveIndex), ArchiveError> {
    open_rar4_at(input, 0, limits, stage)
}

/// Locate a RAR4 signature with a valid main header inside the SFX search
/// window (first 1 MiB), returning the offset of the signature.
pub(crate) fn locate_rar4(
    input: &dyn ArchiveInput,
    stage: ErrorStage,
) -> Result<Option<u64>, ArchiveError> {
    use arcty_codecs::crc32::crc32;
    let len = input.len();
    let window = len.min(1024 * 1024);
    if window < 20 {
        return Ok(None);
    }
    let mut bytes = vec![0u8; window as usize];
    input.read_exact_at(0, &mut bytes).map_err(|error| {
        ArchiveError::io(
            stage,
            format!("could not read SFX window: {}", error.message),
        )
    })?;
    let signature = b"Rar!\x1a\x07\x00";
    for start in 0..=(bytes.len() - signature.len()) {
        if &bytes[start..start + signature.len()] != signature {
            continue;
        }
        let Some(size_bytes) = bytes.get(start + 12..start + 14) else {
            continue;
        };
        let size = u16::from_le_bytes(size_bytes.try_into().unwrap()) as usize;
        if size < 7 || start + 7 + size > bytes.len() {
            continue;
        }
        let header = &bytes[start + 7..start + 7 + size];
        if header[2] != 0x73 {
            continue;
        }
        let stored = u16::from_le_bytes([header[0], header[1]]);
        if (crc32(&header[2..]) & 0xFFFF) as u16 != stored {
            continue;
        }
        return Ok(Some(start as u64));
    }
    Ok(None)
}

#[allow(clippy::chunks_exact_to_as_chunks)]
pub(crate) fn open_rar4_at(
    input: &dyn ArchiveInput,
    start: u64,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, ArchiveIndex), ArchiveError> {
    use arcty_codecs::crc32::crc32;
    let len = input.len();
    let mut pos = start + 7;
    let mut entries = Vec::new();
    let mut saw_main = false;
    loop {
        if pos + 7 > len {
            if pos == len {
                break;
            }
            return Err(format_data(stage, "RAR4 header is truncated".to_owned()));
        }
        let mut base = [0u8; 7];
        input.read_exact_at(pos, &mut base).map_err(|error| {
            ArchiveError::io(
                stage,
                format!("could not read RAR4 header: {}", error.message),
            )
        })?;
        let stored_crc = u16::from_le_bytes([base[0], base[1]]);
        let typ = base[2];
        let flags = u16::from_le_bytes([base[3], base[4]]);
        let size = u16::from_le_bytes([base[5], base[6]]) as u64;
        if size < 7 || pos + size > len {
            return Err(format_data(stage, "RAR4 header size is invalid".to_owned()));
        }
        let mut header = vec![0u8; size as usize];
        input.read_exact_at(pos, &mut header).map_err(|error| {
            ArchiveError::io(
                stage,
                format!("could not read RAR4 header: {}", error.message),
            )
        })?;
        let actual_crc = (crc32(&header[2..]) & 0xFFFF) as u16;
        if actual_crc != stored_crc {
            return Err(format_data(
                stage,
                format!("RAR4 header CRC mismatch at offset {pos}"),
            ));
        }
        let long_block = flags & 0x8000 != 0;
        match typ {
            0x73 => {
                // Main archive header.
                if flags & (0x0001 | 0x0008 | 0x0200) != 0 {
                    return Err(format_data(
                        stage,
                        "RAR4 multi-volume, solid or encrypted headers are not supported"
                            .to_owned(),
                    ));
                }
                saw_main = true;
            }
            0x74 => {
                // File header.
                if !saw_main {
                    return Err(format_data(
                        stage,
                        "RAR4 file header precedes main header".to_owned(),
                    ));
                }
                if flags & 0x0004 != 0 {
                    return Err(format_data(
                        stage,
                        "RAR4 encrypted entries are not supported".to_owned(),
                    ));
                }
                if flags & 0x0003 != 0 {
                    return Err(format_data(
                        stage,
                        "RAR4 split entries are not supported".to_owned(),
                    ));
                }
                let mut p = 7usize;
                if header.len() < p + 25 {
                    return Err(format_data(
                        stage,
                        "RAR4 file header is truncated".to_owned(),
                    ));
                }
                let mut pack = u32::from_le_bytes(header[p..p + 4].try_into().unwrap()) as u64;
                let mut unp = u32::from_le_bytes(header[p + 4..p + 8].try_into().unwrap()) as u64;
                p += 8;
                let _host = header[p];
                p += 1;
                let file_crc = u32::from_le_bytes(header[p..p + 4].try_into().unwrap());
                p += 4;
                let _ftime = u32::from_le_bytes(header[p..p + 4].try_into().unwrap());
                p += 4;
                let _ver = header[p];
                let method = header[p + 1];
                let name_size =
                    u16::from_le_bytes(header[p + 2..p + 4].try_into().unwrap()) as usize;
                let _attr = u32::from_le_bytes(header[p + 4..p + 8].try_into().unwrap());
                p += 8;
                if flags & 0x0100 != 0 {
                    if header.len() < p + 8 {
                        return Err(format_data(
                            stage,
                            "RAR4 large size fields are truncated".to_owned(),
                        ));
                    }
                    let high_pack = u32::from_le_bytes(header[p..p + 4].try_into().unwrap()) as u64;
                    let high_unp =
                        u32::from_le_bytes(header[p + 4..p + 8].try_into().unwrap()) as u64;
                    pack |= high_pack << 32;
                    unp |= high_unp << 32;
                    p += 8;
                }
                if name_size == 0
                    || name_size > limits.max_name_bytes
                    || p + name_size > header.len()
                {
                    return Err(format_data(stage, "RAR4 file name is invalid".to_owned()));
                }
                let mut name = header[p..p + name_size].to_vec();
                while name.last() == Some(&0) {
                    name.pop();
                }
                if flags & 0x0200 != 0 {
                    let mut units = Vec::with_capacity(name.len() / 2);
                    for pair in name.chunks_exact(2) {
                        units.push(u16::from_le_bytes([pair[0], pair[1]]));
                    }
                    name = String::from_utf16_lossy(&units).into_bytes();
                }
                if name.is_empty() {
                    return Err(format_data(stage, "RAR4 file name is empty".to_owned()));
                }
                let data_start = pos + size;
                let data_end = data_start
                    .checked_add(pack)
                    .filter(|&end| end <= len)
                    .ok_or_else(|| format_data(stage, "RAR4 file data is truncated".to_owned()))?;
                let is_directory = flags & 0x00E0 == 0x00E0;
                let id = EntryId(entries.len() as u32);
                if entries.len() >= limits.max_entries {
                    return Err(format_data(
                        stage,
                        "RAR4 entry count exceeds the limit".to_owned(),
                    ));
                }
                if is_directory {
                    entries.push(ArchiveEntry {
                        id,
                        raw_name: name.clone(),
                        name_encoding: name_encoding(&name),
                        unicode_path: UnicodePathState::Absent,
                        method: CompressionMethod::Store,
                        flags: 0,
                        crc32: 0,
                        compressed_size: 0,
                        uncompressed_size: 0,
                        local_header_offset: 0,
                        data_range: ByteRange::new(data_start, 0).unwrap(),
                        descriptor_kind: DescriptorKind::None,
                        kind: EntryKind::Directory,
                        external_attributes: 0,
                        version_made_by: 0,
                        decoded: false,
                        has_integrity: false,
                        zip64: false,
                    });
                } else if method == 0x30 {
                    let range = ByteRange::new(data_start, pack).ok_or_else(|| {
                        format_data(stage, "RAR4 data range overflows".to_owned())
                    })?;
                    entries.push(ArchiveEntry {
                        id,
                        raw_name: name.clone(),
                        name_encoding: name_encoding(&name),
                        unicode_path: UnicodePathState::Absent,
                        method: CompressionMethod::Store,
                        flags: 0,
                        crc32: file_crc,
                        compressed_size: pack,
                        uncompressed_size: unp,
                        local_header_offset: 0,
                        data_range: range,
                        descriptor_kind: DescriptorKind::None,
                        kind: EntryKind::File,
                        external_attributes: 0,
                        version_made_by: 0,
                        decoded: false,
                        has_integrity: true,
                        zip64: false,
                    });
                } else {
                    entries.push(ArchiveEntry {
                        id,
                        raw_name: name.clone(),
                        name_encoding: name_encoding(&name),
                        unicode_path: UnicodePathState::Absent,
                        method: CompressionMethod::Rar(method),
                        flags: 0,
                        crc32: 0,
                        compressed_size: pack,
                        uncompressed_size: unp,
                        local_header_offset: 0,
                        data_range: ByteRange::new(data_end, 0).unwrap(),
                        descriptor_kind: DescriptorKind::None,
                        kind: EntryKind::File,
                        external_attributes: 0,
                        version_made_by: 0,
                        decoded: false,
                        has_integrity: false,
                        zip64: false,
                    });
                }
                pos = data_end;
                continue;
            }
            0x7B => break,
            _ => {}
        }
        let mut next = pos + size;
        if long_block && typ != 0x74 {
            if pos + 11 > len {
                return Err(format_data(stage, "RAR4 add size is truncated".to_owned()));
            }
            let mut add = [0u8; 4];
            input.read_exact_at(pos + 7, &mut add).map_err(|error| {
                ArchiveError::io(
                    stage,
                    format!("could not read RAR4 add size: {}", error.message),
                )
            })?;
            next = next.saturating_add(u32::from_le_bytes(add) as u64);
        }
        if next <= pos || next > len {
            return Err(format_data(
                stage,
                "RAR4 header advance is invalid".to_owned(),
            ));
        }
        pos = next;
    }
    Ok((
        ArchiveFormat::Rar,
        ArchiveIndex::from_normalized_entries(entries),
    ))
}
