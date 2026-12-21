//! RAR5 adapter: plaintext headers and Store entries.

use arcty_codecs::crc32::Crc32;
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

/// Reader/Seek adapter over Arcty's range-addressed input for `rar-reader`.
struct RarInputReader<'a> {
    input: &'a dyn ArchiveInput,
    position: u64,
}

impl std::io::Read for RarInputReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = self.input.len();
        if self.position >= len || buf.is_empty() {
            return Ok(0);
        }
        let count = usize::try_from(len - self.position)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        self.input
            .read_exact_at(self.position, &mut buf[..count])
            .map_err(|error| std::io::Error::other(error.message))?;
        self.position += count as u64;
        Ok(count)
    }
}

impl std::io::Seek for RarInputReader<'_> {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        let new_position = match position {
            std::io::SeekFrom::Start(value) => value,
            std::io::SeekFrom::Current(delta) => self
                .position
                .checked_add_signed(delta)
                .ok_or_else(|| std::io::Error::other("RAR seek position overflows"))?,
            std::io::SeekFrom::End(delta) => self
                .input
                .len()
                .checked_add_signed(delta)
                .ok_or_else(|| std::io::Error::other("RAR seek position overflows"))?,
        };
        self.position = new_position;
        Ok(new_position)
    }
}

struct RarHashingWriter<'a> {
    file: &'a mut std::fs::File,
    crc: Crc32,
    length: u64,
}

impl std::io::Write for RarHashingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = std::io::Write::write(self.file, buf)?;
        self.crc.update(&buf[..written]);
        self.length += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(self.file)
    }
}

fn rar_method_byte(method: rar_reader::Method) -> u8 {
    match method {
        rar_reader::Method::Store => 0x30,
        rar_reader::Method::Fastest => 0x31,
        rar_reader::Method::Fast => 0x32,
        rar_reader::Method::Normal => 0x33,
        rar_reader::Method::Good => 0x34,
        rar_reader::Method::Best => 0x35,
        rar_reader::Method::Unknown(value) => value,
        _ => 0xFF,
    }
}

fn rar_reader_limits(limits: &IndexLimits) -> rar_reader::Limits {
    let mut reader_limits = rar_reader::Limits::default();
    reader_limits.max_entries = u32::try_from(limits.max_entries).unwrap_or(u32::MAX);
    reader_limits
}

pub(crate) fn open_rar_spooled(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let archive = rar_reader::Archive::with_limits(
        RarInputReader { input, position: 0 },
        rar_reader_limits(limits),
    )
    .map_err(|error| format_data(stage, format!("RAR: {error}")))?;
    spool_rar_archive(archive, stage)
}

/// In-memory volume reader for multi-volume RAR sets.
struct RarSliceReader<'a> {
    bytes: &'a [u8],
    position: u64,
}

impl std::io::Read for RarSliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = self.bytes.len() as u64;
        if self.position >= len || buf.is_empty() {
            return Ok(0);
        }
        let available = usize::try_from(len - self.position).unwrap_or(usize::MAX);
        let count = available.min(buf.len());
        let start = self.position as usize;
        buf[..count].copy_from_slice(&self.bytes[start..start + count]);
        self.position += count as u64;
        Ok(count)
    }
}

impl std::io::Seek for RarSliceReader<'_> {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        let new_position = match position {
            std::io::SeekFrom::Start(value) => value,
            std::io::SeekFrom::Current(delta) => self
                .position
                .checked_add_signed(delta)
                .ok_or_else(|| std::io::Error::other("RAR seek position overflows"))?,
            std::io::SeekFrom::End(delta) => (self.bytes.len() as u64)
                .checked_add_signed(delta)
                .ok_or_else(|| std::io::Error::other("RAR seek position overflows"))?,
        };
        self.position = new_position;
        Ok(new_position)
    }
}

/// Decode a multi-volume RAR4/RAR5 set supplied as ordered volume byte slices.
pub(crate) fn open_rar_multi_spooled(
    parts: &[Vec<u8>],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let Some(first) = parts.first() else {
        return Err(format_data(
            stage,
            "multi-volume RAR requires at least one volume".to_owned(),
        ));
    };
    let archive = rar_reader::Archive::with_volumes(
        RarSliceReader {
            bytes: first,
            position: 0,
        },
        |index| {
            let index = index as usize;
            if index < parts.len() {
                Ok(Some(RarSliceReader {
                    bytes: &parts[index],
                    position: 0,
                }))
            } else {
                Ok(None)
            }
        },
        rar_reader_limits(limits),
    )
    .map_err(|error| format_data(stage, format!("RAR: {error}")))?;
    spool_rar_archive(archive, stage)
}

/// Decode RAR4/RAR5 entries (including compressed and solid streams) into a
/// disk spool with `rar-reader`. Only extracted entries stay in memory during
/// their write; the archive index references spool ranges.
fn spool_rar_archive<R: std::io::Read + std::io::Seek>(
    mut archive: rar_reader::Archive<R>,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let metadata = archive.entries().to_vec();
    let (mut spool_file, spool_path) = crate::spool::create_spool()
        .map_err(|error| format_data(stage, format!("could not create RAR spool: {error}")))?;
    let mut spool_offset = 0u64;
    let mut entries = Vec::with_capacity(metadata.len());
    for (index, entry) in metadata.iter().enumerate() {
        let kind = match entry.kind {
            rar_reader::EntryKind::File => EntryKind::File,
            rar_reader::EntryKind::Directory => EntryKind::Directory,
            _ => EntryKind::Symlink,
        };
        let raw_name = entry.name.as_bytes().to_vec();
        let mut flags = 0u16;
        if entry.encrypted {
            flags |= 0x0001;
        }
        let mut method = CompressionMethod::Rar(rar_method_byte(entry.method));
        let mut data_range = ByteRange::new(spool_offset, 0).expect("empty byte range");
        let mut crc32_value = 0u32;
        let mut has_integrity = false;
        let mut uncompressed_size = entry.size;
        let mut compressed_size = entry.packed_size;
        if kind == EntryKind::File && !entry.encrypted {
            let mut writer = RarHashingWriter {
                file: &mut spool_file,
                crc: Crc32::new(),
                length: 0,
            };
            match archive.extract(index, &mut writer) {
                Ok(length) => {
                    let crc = writer.crc.clone().finalize();
                    let _ = writer.length;
                    data_range = ByteRange::new(spool_offset, length).ok_or_else(|| {
                        format_data(stage, "RAR spool range overflows".to_owned())
                    })?;
                    spool_offset += length;
                    crc32_value = crc;
                    has_integrity = true;
                    uncompressed_size = length;
                    method = CompressionMethod::Store;
                }
                Err(rar_reader::Error::Unsupported(rar_reader::Unsupported::EncryptedData)) => {
                    flags |= 0x0001;
                    uncompressed_size = entry.size;
                    compressed_size = entry.packed_size;
                }
                Err(error) => {
                    crate::spool::discard_spool(spool_file, &spool_path);
                    return Err(format_data(stage, format!("RAR: {error}")));
                }
            }
        } else if kind != EntryKind::File {
            method = CompressionMethod::Store;
            uncompressed_size = 0;
            compressed_size = 0;
            data_range = ByteRange::new(spool_offset, 0).expect("empty byte range");
        }
        entries.push(ArchiveEntry {
            id: EntryId(index as u32),
            raw_name: raw_name.clone(),
            name_encoding: name_encoding(&raw_name),
            unicode_path: UnicodePathState::Absent,
            method,
            flags,
            crc32: crc32_value,
            compressed_size,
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
    let spool_input = match crate::spool::finish_spool(spool_file, spool_path.clone()) {
        Ok(input) => input,
        Err(error) => {
            crate::spool::remove_spool_path(&spool_path);
            return Err(format_data(
                stage,
                format!("could not seal RAR spool: {error}"),
            ));
        }
    };
    Ok(crate::archive::Archive::from_parts(
        ArchiveFormat::Rar,
        crate::normalized::NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(entries),
            warnings: Vec::new(),
        },
    ))
}

/// Open RAR4/RAR5 with the lazy Store path when possible, or spool through
/// `rar-reader` when any file entry needs real decompression.
pub(crate) fn open_rar_auto(
    input: std::sync::Arc<dyn ArchiveInput>,
    rar4: bool,
    start: u64,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let (format, index) = if rar4 {
        open_rar4_at(&*input, start, limits, stage)?
    } else {
        open_rar(&*input, limits, stage)?
    };
    if needs_rar_spool(&index) {
        return open_rar_spooled(&*input, limits, stage);
    }
    Ok(crate::archive::Archive::from_parts(
        format,
        crate::normalized::NormalizedParts {
            input,
            index,
            warnings: Vec::new(),
        },
    ))
}

/// True when the lazy RAR index contains a file that needs real
/// decompression instead of a direct Store range.
pub(crate) fn needs_rar_spool(index: &ArchiveIndex) -> bool {
    index.entries().iter().any(|entry| {
        entry.kind == EntryKind::File && matches!(entry.method, CompressionMethod::Rar(_))
    })
}
