//! LZ4 frame adapter for `.lz4` and composite `.tar.lz4` / `.tlz4` archives.

use std::path::Path;

use arcty_codecs::crc32::{crc32, Crc32};
use arcty_codecs::lz4::{decompress_lz4, decompress_lz4_reader_to_sink};
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, IndexLimits, UnicodePathState,
};

use super::{format_data, name_encoding};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry};
use crate::spool;

pub(crate) fn looks_like_lz4(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    magic == 0x184D_2204 || magic == 0x184C_2102 || (0x184D_2A50..=0x184D_2A5F).contains(&magic)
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

/// Stream an LZ4 frame (or TAR inside LZ4) into a disk spool, then expose
/// selected entries as lazy input ranges. Compressed input is bounded by
/// `read_all_bounded`; decoded payload memory is replaced by disk storage.
struct SequentialReader<'a> {
    input: &'a dyn ArchiveInput,
    offset: u64,
}

impl std::io::Read for SequentialReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.input.len().saturating_sub(self.offset);
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let count = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        self.input
            .read_exact_at(self.offset, &mut buf[..count])
            .map_err(|error| std::io::Error::other(error.message))?;
        self.offset += count as u64;
        Ok(count)
    }
}

pub(crate) fn open_lz4_spooled(
    input: &dyn ArchiveInput,
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let (mut spool_file, spool_path) = spool::create_spool()
        .map_err(|error| format_data(stage, format!("could not create LZ4 spool: {error}")))?;
    let mut spool_crc = Crc32::new();
    {
        let mut sink = |bytes: &[u8]| -> Result<(), String> {
            use std::io::Write;
            spool_file
                .write_all(bytes)
                .map_err(|error| error.to_string())?;
            spool_crc.update(bytes);
            Ok(())
        };
        if let Err(error) = decompress_lz4_reader_to_sink(
            SequentialReader { input, offset: 0 },
            u64::MAX,
            &mut sink,
        ) {
            spool::discard_spool(spool_file, &spool_path);
            return Err(format_data(stage, format!("LZ4: {error}")));
        }
    }
    let spool_input = match spool::finish_spool(spool_file, spool_path.clone()) {
        Ok(input) => input,
        Err(error) => {
            spool::remove_spool_path(&spool_path);
            return Err(format_data(
                stage,
                format!("could not seal LZ4 spool: {error}"),
            ));
        }
    };
    let spool_len = spool_input.len();
    if spool_len >= 6 {
        let mut magic = [0u8; 6];
        spool_input
            .read_exact_at(0, &mut magic)
            .map_err(|error| format_data(stage, format!("could not read spool: {error}")))?;
        if &magic == b"070701" || &magic == b"070702" {
            let archive = super::cpio::open_cpio_spooled(
                spool_input.clone(),
                ArchiveFormat::Lz4Cpio,
                limits,
                stage,
            )?;
            return Ok(archive);
        }
    }
    let is_tar_name = path_hint.is_some_and(is_tar_lz4_name);
    let looks_tar = if spool_len >= 512 {
        let mut block = [0u8; 512];
        spool_input
            .read_exact_at(0, &mut block)
            .map_err(|error| format_data(stage, format!("could not read LZ4 spool: {error}")))?;
        super::tar::looks_like_tar_header(&block)
    } else {
        false
    };
    if is_tar_name || looks_tar {
        match super::tar::open_tar_direct(spool_input.clone(), limits, stage) {
            Ok(parts) => {
                return Ok(crate::archive::Archive::from_parts(
                    ArchiveFormat::TarLz4,
                    parts,
                ));
            }
            Err(error) if is_tar_name => return Err(error),
            Err(_) => {}
        }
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
    let entry = ArchiveEntry {
        id: EntryId(0),
        raw_name: raw_name.clone(),
        name_encoding: name_encoding(&raw_name),
        unicode_path: UnicodePathState::Absent,
        method: CompressionMethod::Store,
        flags: 0,
        crc32: spool_crc.finalize(),
        compressed_size: spool_len,
        uncompressed_size: spool_len,
        local_header_offset: 0,
        data_range: ByteRange::new(0, spool_len)
            .ok_or_else(|| format_data(stage, "LZ4 spool range overflows".to_owned()))?,
        descriptor_kind: DescriptorKind::None,
        kind: EntryKind::File,
        external_attributes: 0,
        version_made_by: 0,
        decoded: false,
        has_integrity: true,
        zip64: false,
    };
    Ok(crate::archive::Archive::from_parts(
        ArchiveFormat::Lz4,
        crate::normalized::NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(vec![entry]),
            warnings: Vec::new(),
        },
    ))
}
