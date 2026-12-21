//! bzip2 adapter: decode into a disk spool, then expose lazy file/TAR ranges.

use std::path::Path;

use arcty_codecs::bzip2::decompress_bzip2_reader_to_sink;
use arcty_codecs::crc32::Crc32;
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, IndexLimits, UnicodePathState,
};

use super::{format_data, name_encoding};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::spool;

pub(crate) fn looks_like_bzip2(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..3] == *b"BZh" && (b'1'..=b'9').contains(&bytes[3])
}

fn is_tar_bz2_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.ends_with(".tar.bz2") || name.ends_with(".tbz2") || name.ends_with(".tbz")
}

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

pub(crate) fn open_bzip2_spooled(
    input: &dyn ArchiveInput,
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let (mut spool_file, spool_path) = spool::create_spool()
        .map_err(|error| format_data(stage, format!("could not create bzip2 spool: {error}")))?;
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
        if let Err(error) = decompress_bzip2_reader_to_sink(
            SequentialReader { input, offset: 0 },
            u64::MAX,
            &mut sink,
        ) {
            spool::discard_spool(spool_file, &spool_path);
            return Err(format_data(stage, format!("bzip2: {error}")));
        }
    }
    let spool_input = match spool::finish_spool(spool_file, spool_path.clone()) {
        Ok(input) => input,
        Err(error) => {
            spool::remove_spool_path(&spool_path);
            return Err(format_data(
                stage,
                format!("could not seal bzip2 spool: {error}"),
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
                ArchiveFormat::Bz2Cpio,
                limits,
                stage,
            )?;
            return Ok(archive);
        }
    }
    let looks_tar = if spool_len >= 512 {
        let mut block = [0u8; 512];
        spool_input
            .read_exact_at(0, &mut block)
            .map_err(|error| format_data(stage, format!("could not read bzip2 spool: {error}")))?;
        super::tar::looks_like_tar_header(&block)
    } else {
        false
    };
    if looks_tar {
        match super::tar::open_tar_direct(spool_input.clone(), limits, stage) {
            Ok(parts) => {
                return Ok(crate::archive::Archive::from_parts(
                    ArchiveFormat::TarBz2,
                    parts,
                ));
            }
            Err(error) if path_hint.is_some_and(is_tar_bz2_name) => return Err(error),
            Err(_) => {}
        }
    }
    let raw_name = path_hint
        .and_then(|path| path.file_name())
        .map(|name| {
            let text = name.to_string_lossy();
            let text = text
                .strip_suffix(".bz2")
                .or_else(|| text.strip_suffix(".BZ2"))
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
            .ok_or_else(|| format_data(stage, "bzip2 spool range overflows".to_owned()))?,
        descriptor_kind: DescriptorKind::None,
        kind: EntryKind::File,
        external_attributes: 0,
        version_made_by: 0,
        decoded: false,
        has_integrity: true,
        zip64: false,
    };
    Ok(crate::archive::Archive::from_parts(
        ArchiveFormat::Bz2,
        crate::normalized::NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(vec![entry]),
            warnings: Vec::new(),
        },
    ))
}
