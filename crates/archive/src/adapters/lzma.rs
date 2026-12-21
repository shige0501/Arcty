//! Legacy `.lzma` (LZMA1 alone) adapter. The legacy format has no magic; it is
//! selected by the `.lzma` / `.tlz` extension. The 13-byte header carries the
//! LZMA properties and optional unpacked size; unknown sizes use the LZMA1 end
//! marker with a bounded output limit.

use std::path::Path;

use arcty_codecs::crc32::Crc32;
use arcty_codecs::lzma::{
    decompress_lzma_reader_to_sink, decompress_lzma_unknown_size_reader_to_sink, LzmaLimits,
};
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, IndexLimits, UnicodePathState,
};

use super::{format_data, name_encoding};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::spool;

pub(crate) fn is_lzma_name(path: &Path) -> bool {
    path.extension()
        .map(|extension| extension.to_string_lossy().eq_ignore_ascii_case("lzma"))
        .unwrap_or(false)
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

pub(crate) fn open_lzma_spooled(
    input: &dyn ArchiveInput,
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let header = super::read_prefix(input, 13, stage)?;
    if header.len() < 13 {
        return Err(format_data(
            stage,
            "legacy .lzma header is truncated".to_owned(),
        ));
    }
    let properties = &header[..5];
    let declared_size = u64::from_le_bytes(header[5..13].try_into().unwrap());
    let lzma_limits = LzmaLimits {
        max_output_size: u64::MAX,
        ..LzmaLimits::default()
    };
    let body_reader = || SequentialReader { input, offset: 13 };
    let (mut spool_file, spool_path) = spool::create_spool()
        .map_err(|error| format_data(stage, format!("could not create LZMA spool: {error}")))?;
    use std::io::Write;
    let mut crc = Crc32::new();
    let mut write_failure: Option<std::io::Error> = None;
    let mut sink = |chunk: &[u8]| -> Result<(), String> {
        crc.update(chunk);
        match spool_file.write_all(chunk) {
            Ok(()) => Ok(()),
            Err(error) => {
                write_failure = Some(error);
                Err("spool write failed".to_owned())
            }
        }
    };
    let result = if declared_size == u64::MAX {
        decompress_lzma_unknown_size_reader_to_sink(
            body_reader(),
            properties,
            lzma_limits,
            &mut sink,
        )
    } else {
        decompress_lzma_reader_to_sink(
            body_reader(),
            properties,
            declared_size,
            lzma_limits,
            &mut sink,
        )
    };
    if let Some(error) = write_failure {
        spool::discard_spool(spool_file, &spool_path);
        return Err(format_data(
            stage,
            format!("could not write LZMA spool: {error}"),
        ));
    }
    if let Err(error) = result {
        spool::discard_spool(spool_file, &spool_path);
        return Err(format_data(stage, format!("LZMA: {error}")));
    }
    let spool_input = match spool::finish_spool(spool_file, spool_path.clone()) {
        Ok(input) => input,
        Err(error) => {
            spool::remove_spool_path(&spool_path);
            return Err(format_data(
                stage,
                format!("could not seal LZMA spool: {error}"),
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
                ArchiveFormat::LzmaCpio,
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
            .map_err(|error| format_data(stage, format!("could not read LZMA spool: {error}")))?;
        super::tar::looks_like_tar_header(&block)
    } else {
        false
    };
    if looks_tar {
        let parts = super::tar::open_tar_direct(spool_input.clone(), limits, stage)?;
        return Ok(crate::archive::Archive::from_parts(
            ArchiveFormat::TarLzma,
            parts,
        ));
    }
    let raw_name = path_hint
        .and_then(|path| path.file_name())
        .map(|name| {
            let text = name.to_string_lossy();
            let text = text.strip_suffix(".lzma").unwrap_or(&text);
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
        crc32: crc.finalize(),
        compressed_size: spool_len,
        uncompressed_size: spool_len,
        local_header_offset: 0,
        data_range: ByteRange::new(0, spool_len)
            .ok_or_else(|| format_data(stage, "LZMA spool range overflows".to_owned()))?,
        descriptor_kind: DescriptorKind::None,
        kind: EntryKind::File,
        external_attributes: 0,
        version_made_by: 0,
        decoded: false,
        has_integrity: true,
        zip64: false,
    };
    Ok(crate::archive::Archive::from_parts(
        ArchiveFormat::Lzma,
        crate::normalized::NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(vec![entry]),
            warnings: Vec::new(),
        },
    ))
}
