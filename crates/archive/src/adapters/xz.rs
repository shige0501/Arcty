//! XZ stream adapter: LZMA2 blocks are decoded into a disk spool, then exposed
//! as lazy ranges (single file or TAR inside XZ).

use std::path::Path;

use arcty_codecs::crc32::Crc32;
use arcty_codecs::xz::{decompress_xz_input_to_sink, decompress_xz_to_sink, XzError, XzInput};
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, IndexLimits, UnicodePathState,
};

use super::{format_data, name_encoding};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::spool;

pub(crate) fn looks_like_xz(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])
}

fn is_tar_xz_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.ends_with(".tar.xz") || name.ends_with(".txz")
}

struct ArchiveXzInput<'a> {
    input: &'a dyn ArchiveInput,
}

impl XzInput for ArchiveXzInput<'_> {
    fn len(&self) -> usize {
        usize::try_from(self.input.len()).unwrap_or(usize::MAX)
    }

    fn read_range(&self, start: usize, len: usize) -> Result<Vec<u8>, XzError> {
        let mut buffer = vec![0u8; len];
        self.input
            .read_exact_at(start as u64, &mut buffer)
            .map_err(|error| XzError::Io(error.message))?;
        Ok(buffer)
    }
}

pub(crate) fn open_xz_spooled(
    input: &dyn ArchiveInput,
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let (mut spool_file, mut spool_path) = spool::create_spool()
        .map_err(|error| format_data(stage, format!("could not create XZ spool: {error}")))?;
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
        if let Err(range_error) =
            decompress_xz_input_to_sink(&ArchiveXzInput { input }, u64::MAX, &mut sink)
        {
            // Concatenated XZ streams are handled by the slice decoder; retry
            // through it when the single-stream range path rejects the input.
            spool::discard_spool(spool_file, &spool_path);
            let compressed = super::read_all_bounded(input, limits, stage)?;
            let (mut fallback_file, fallback_path) = spool::create_spool().map_err(|error| {
                format_data(stage, format!("could not create XZ spool: {error}"))
            })?;
            let mut fallback_crc = Crc32::new();
            let mut fallback_sink = |bytes: &[u8]| -> Result<(), String> {
                use std::io::Write;
                fallback_file
                    .write_all(bytes)
                    .map_err(|error| error.to_string())?;
                fallback_crc.update(bytes);
                Ok(())
            };
            if let Err(error) = decompress_xz_to_sink(&compressed, u64::MAX, &mut fallback_sink) {
                spool::discard_spool(fallback_file, &fallback_path);
                return Err(format_data(stage, format!("XZ: {range_error}; {error}")));
            }
            spool_file = fallback_file;
            spool_path = fallback_path;
            spool_crc = fallback_crc;
        }
    }
    let spool_input = match spool::finish_spool(spool_file, spool_path.clone()) {
        Ok(input) => input,
        Err(error) => {
            spool::remove_spool_path(&spool_path);
            return Err(format_data(
                stage,
                format!("could not seal XZ spool: {error}"),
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
                ArchiveFormat::XzCpio,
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
            .map_err(|error| format_data(stage, format!("could not read XZ spool: {error}")))?;
        super::tar::looks_like_tar_header(&block)
    } else {
        false
    };
    if looks_tar {
        match super::tar::open_tar_direct(spool_input.clone(), limits, stage) {
            Ok(parts) => {
                return Ok(crate::archive::Archive::from_parts(
                    ArchiveFormat::TarXz,
                    parts,
                ));
            }
            Err(error) if path_hint.is_some_and(is_tar_xz_name) => return Err(error),
            Err(_) => {}
        }
    }
    let raw_name = path_hint
        .and_then(|path| path.file_name())
        .map(|name| {
            let text = name.to_string_lossy();
            let text = text
                .strip_suffix(".xz")
                .or_else(|| text.strip_suffix(".XZ"))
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
            .ok_or_else(|| format_data(stage, "XZ spool range overflows".to_owned()))?,
        descriptor_kind: DescriptorKind::None,
        kind: EntryKind::File,
        external_attributes: 0,
        version_made_by: 0,
        decoded: false,
        has_integrity: true,
        zip64: false,
    };
    Ok(crate::archive::Archive::from_parts(
        ArchiveFormat::Xz,
        crate::normalized::NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(vec![entry]),
            warnings: Vec::new(),
        },
    ))
}
