//! GZIP adapter: single logical output or TAR inside GZIP.

use std::path::Path;

#[cfg(feature = "deflate")]
use arcty_codecs::crc32::crc32;
#[cfg(feature = "deflate")]
use arcty_codecs::crc32::Crc32;
#[cfg(feature = "deflate")]
use arcty_codecs::gzip::{gunzip_reader_to_sink, gunzip_with_info};
#[cfg(feature = "deflate")]
use arcty_formats::ArchiveInput;
use arcty_formats::IndexLimits;
#[cfg(feature = "deflate")]
use arcty_formats::{CompressionMethod, EntryKind};

use super::format_data;
#[cfg(feature = "deflate")]
use super::name_encoding;
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::NormalizedArchive;
#[cfg(feature = "deflate")]
use crate::normalized::NormalizedEntry;
#[cfg(feature = "deflate")]
use crate::spool;

#[cfg(feature = "deflate")]
pub(super) fn normalize_gzip(
    bytes: &[u8],
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let output = gunzip_with_info(bytes, limits.max_normalized_bytes)
        .map_err(|error| format_data(stage, error.to_string()))?;
    match super::tar::normalize_tar(&output.data, limits, stage) {
        Ok(normalized) => Ok((ArchiveFormat::TarGzip, normalized)),
        Err(tar_error) => {
            if path_hint.is_some_and(is_tar_gz_name) {
                return Err(tar_error);
            }
            let raw_name = output
                .first_name
                .filter(|name| !name.is_empty())
                .or_else(|| default_gzip_name(path_hint))
                .unwrap_or_else(|| b"data".to_vec());
            let name_encoding = name_encoding(&raw_name);
            let data = output.data;
            let length = data.len() as u64;
            let checksum = crc32(&data);
            Ok((
                ArchiveFormat::Gzip,
                NormalizedArchive {
                    entries: vec![NormalizedEntry {
                        raw_name,
                        name_encoding,
                        kind: EntryKind::File,
                        method: CompressionMethod::Gzip,
                        encrypted: false,
                        crc32: Some(checksum),
                        declared_size: Some(length),
                        data: Some(data),
                    }],
                    warnings: Vec::new(),
                },
            ))
        }
    }
}

#[cfg(not(feature = "deflate"))]
pub(super) fn normalize_gzip(
    _bytes: &[u8],
    _path_hint: Option<&Path>,
    _limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    Err(format_data(
        stage,
        "GZIP support requires the `deflate` Cargo feature".to_owned(),
    ))
}

#[cfg(feature = "deflate")]
pub(super) fn default_gzip_name(path_hint: Option<&Path>) -> Option<Vec<u8>> {
    let file_name = path_hint?.file_name()?.to_string_lossy();
    let stem =
        if file_name.len() > 3 && file_name[file_name.len() - 3..].eq_ignore_ascii_case(".gz") {
            &file_name[..file_name.len() - 3]
        } else {
            &file_name
        };
    if stem.is_empty() {
        None
    } else {
        Some(stem.as_bytes().to_vec())
    }
}

#[cfg(feature = "deflate")]
pub(super) fn is_tar_gz_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.ends_with(".tar.gz") || name.ends_with(".tgz") || name.ends_with(".taz")
}

#[cfg(feature = "deflate")]
struct SequentialReader<'a> {
    input: &'a dyn ArchiveInput,
    offset: u64,
}

#[cfg(feature = "deflate")]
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

#[cfg(feature = "deflate")]
pub(crate) fn open_gzip_spooled(
    input: &dyn ArchiveInput,
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<Option<crate::archive::Archive>, ArchiveError> {
    use arcty_formats::{
        ArchiveEntry, ArchiveIndex, ByteRange, DescriptorKind, EntryId, EntryKind, UnicodePathState,
    };

    let (mut spool_file, spool_path) = spool::create_spool()
        .map_err(|error| format_data(stage, format!("could not create GZIP spool: {error}")))?;
    let mut spool_crc = Crc32::new();
    let info = {
        let mut sink = |bytes: &[u8]| -> Result<(), String> {
            use std::io::Write;
            spool_file
                .write_all(bytes)
                .map_err(|error| error.to_string())?;
            spool_crc.update(bytes);
            Ok(())
        };
        match gunzip_reader_to_sink(SequentialReader { input, offset: 0 }, u64::MAX, &mut sink) {
            Ok(info) => info,
            Err(error) => {
                spool::discard_spool(spool_file, &spool_path);
                return Err(format_data(stage, format!("GZIP: {error}")));
            }
        }
    };
    let spool_input = match spool::finish_spool(spool_file, spool_path.clone()) {
        Ok(input) => input,
        Err(error) => {
            spool::remove_spool_path(&spool_path);
            return Err(format_data(
                stage,
                format!("could not seal GZIP spool: {error}"),
            ));
        }
    };
    let spool_len = spool_input.len();
    if spool_len >= 6 {
        let mut magic = [0u8; 6];
        spool_input
            .read_exact_at(0, &mut magic)
            .map_err(|error| format_data(stage, format!("could not read GZIP spool: {error}")))?;
        if &magic == b"070701" || &magic == b"070702" {
            let archive = super::cpio::open_cpio_spooled(
                spool_input.clone(),
                crate::archive::ArchiveFormat::GzipCpio,
                limits,
                stage,
            )?;
            return Ok(Some(archive));
        }
    }
    let is_tar_name = path_hint.is_some_and(is_tar_gz_name);
    let looks_tar = if spool_len >= 512 {
        let mut block = [0u8; 512];
        spool_input
            .read_exact_at(0, &mut block)
            .map_err(|error| format_data(stage, format!("could not read GZIP spool: {error}")))?;
        super::tar::looks_like_tar_header(&block)
    } else {
        false
    };
    if is_tar_name || looks_tar {
        match super::tar::open_tar_direct(spool_input.clone(), limits, stage) {
            Ok(parts) => {
                return Ok(Some(crate::archive::Archive::from_parts(
                    crate::archive::ArchiveFormat::TarGzip,
                    parts,
                )));
            }
            Err(error) if is_tar_name => return Err(error),
            Err(_) => {}
        }
    }
    let raw_name = info
        .first_name
        .or_else(|| default_gzip_name(path_hint))
        .unwrap_or_else(|| b"data".to_vec());
    let size = spool_len;
    let entry = ArchiveEntry {
        id: EntryId(0),
        raw_name: raw_name.clone(),
        name_encoding: name_encoding(&raw_name),
        unicode_path: UnicodePathState::Absent,
        method: CompressionMethod::Store,
        flags: 0,
        crc32: spool_crc.finalize(),
        compressed_size: size,
        uncompressed_size: size,
        local_header_offset: 0,
        data_range: ByteRange::new(0, size)
            .ok_or_else(|| format_data(stage, "GZIP spool range overflows".to_owned()))?,
        descriptor_kind: DescriptorKind::None,
        kind: EntryKind::File,
        external_attributes: 0,
        version_made_by: 0,
        decoded: false,
        has_integrity: true,
        zip64: false,
    };
    Ok(Some(crate::archive::Archive::from_parts(
        crate::archive::ArchiveFormat::Gzip,
        crate::normalized::NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(vec![entry]),
            warnings: Vec::new(),
        },
    )))
}

#[cfg(all(test, feature = "deflate"))]
mod tests {
    use super::*;

    #[test]
    fn derives_single_gzip_names_and_tar_gzip_extensions() {
        #[cfg(feature = "deflate")]
        {
            assert_eq!(
                default_gzip_name(Some(Path::new("/tmp/notes.txt.gz"))),
                Some(b"notes.txt".to_vec())
            );
            assert_eq!(
                default_gzip_name(Some(Path::new("plain"))),
                Some(b"plain".to_vec())
            );
            assert_eq!(default_gzip_name(None), None);
        }
        #[cfg(feature = "deflate")]
        {
            assert!(is_tar_gz_name(Path::new("archive.tar.gz")));
            assert!(is_tar_gz_name(Path::new("archive.TGZ")));
            assert!(is_tar_gz_name(Path::new("archive.taz")));
            assert!(!is_tar_gz_name(Path::new("archive.gz")));
        }
    }
}
