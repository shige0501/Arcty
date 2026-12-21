//! GZIP adapter: single logical output or TAR inside GZIP.

use std::path::Path;

#[cfg(feature = "deflate")]
use arcty_codecs::crc32::crc32;
#[cfg(feature = "deflate")]
use arcty_codecs::gzip::gunzip_with_info;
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
