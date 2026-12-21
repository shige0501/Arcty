//! Format detection and normalization adapters for non-ZIP containers.

use std::path::Path;

use arcty_formats::{
    ArchiveInput, FormatError, FormatErrorKind, IndexLimits, InputError, NameEncoding,
};

use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::NormalizedArchive;

mod ar;
pub(super) mod bzip2;
pub(super) mod cab;
pub(super) mod compress;
pub(super) mod cpio;
pub(super) mod gzip;
pub(super) mod lha;
pub(super) mod lz4;
pub(super) mod lzma;
pub(super) mod rar;
pub(super) mod sevenz;
pub(super) mod tar;
pub(super) mod xz;
pub(super) mod zstd;

pub(crate) fn looks_like_zip(prefix: &[u8]) -> bool {
    prefix.starts_with(b"PK\x03\x04") || prefix.starts_with(b"PK\x05\x06")
}

pub(crate) fn read_prefix(
    input: &dyn ArchiveInput,
    max: usize,
    stage: ErrorStage,
) -> Result<Vec<u8>, ArchiveError> {
    let length = usize::try_from(input.len().min(max as u64)).unwrap_or(max);
    let mut prefix = vec![0u8; length];
    if length > 0 {
        input
            .read_exact_at(0, &mut prefix)
            .map_err(|error| format_io(stage, error.offset, error.message))?;
    }
    Ok(prefix)
}

pub(crate) fn read_all_bounded(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<Vec<u8>, ArchiveError> {
    let len = input.len();
    let cap = limits.max_normalized_bytes.saturating_add(64 * 1024 * 1024);
    if len > cap {
        return Err(format_limit(stage, "input_bytes", cap));
    }
    let length = usize::try_from(len).map_err(|_| format_limit(stage, "input_bytes", cap))?;
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(length).map_err(|_| {
        ArchiveError::from_format(
            stage,
            FormatError {
                kind: FormatErrorKind::LimitExceeded {
                    resource: "input_bytes",
                    limit: cap,
                },
                offset: None,
                entry: None,
            },
        )
    })?;
    buffer.resize(length, 0);
    input
        .read_exact_at(0, &mut buffer)
        .map_err(|error| format_io(stage, error.offset, error.message))?;
    Ok(buffer)
}

pub(crate) fn normalize_bytes(
    bytes: &[u8],
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return gzip::normalize_gzip(bytes, path_hint, limits, stage);
    }
    if bytes.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        return sevenz::normalize_sevenz(bytes, limits, stage);
    }
    if bytes.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return rar::normalize_rar(bytes, limits, stage);
    }
    if bytes.starts_with(b"Rar!\x1a\x07\x00") {
        return Err(format_data(
            stage,
            "RAR 4.x archives are identified but only RAR5 is supported".to_owned(),
        ));
    }
    if lha::looks_like_lha(bytes) || path_hint.is_some_and(lha::is_lha_name) {
        return lha::normalize_lha(bytes, limits, stage);
    }
    if ar::looks_like_ar(bytes) || path_hint.is_some_and(ar::is_ar_name) {
        return ar::normalize_ar(bytes, limits, stage);
    }
    if cpio::looks_like_cpio(bytes) || path_hint.is_some_and(cpio::is_cpio_name) {
        return cpio::normalize_cpio(bytes, limits, stage);
    }
    if lz4::looks_like_lz4(bytes) || path_hint.is_some_and(lz4::is_lz4_name) {
        return lz4::normalize_lz4(bytes, path_hint, limits, stage);
    }
    match tar::normalize_tar(bytes, limits, stage) {
        Ok(normalized) => Ok((ArchiveFormat::Tar, normalized)),
        Err(error) => {
            if path_hint.is_some_and(tar::is_tar_name) {
                Err(error)
            } else {
                Err(ArchiveError::from_format(
                    stage,
                    FormatError {
                        kind: FormatErrorKind::InvalidHeader("unsupported archive format"),
                        offset: None,
                        entry: None,
                    },
                ))
            }
        }
    }
}

pub(super) struct SliceInput<'a>(pub(super) &'a [u8]);

pub(super) fn name_encoding(raw_name: &[u8]) -> NameEncoding {
    if raw_name.is_ascii() {
        NameEncoding::Ascii
    } else if std::str::from_utf8(raw_name).is_ok() {
        NameEncoding::Utf8
    } else {
        NameEncoding::Unknown
    }
}

impl ArchiveInput for SliceInput<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), InputError> {
        let start = usize::try_from(offset).map_err(|_| InputError {
            offset,
            message: "offset does not fit address space".to_owned(),
        })?;
        let end = start.checked_add(buf.len()).ok_or_else(|| InputError {
            offset,
            message: "range overflows".to_owned(),
        })?;
        let source = self.0.get(start..end).ok_or_else(|| InputError {
            offset,
            message: "short read".to_owned(),
        })?;
        buf.copy_from_slice(source);
        Ok(())
    }
}

pub(super) fn format_limit(stage: ErrorStage, resource: &'static str, limit: u64) -> ArchiveError {
    ArchiveError::from_format(
        stage,
        FormatError {
            kind: FormatErrorKind::LimitExceeded { resource, limit },
            offset: None,
            entry: None,
        },
    )
}

pub(super) fn format_io(stage: ErrorStage, offset: u64, message: String) -> ArchiveError {
    ArchiveError::from_format(
        stage,
        FormatError {
            kind: FormatErrorKind::Io { offset, message },
            offset: Some(offset),
            entry: None,
        },
    )
}

pub(super) fn format_data(stage: ErrorStage, reason: String) -> ArchiveError {
    ArchiveError::from_format(
        stage,
        FormatError {
            kind: FormatErrorKind::InvalidData(reason),
            offset: None,
            entry: None,
        },
    )
}

pub(crate) fn ar_looks_like(prefix: &[u8]) -> bool {
    ar::looks_like_ar(prefix)
}
pub(crate) fn cpio_looks_like(prefix: &[u8]) -> bool {
    cpio::looks_like_cpio(prefix)
}
pub(crate) fn open_ar(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, arcty_formats::ArchiveIndex), ArchiveError> {
    ar::open_ar(input, limits, stage)
}
pub(crate) fn open_cpio(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, arcty_formats::ArchiveIndex), ArchiveError> {
    cpio::open_cpio(input, limits, stage)
}
pub(crate) fn open_rar(
    input: &dyn ArchiveInput,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, arcty_formats::ArchiveIndex), ArchiveError> {
    rar::open_rar(input, limits, stage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcty_formats::BytesInput;

    #[test]
    fn detects_zip_magic_and_name_encodings() {
        assert!(looks_like_zip(b"PK\x03\x04rest"));
        assert!(looks_like_zip(b"PK\x05\x06"));
        assert!(!looks_like_zip(b"not zip"));
        assert_eq!(name_encoding(b"ascii.txt"), NameEncoding::Ascii);
        assert_eq!(name_encoding("日本語.txt".as_bytes()), NameEncoding::Utf8);
        assert_eq!(name_encoding(&[0x97, 0x5c]), NameEncoding::Unknown);
    }

    #[test]
    fn prefix_and_bounded_input_reads_respect_limits() {
        let input = BytesInput::new(b"0123456789".to_vec());
        assert_eq!(read_prefix(&input, 4, ErrorStage::Open).unwrap(), b"0123");
        let limits = IndexLimits::default();
        assert_eq!(
            read_all_bounded(&input, &limits, ErrorStage::Open).unwrap(),
            b"0123456789"
        );
        struct HugeInput;
        impl ArchiveInput for HugeInput {
            fn len(&self) -> u64 {
                u64::MAX
            }
            fn read_exact_at(&self, offset: u64, _buf: &mut [u8]) -> Result<(), InputError> {
                Err(InputError {
                    offset,
                    message: "not read".to_owned(),
                })
            }
        }
        let error =
            read_all_bounded(&HugeInput, &IndexLimits::default(), ErrorStage::Open).unwrap_err();
        assert!(matches!(
            error.kind,
            crate::error::ErrorKind::Format(FormatErrorKind::LimitExceeded {
                resource: "input_bytes",
                ..
            })
        ));
    }
}
