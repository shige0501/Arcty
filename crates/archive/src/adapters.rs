//! Format detection and normalization adapters for non-ZIP containers.

use std::path::Path;

use arcty_codecs::crc32::crc32;
#[cfg(feature = "deflate")]
use arcty_codecs::gzip::gunzip_with_info;
use arcty_formats::{
    ArchiveInput, CompressionMethod, EntryKind, FormatError, FormatErrorKind, IndexLimits,
    InputError, LhaArchive, LhaDecodeError, LhaError, LhaLimits, NameEncoding, RarArchive,
    RarEntryKind, RarError, RarLimits, RarMethod, SevenZArchive, SevenZEntryKind, SevenZLimits,
    SevenZMethod, TarArchive, TarError, TarLimits,
};

use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry};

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
        return normalize_gzip(bytes, path_hint, limits, stage);
    }
    if bytes.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        return normalize_sevenz(bytes, limits, stage);
    }
    if bytes.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return normalize_rar(bytes, limits, stage);
    }
    if bytes.starts_with(b"Rar!\x1a\x07\x00") {
        return Err(format_data(
            stage,
            "RAR 4.x archives are identified but only RAR5 is supported".to_owned(),
        ));
    }
    if looks_like_lha(bytes) || path_hint.is_some_and(is_lha_name) {
        return normalize_lha(bytes, limits, stage);
    }
    let tar_limits = tar_limits(limits);
    match TarArchive::parse(bytes, &tar_limits) {
        Ok(tar) => {
            let entries = normalized_tar_entries(&tar, bytes);
            Ok((
                ArchiveFormat::Tar,
                NormalizedArchive {
                    entries,
                    warnings: Vec::new(),
                },
            ))
        }
        Err(error) => {
            if path_hint.is_some_and(is_tar_name) {
                Err(format_tar(stage, error))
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

fn normalize_sevenz(
    bytes: &[u8],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let input = SliceInput(bytes);
    let sevenz_limits = SevenZLimits {
        max_entries: limits.max_entries,
        max_packed_stream_size: limits.max_normalized_bytes,
        max_unpacked_size: limits.max_normalized_bytes,
        max_output_size: limits.max_normalized_bytes,
        max_header_unpacked: SevenZLimits::default()
            .max_header_unpacked
            .min(limits.max_normalized_bytes),
        ..SevenZLimits::default()
    };
    let archive = SevenZArchive::open(&input, &sevenz_limits)
        .map_err(|error| ArchiveError::from_format(stage, error))?;
    let mut entries = Vec::with_capacity(archive.entries().len());
    let mut warnings = Vec::new();
    for entry in archive.entries() {
        let kind = match entry.kind {
            SevenZEntryKind::File => EntryKind::File,
            SevenZEntryKind::Directory => EntryKind::Directory,
            SevenZEntryKind::Anti => EntryKind::Special,
        };
        let method = entry
            .method
            .map(sevenz_method)
            .unwrap_or(CompressionMethod::Store);
        let mut encrypted = false;
        let mut data = None;
        let mut crc32 = None;
        if kind == EntryKind::File {
            if entry.has_stream {
                match archive.read_entry_with_budget(&input, entry.id, limits.max_normalized_bytes)
                {
                    Ok(decoded) => {
                        crc32 = entry.crc32;
                        data = Some(decoded);
                    }
                    Err(error)
                        if matches!(
                            error.kind,
                            FormatErrorKind::UnsupportedMethod(_)
                                | FormatErrorKind::UnsupportedFeature(_)
                                | FormatErrorKind::MissingVolume
                                | FormatErrorKind::Encrypted
                        ) =>
                    {
                        encrypted = matches!(error.kind, FormatErrorKind::Encrypted);
                        warnings.push(format!("entry {}: {error}", entry.id.0));
                    }
                    Err(error) => return Err(ArchiveError::from_format(stage, error)),
                }
            } else {
                crc32 = entry.crc32;
                data = Some(Vec::new());
            }
        } else {
            data = Some(Vec::new());
        }
        let raw_name = entry.name.as_bytes().to_vec();
        entries.push(NormalizedEntry {
            name_encoding: name_encoding(&raw_name),
            raw_name,
            kind,
            method,
            encrypted,
            crc32,
            declared_size: Some(entry.size),
            data,
        });
    }
    Ok((
        ArchiveFormat::SevenZ,
        NormalizedArchive { entries, warnings },
    ))
}

fn sevenz_method(method: SevenZMethod) -> CompressionMethod {
    match method {
        SevenZMethod::Copy => CompressionMethod::SevenZip(0),
        SevenZMethod::Lzma => CompressionMethod::SevenZip(0x03_01_01),
        SevenZMethod::Lzma2 => CompressionMethod::SevenZip(0x21),
    }
}

fn looks_like_lha(bytes: &[u8]) -> bool {
    bytes.len() >= 22
        && bytes[2] == b'-'
        && bytes[6] == b'-'
        && matches!(bytes[20], 0..=2)
        && bytes[3..6].iter().all(|byte| byte.is_ascii_alphanumeric())
}

fn is_lha_name(path: &Path) -> bool {
    path.file_name()
        .map(|name| {
            let name = name.to_string_lossy().to_ascii_lowercase();
            name.ends_with(".lzh") || name.ends_with(".lha")
        })
        .unwrap_or(false)
}

fn normalize_lha(
    bytes: &[u8],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let input = SliceInput(bytes);
    let lha_limits = LhaLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_name_bytes: limits.max_name_bytes,
        ..LhaLimits::default()
    };
    let archive =
        LhaArchive::parse(&input, &lha_limits).map_err(|error| format_lha(stage, error))?;
    let mut entries = Vec::with_capacity(archive.entries().len());
    let mut warnings = Vec::new();
    for entry in archive.entries() {
        let method = CompressionMethod::Lha(entry.method.id());
        let mut data = None;
        let mut crc32_value = None;
        if entry.kind == EntryKind::File {
            if entry.method.is_supported() {
                let start = usize::try_from(entry.data_range.offset()).map_err(|_| {
                    format_data(
                        stage,
                        "LHA data offset does not fit address space".to_owned(),
                    )
                })?;
                let end = usize::try_from(entry.data_range.end()).map_err(|_| {
                    format_data(stage, "LHA data end does not fit address space".to_owned())
                })?;
                let compressed = bytes.get(start..end).ok_or_else(|| {
                    format_data(stage, "LHA data range lies outside input".to_owned())
                })?;
                match entry.decode_with_limit(compressed, limits.max_normalized_bytes) {
                    Ok(decoded) => {
                        crc32_value = Some(crc32(&decoded));
                        data = Some(decoded);
                    }
                    Err(LhaDecodeError::UnsupportedMethod(_)) => {
                        warnings.push(format!("entry {}: unsupported LHA method", entry.id.0));
                    }
                    Err(error) => return Err(format_data(stage, format!("LHA: {error}"))),
                }
            } else {
                warnings.push(format!(
                    "entry {}: unsupported LHA method {}",
                    entry.id.0, entry.method
                ));
            }
        } else {
            data = Some(Vec::new());
        }
        // Older LHA headers use 0xFF as the path separator. Shift-JIS trail
        // bytes never take 0xFF, so normalizing it before charset decoding is
        // safe and lets level-0/1 directory entries share the common policy.
        let raw_name: Vec<u8> = entry
            .raw_name
            .iter()
            .map(|&byte| if byte == 0xFF { b'/' } else { byte })
            .collect();
        entries.push(NormalizedEntry {
            name_encoding: name_encoding(&raw_name),
            raw_name,
            kind: entry.kind,
            method,
            encrypted: false,
            crc32: crc32_value,
            declared_size: Some(entry.original_size),
            data,
        });
    }
    Ok((ArchiveFormat::Lha, NormalizedArchive { entries, warnings }))
}

struct SliceInput<'a>(&'a [u8]);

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

fn normalize_rar(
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

#[cfg(feature = "deflate")]
fn normalize_gzip(
    bytes: &[u8],
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<(ArchiveFormat, NormalizedArchive), ArchiveError> {
    let output = gunzip_with_info(bytes, limits.max_normalized_bytes)
        .map_err(|error| format_data(stage, error.to_string()))?;
    let tar_limits = tar_limits(limits);
    match TarArchive::parse(&output.data, &tar_limits) {
        Ok(tar) => {
            let entries = normalized_tar_entries(&tar, &output.data);
            Ok((
                ArchiveFormat::TarGzip,
                NormalizedArchive {
                    entries,
                    warnings: Vec::new(),
                },
            ))
        }
        Err(tar_error) => {
            if path_hint.is_some_and(is_tar_gz_name) {
                return Err(format_tar(stage, tar_error));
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
fn normalize_gzip(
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

fn normalized_tar_entries(tar: &TarArchive, bytes: &[u8]) -> Vec<NormalizedEntry> {
    tar.entries()
        .iter()
        .map(|entry| {
            let data = if entry.kind == EntryKind::File {
                entry.data(bytes).unwrap_or(&[]).to_vec()
            } else {
                Vec::new()
            };
            NormalizedEntry {
                raw_name: entry.raw_name.clone(),
                name_encoding: name_encoding(&entry.raw_name),
                kind: entry.kind,
                method: CompressionMethod::Store,
                encrypted: false,
                crc32: None,
                declared_size: Some(entry.size),
                data: Some(data),
            }
        })
        .collect()
}

fn name_encoding(raw_name: &[u8]) -> NameEncoding {
    if raw_name.is_ascii() {
        NameEncoding::Ascii
    } else if std::str::from_utf8(raw_name).is_ok() {
        NameEncoding::Utf8
    } else {
        NameEncoding::Unknown
    }
}

#[cfg(feature = "deflate")]
fn default_gzip_name(path_hint: Option<&Path>) -> Option<Vec<u8>> {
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
fn is_tar_gz_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.ends_with(".tar.gz") || name.ends_with(".tgz") || name.ends_with(".taz")
}

fn is_tar_name(path: &Path) -> bool {
    path.file_name()
        .map(|name| {
            name.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar")
        })
        .unwrap_or(false)
}

fn tar_limits(limits: &IndexLimits) -> TarLimits {
    TarLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        max_total_data_bytes: limits.max_normalized_bytes,
    }
}

fn format_limit(stage: ErrorStage, resource: &'static str, limit: u64) -> ArchiveError {
    ArchiveError::from_format(
        stage,
        FormatError {
            kind: FormatErrorKind::LimitExceeded { resource, limit },
            offset: None,
            entry: None,
        },
    )
}

fn format_io(stage: ErrorStage, offset: u64, message: String) -> ArchiveError {
    ArchiveError::from_format(
        stage,
        FormatError {
            kind: FormatErrorKind::Io { offset, message },
            offset: Some(offset),
            entry: None,
        },
    )
}

fn format_data(stage: ErrorStage, reason: String) -> ArchiveError {
    ArchiveError::from_format(
        stage,
        FormatError {
            kind: FormatErrorKind::InvalidData(reason),
            offset: None,
            entry: None,
        },
    )
}

fn format_tar(stage: ErrorStage, error: TarError) -> ArchiveError {
    format_data(stage, format!("TAR: {error}"))
}

fn format_rar(stage: ErrorStage, error: RarError) -> ArchiveError {
    format_data(stage, format!("RAR: {error}"))
}

fn format_lha(stage: ErrorStage, error: LhaError) -> ArchiveError {
    format_data(stage, format!("LHA: {error}"))
}
