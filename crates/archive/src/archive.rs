//! Public archive session: format probing, paged listing, planning and use cases.

use std::path::Path;
use std::sync::Arc;

use arcty_extract::{
    resolve_entry_name, CancelToken, ExtractionControl, ExtractionPlan, LegacyNameEncoding,
    PlanOptions, ProgressEvent, Selection, VerificationReport, Workspace,
};
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, BytesInput, CompressionMethod, EntryId, EntryKind,
    IndexLimits, UnicodePathState,
};

use crate::adapters;
use crate::error::{ArchiveError, ErrorStage};
use crate::export::ExtractionResult;
use crate::input::FileInput;
use crate::normalized::NormalizedArchive;
use crate::workspace::FsWorkspace;

/// Formats that passed full structural probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    Zip,
    Jar,
    Apk,
    Tar,
    Gzip,
    TarGzip,
    Lha,
    SevenZ,
    Rar,
    Rar4,
    Ar,
    Deb,
    Cpio,
    Lz4,
    TarLz4,
    Xz,
    TarXz,
    Bz2,
    TarBz2,
    Lzma,
    TarLzma,
    Compress,
    TarCompress,
    CompressCpio,
    DebData,
    DebControl,
    GzipCpio,
    Zstd,
    TarZstd,
    ZstdCpio,
    Cab,
    XzCpio,
    Bz2Cpio,
    Lz4Cpio,
    LzmaCpio,
}

impl std::fmt::Display for ArchiveFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Zip => "zip",
            Self::Jar => "jar",
            Self::Apk => "apk",
            Self::Tar => "tar",
            Self::Gzip => "gzip",
            Self::TarGzip => "tar.gz",
            Self::Lha => "lha",
            Self::SevenZ => "7z",
            Self::Rar => "rar5",
            Self::Rar4 => "rar4",
            Self::Ar => "ar",
            Self::Deb => "deb",
            Self::Cpio => "cpio",
            Self::Lz4 => "lz4",
            Self::TarLz4 => "tar.lz4",
            Self::Xz => "xz",
            Self::TarXz => "tar.xz",
            Self::Bz2 => "bz2",
            Self::TarBz2 => "tar.bz2",
            Self::Lzma => "lzma",
            Self::TarLzma => "tar.lzma",
            Self::Compress => "Z",
            Self::TarCompress => "tar.Z",
            Self::CompressCpio => "cpio.Z",
            Self::DebData => "deb-data",
            Self::DebControl => "deb-control",
            Self::GzipCpio => "cpio.gz",
            Self::Zstd => "zst",
            Self::TarZstd => "tar.zst",
            Self::ZstdCpio => "cpio.zst",
            Self::Cab => "cab",
            Self::XzCpio => "cpio.xz",
            Self::Bz2Cpio => "cpio.bz2",
            Self::Lz4Cpio => "cpio.lz4",
            Self::LzmaCpio => "cpio.lzma",
        })
    }
}

/// Result of a structural probe; prefix bytes alone never produce this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub format: ArchiveFormat,
    pub entry_count: usize,
    pub warnings: Vec<String>,
}

/// Display-safe entry information returned by paged listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryInfo {
    pub id: EntryId,
    /// Preferred display name: a validated Unicode Path extra field when
    /// present, otherwise the escaped raw name. This is not a save path.
    pub name: String,
    /// Escaped raw archive name, retained separately for display diagnostics.
    pub raw_name: String,
    /// Escaped validated Unicode Path candidate, when the extra field exists.
    pub unicode_path: Option<String>,
    pub method: CompressionMethod,
    pub kind: EntryKind,
    pub encrypted: bool,
    pub compressed_size: Option<u64>,
    pub uncompressed_size: Option<u64>,
    pub crc32: Option<u32>,
    pub flags: u16,
}

/// One page of listed entries. `next_offset` is `None` on the last page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPage {
    pub offset: usize,
    pub total: usize,
    pub entries: Vec<EntryInfo>,
    pub next_offset: Option<usize>,
}

/// Validated archive session backed by a repeatable input adapter.
pub struct Archive {
    input: Arc<dyn ArchiveInput>,
    index: ArchiveIndex,
    format: ArchiveFormat,
    warnings: Vec<String>,
}

impl std::fmt::Debug for Archive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Archive")
            .field("format", &self.format)
            .field("entries", &self.index.len())
            .field("input_len", &self.input.len())
            .field("warnings", &self.warnings)
            .finish()
    }
}

impl Archive {
    /// Opt-in expansion of a `.deb` package's `data.tar` (or compressed
    /// `data.tar.{gz,xz,bz2,lzma}`) member into a lazily indexed TAR archive.
    fn open_deb_member(
        &self,
        member: &'static str,
        limits: &IndexLimits,
        format: ArchiveFormat,
        dictionary: Option<&[u8]>,
    ) -> Result<Self, ArchiveError> {
        if self.format != ArchiveFormat::Deb {
            return Err(adapters::format_data(
                ErrorStage::Open,
                "--deb-data requires a .deb (ar with debian-binary) input".to_owned(),
            ));
        }
        let entry = self
            .index
            .entries()
            .iter()
            .find(|entry| {
                let suffix = entry.raw_name.strip_prefix(member.as_bytes());
                matches!(
                    suffix,
                    Some(b"")
                        | Some(b".gz")
                        | Some(b".xz")
                        | Some(b".bz2")
                        | Some(b".lzma")
                        | Some(b".zst")
                        | Some(b".lz4")
                        | Some(b".Z")
                )
            })
            .ok_or_else(|| {
                adapters::format_data(
                    ErrorStage::Open,
                    format!("deb archive has no supported {member} member"),
                )
            })?;
        let suffix = &entry.raw_name[member.len()..];
        let data_range = entry.data_range;
        let (mut spool_file, spool_path) = crate::spool::create_spool().map_err(|error| {
            adapters::format_data(
                ErrorStage::Open,
                format!("could not create deb data spool: {error}"),
            )
        })?;
        use std::io::Write;
        struct RangeReader<'a> {
            input: &'a dyn ArchiveInput,
            offset: u64,
            remaining: u64,
        }
        impl std::io::Read for RangeReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 || buf.is_empty() {
                    return Ok(0);
                }
                let count = usize::try_from(self.remaining)
                    .unwrap_or(usize::MAX)
                    .min(buf.len());
                self.input
                    .read_exact_at(self.offset, &mut buf[..count])
                    .map_err(|error| std::io::Error::other(error.message))?;
                self.offset += count as u64;
                self.remaining -= count as u64;
                Ok(count)
            }
        }
        let mut write_failure: Option<std::io::Error> = None;
        let result: Result<u64, ArchiveError> = {
            let mut sink = |chunk: &[u8]| -> Result<(), String> {
                match spool_file.write_all(chunk) {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        write_failure = Some(error);
                        Err("spool write failed".to_owned())
                    }
                }
            };
            let reader = || RangeReader {
                input: &*self.input,
                offset: data_range.offset(),
                remaining: data_range.len(),
            };
            match suffix {
                b"" => {
                    let mut reader = reader();
                    let mut buffer = [0u8; 65_536];
                    let mut total = 0u64;
                    loop {
                        let count =
                            std::io::Read::read(&mut reader, &mut buffer).map_err(|error| {
                                ArchiveError::io(
                                    ErrorStage::Open,
                                    format!("could not read deb data member: {error}"),
                                )
                            })?;
                        if count == 0 {
                            break;
                        }
                        sink(&buffer[..count]).map_err(|message| {
                            ArchiveError::io(
                                ErrorStage::Open,
                                format!("could not write deb data spool: {message}"),
                            )
                        })?;
                        total += count as u64;
                    }
                    Ok(total)
                }
                b".xz" => {
                    struct RangeXzInput<'a> {
                        input: &'a dyn ArchiveInput,
                        base: u64,
                        len: usize,
                    }
                    impl arcty_codecs::xz::XzInput for RangeXzInput<'_> {
                        fn len(&self) -> usize {
                            self.len
                        }
                        fn read_range(
                            &self,
                            start: usize,
                            len: usize,
                        ) -> Result<Vec<u8>, arcty_codecs::xz::XzError> {
                            start
                                .checked_add(len)
                                .filter(|&end| end <= self.len)
                                .ok_or(arcty_codecs::xz::XzError::Truncated)?;
                            let mut buffer = vec![0u8; len];
                            self.input
                                .read_exact_at(self.base + start as u64, &mut buffer)
                                .map_err(|error| arcty_codecs::xz::XzError::Io(error.message))?;
                            Ok(buffer)
                        }
                    }
                    let range_input = RangeXzInput {
                        input: &*self.input,
                        base: data_range.offset(),
                        len: usize::try_from(data_range.len()).unwrap_or(usize::MAX),
                    };
                    arcty_codecs::xz::decompress_xz_input_streams_to_sink(
                        &range_input,
                        u64::MAX,
                        &mut sink,
                    )
                    .map_err(|error| {
                        adapters::format_data(ErrorStage::Open, format!("deb data xz: {error}"))
                    })
                }
                b".bz2" => arcty_codecs::bzip2::decompress_bzip2_reader_to_sink(
                    reader(),
                    u64::MAX,
                    &mut sink,
                )
                .map_err(|error| {
                    adapters::format_data(ErrorStage::Open, format!("deb data bzip2: {error}"))
                }),
                b".zst" => arcty_codecs::zstd::decompress_zstd_reader_to_sink(
                    reader(),
                    u64::MAX,
                    dictionary,
                    &mut sink,
                )
                .map_err(|error| {
                    adapters::format_data(ErrorStage::Open, format!("deb member zstd: {error}"))
                }),
                b".Z" => arcty_codecs::compress::decompress_compress_reader_to_sink(
                    reader(),
                    u64::MAX,
                    &mut sink,
                )
                .map_err(|error| {
                    adapters::format_data(ErrorStage::Open, format!("deb data compress: {error}"))
                }),
                b".lz4" => {
                    arcty_codecs::lz4::decompress_lz4_reader_to_sink(reader(), u64::MAX, &mut sink)
                        .map_err(|error| {
                            adapters::format_data(
                                ErrorStage::Open,
                                format!("deb data lz4: {error}"),
                            )
                        })
                }
                b".lzma" => {
                    if data_range.len() < 13 {
                        Err(adapters::format_data(
                            ErrorStage::Open,
                            "deb data lzma header is truncated".to_owned(),
                        ))
                    } else {
                        let mut header = [0u8; 13];
                        self.input
                            .read_exact_at(data_range.offset(), &mut header)
                            .map_err(|error| {
                                ArchiveError::io(
                                    ErrorStage::Open,
                                    format!("could not read deb data member: {}", error.message),
                                )
                            })?;
                        let declared = u64::from_le_bytes(header[5..13].try_into().unwrap());
                        let body = RangeReader {
                            input: &*self.input,
                            offset: data_range.offset() + 13,
                            remaining: data_range.len() - 13,
                        };
                        let limits = arcty_codecs::lzma::LzmaLimits {
                            max_output_size: u64::MAX,
                            ..arcty_codecs::lzma::LzmaLimits::default()
                        };
                        let result = if declared == u64::MAX {
                            arcty_codecs::lzma::decompress_lzma_unknown_size_reader_to_sink(
                                body,
                                &header[..5],
                                limits,
                                &mut sink,
                            )
                        } else {
                            arcty_codecs::lzma::decompress_lzma_reader_to_sink(
                                body,
                                &header[..5],
                                declared,
                                limits,
                                &mut sink,
                            )
                        };
                        result.map_err(|error| {
                            adapters::format_data(
                                ErrorStage::Open,
                                format!("deb data lzma: {error}"),
                            )
                        })
                    }
                }
                b".gz" => {
                    #[cfg(feature = "deflate")]
                    {
                        arcty_codecs::gzip::gunzip_reader_to_sink(reader(), u64::MAX, &mut sink)
                            .map(|_| 0u64)
                            .map_err(|error| {
                                adapters::format_data(
                                    ErrorStage::Open,
                                    format!("deb data gzip: {error}"),
                                )
                            })
                    }
                    #[cfg(not(feature = "deflate"))]
                    {
                        Err(adapters::format_data(
                            ErrorStage::Open,
                            "deb data.tar.gz requires the deflate feature".to_owned(),
                        ))
                    }
                }
                _ => unreachable!(),
            }
        };
        if let Some(error) = write_failure {
            crate::spool::discard_spool(spool_file, &spool_path);
            return Err(ArchiveError::io(
                ErrorStage::Open,
                format!("could not write deb data spool: {error}"),
            ));
        }
        if let Err(error) = result {
            crate::spool::discard_spool(spool_file, &spool_path);
            return Err(error);
        }
        let spool_input = match crate::spool::finish_spool(spool_file, spool_path.clone()) {
            Ok(input) => input,
            Err(error) => {
                crate::spool::remove_spool_path(&spool_path);
                return Err(ArchiveError::io(
                    ErrorStage::Open,
                    format!("could not seal deb data spool: {error}"),
                ));
            }
        };
        let parts = adapters::tar::open_tar_direct(spool_input, limits, ErrorStage::Open)?;
        Ok(Self::from_parts(format, parts))
    }

    /// Opt-in expansion of a `.deb` package's `control.tar` member.
    pub fn open_deb_control(&self, limits: &IndexLimits) -> Result<Self, ArchiveError> {
        self.open_deb_member("control.tar", limits, ArchiveFormat::DebControl, None)
    }

    /// Expand `control.tar.*` using an optional Zstandard dictionary.
    pub fn open_deb_control_with_zstd_dictionary(
        &self,
        limits: &IndexLimits,
        dictionary: &[u8],
    ) -> Result<Self, ArchiveError> {
        self.open_deb_member(
            "control.tar",
            limits,
            ArchiveFormat::DebControl,
            Some(dictionary),
        )
    }

    /// Opt-in expansion of a `.deb` package's `data.tar` member.
    pub fn open_deb_data(&self, limits: &IndexLimits) -> Result<Self, ArchiveError> {
        self.open_deb_member("data.tar", limits, ArchiveFormat::DebData, None)
    }

    /// Expand `data.tar.*` using an optional Zstandard dictionary.
    pub fn open_deb_data_with_zstd_dictionary(
        &self,
        limits: &IndexLimits,
        dictionary: &[u8],
    ) -> Result<Self, ArchiveError> {
        self.open_deb_member("data.tar", limits, ArchiveFormat::DebData, Some(dictionary))
    }

    /// Validate that `input` is a supported archive. The full index is checked.
    pub fn probe(
        input: &dyn ArchiveInput,
        limits: &IndexLimits,
    ) -> Result<ProbeReport, ArchiveError> {
        probe_input(input, None, limits, ErrorStage::Probe, None)
    }

    pub fn probe_bytes(bytes: &[u8]) -> Result<ProbeReport, ArchiveError> {
        Self::probe(&BytesInput::new(bytes.to_vec()), &IndexLimits::default())
    }

    pub fn probe_file(path: impl AsRef<Path>) -> Result<ProbeReport, ArchiveError> {
        Self::probe_file_with_index_limits(path, &IndexLimits::default())
    }

    /// Validate a file-backed archive with explicit index limits.
    pub fn probe_file_with_index_limits(
        path: impl AsRef<Path>,
        limits: &IndexLimits,
    ) -> Result<ProbeReport, ArchiveError> {
        let path = path.as_ref();
        let input = FileInput::open(path)
            .map_err(|error| ArchiveError::io(ErrorStage::Probe, error.to_string()))?;
        probe_input(&input, Some(path), limits, ErrorStage::Probe, None)
    }

    /// Probe a file-backed archive with an optional Zstandard dictionary.
    pub fn probe_file_with_zstd_dictionary(
        path: impl AsRef<Path>,
        limits: &IndexLimits,
        dictionary: &[u8],
    ) -> Result<ProbeReport, ArchiveError> {
        let path = path.as_ref();
        let input = FileInput::open(path)
            .map_err(|error| ArchiveError::io(ErrorStage::Probe, error.to_string()))?;
        probe_input(
            &input,
            Some(path),
            limits,
            ErrorStage::Probe,
            Some(dictionary),
        )
    }

    pub fn open_bytes(bytes: impl Into<Vec<u8>>) -> Result<Self, ArchiveError> {
        Self::open_bytes_with_index_limits(bytes, &IndexLimits::default())
    }

    pub fn open_bytes_with_index_limits(
        bytes: impl Into<Vec<u8>>,
        limits: &IndexLimits,
    ) -> Result<Self, ArchiveError> {
        Self::from_input(Arc::new(BytesInput::new(bytes)), limits)
    }

    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, ArchiveError> {
        Self::open_file_with_index_limits(path, &IndexLimits::default())
    }

    pub fn open_file_with_index_limits(
        path: impl AsRef<Path>,
        limits: &IndexLimits,
    ) -> Result<Self, ArchiveError> {
        let path = path.as_ref();
        let input = FileInput::open(path)
            .map_err(|error| ArchiveError::io(ErrorStage::Open, error.to_string()))?;
        Self::from_input_with_path_dict(Arc::new(input), Some(path), limits, ErrorStage::Open, None)
    }

    /// Open a file-backed archive with an optional Zstandard dictionary.
    pub fn open_file_with_zstd_dictionary(
        path: impl AsRef<Path>,
        limits: &IndexLimits,
        dictionary: &[u8],
    ) -> Result<Self, ArchiveError> {
        let path = path.as_ref();
        let input = FileInput::open(path)
            .map_err(|error| ArchiveError::io(ErrorStage::Open, error.to_string()))?;
        Self::from_input_with_path_dict(
            Arc::new(input),
            Some(path),
            limits,
            ErrorStage::Open,
            Some(dictionary),
        )
    }

    /// Open a multi-cabinet `.cab` set in cabinet order. Each path must refer
    /// to one cabinet of the same set (`setID` equal and cabinet indices
    /// consecutive). Files continued across cabinets are returned once with
    /// their complete content. Uncompressed, MSZIP and LZX folders are
    /// supported; Quantum and split compressed CFDATA blocks are rejected.
    pub fn open_cab_files<P: AsRef<Path>>(
        paths: &[P],
        limits: &IndexLimits,
    ) -> Result<Self, ArchiveError> {
        let mut cabinets = Vec::with_capacity(paths.len());
        for path in paths {
            let path = path.as_ref();
            let input = crate::input::FileInput::open(path).map_err(|error| {
                ArchiveError::io(
                    ErrorStage::Open,
                    format!("could not open CAB part {}: {error}", path.display()),
                )
            })?;
            cabinets.push(adapters::read_all_bounded(
                &input,
                limits,
                ErrorStage::Open,
            )?);
        }
        Self::open_cab_parts(&cabinets, limits)
    }

    /// Open an in-memory multi-cabinet set in cabinet order. This is the
    /// byte-slice equivalent of [`Archive::open_cab_files`] for embedders
    /// that already hold the cabinet parts in memory.
    pub fn open_cab_parts(
        cabinets: &[Vec<u8>],
        limits: &IndexLimits,
    ) -> Result<Self, ArchiveError> {
        adapters::cab::open_cab_multi_spooled(cabinets, limits, ErrorStage::Open)
    }

    /// Open a multi-volume RAR4/RAR5 set supplied as ordered volume paths.
    /// The first path is the first volume; subsequent paths must be the
    /// continuation volumes in order. Compressed, solid and split entries are
    /// decoded in archive order into a disk spool.
    pub fn open_rar_files<P: AsRef<Path>>(
        paths: &[P],
        limits: &IndexLimits,
    ) -> Result<Self, ArchiveError> {
        let mut parts = Vec::with_capacity(paths.len());
        for path in paths {
            let path = path.as_ref();
            let input = crate::input::FileInput::open(path).map_err(|error| {
                ArchiveError::io(
                    ErrorStage::Open,
                    format!("could not open RAR volume {}: {error}", path.display()),
                )
            })?;
            parts.push(adapters::read_all_bounded(
                &input,
                limits,
                ErrorStage::Open,
            )?);
        }
        Self::open_rar_parts(&parts, limits)
    }

    /// In-memory equivalent of [`Archive::open_rar_files`].
    pub fn open_rar_parts(parts: &[Vec<u8>], limits: &IndexLimits) -> Result<Self, ArchiveError> {
        adapters::rar::open_rar_multi_spooled(parts, limits, ErrorStage::Open)
    }

    /// Build a session from any repeatable input adapter.
    pub fn from_input(
        input: Arc<dyn ArchiveInput>,
        limits: &IndexLimits,
    ) -> Result<Self, ArchiveError> {
        Self::from_input_with_path_dict(input, None, limits, ErrorStage::Open, None)
    }

    fn from_input_with_path_dict(
        input: Arc<dyn ArchiveInput>,
        path_hint: Option<&Path>,
        limits: &IndexLimits,
        stage: ErrorStage,
        zstd_dictionary: Option<&[u8]>,
    ) -> Result<Self, ArchiveError> {
        let prefix = adapters::read_prefix(&*input, 16, stage)?;
        if adapters::looks_like_zip(&prefix) {
            let index = ArchiveIndex::parse_zip(&*input, limits)
                .map_err(|error| ArchiveError::from_format(stage, error))?;
            let format = classify_zip_format(&index);
            return Ok(Self {
                input,
                index,
                format,
                warnings: Vec::new(),
            });
        }
        if adapters::ar_looks_like(&prefix) {
            let (format, index) = adapters::open_ar(&*input, limits, stage)?;
            return Ok(Self {
                input,
                index,
                format,
                warnings: Vec::new(),
            });
        }
        if adapters::cpio_looks_like(&prefix) {
            let (format, index) = adapters::open_cpio(&*input, limits, stage)?;
            return Ok(Self {
                input,
                index,
                format,
                warnings: Vec::new(),
            });
        }
        if prefix.starts_with(b"Rar!\x1a\x07\x00") {
            return adapters::rar::open_rar_auto(input.clone(), true, 0, limits, stage);
        }
        if prefix.starts_with(b"Rar!\x1a\x07\x01\x00") {
            return adapters::rar::open_rar_auto(input.clone(), false, 0, limits, stage);
        }
        if input.len() >= 22 {
            let lha_prefix = adapters::read_prefix(&*input, 22, stage)?;
            if adapters::lha::looks_like_lha(&lha_prefix)
                || path_hint.is_some_and(adapters::lha::is_lha_name)
            {
                return adapters::lha::open_lha_spooled(&*input, limits, stage);
            }
        }
        if input.len() >= 512 {
            let tar_prefix = adapters::read_prefix(&*input, 512, stage)?;
            if adapters::tar::looks_like_tar_header(&tar_prefix) {
                let parts = adapters::tar::open_tar_direct(input.clone(), limits, stage)?;
                return Ok(Self::from_parts(ArchiveFormat::Tar, parts));
            }
        }
        if prefix.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
            return adapters::sevenz::open_sevenz_spooled(&*input, limits, stage, zstd_dictionary);
        }
        if adapters::compress::looks_like_compress(&prefix) {
            return adapters::compress::open_compress_spooled(&*input, path_hint, limits, stage);
        }
        if path_hint.is_some_and(adapters::lzma::is_lzma_name) {
            return adapters::lzma::open_lzma_spooled(&*input, path_hint, limits, stage);
        }
        if adapters::bzip2::looks_like_bzip2(&prefix) {
            return adapters::bzip2::open_bzip2_spooled(&*input, path_hint, limits, stage);
        }
        if adapters::cab::looks_like_cab(&prefix) {
            return adapters::cab::open_cab_spooled(&*input, path_hint, limits, stage);
        }
        if adapters::zstd::looks_like_zstd(&prefix) {
            return adapters::zstd::open_zstd_spooled(
                &*input,
                path_hint,
                limits,
                stage,
                zstd_dictionary,
            );
        }
        if adapters::xz::looks_like_xz(&prefix) {
            return adapters::xz::open_xz_spooled(&*input, path_hint, limits, stage);
        }
        if adapters::lz4::looks_like_lz4(&prefix) {
            return adapters::lz4::open_lz4_spooled(&*input, path_hint, limits, stage);
        }
        #[cfg(feature = "deflate")]
        if prefix.starts_with(&[0x1f, 0x8b]) {
            if let Some(archive) =
                adapters::gzip::open_gzip_spooled(&*input, path_hint, limits, stage)?
            {
                return Ok(archive);
            }
        }
        if let Some(start) = adapters::rar::locate_rar4(&*input, stage)? {
            return adapters::rar::open_rar_auto(input.clone(), true, start, limits, stage);
        }
        let bytes = adapters::read_all_bounded(&*input, limits, stage)?;
        if let Some(parts) =
            adapters::tar::normalize_tar_lazy_if_valid(&bytes, input.clone(), limits, stage)?
        {
            return Ok(Self {
                input: parts.input,
                index: parts.index,
                format: ArchiveFormat::Tar,
                warnings: parts.warnings,
            });
        }
        let (format, normalized) = adapters::normalize_bytes(&bytes, path_hint, limits, stage)?;
        Self::from_normalized(format, normalized, limits, stage)
    }

    /// Wrap adapter-built parts into a session (used by streaming spool paths).
    pub(crate) fn from_parts(
        format: ArchiveFormat,
        parts: crate::normalized::NormalizedParts,
    ) -> Self {
        Self {
            input: parts.input,
            index: parts.index,
            format,
            warnings: parts.warnings,
        }
    }

    /// Wrap a normalized adapter result into the same public session type
    /// used by ZIP, preserving the common planning, job and output contracts.
    pub(crate) fn from_normalized(
        format: ArchiveFormat,
        archive: NormalizedArchive,
        limits: &IndexLimits,
        stage: ErrorStage,
    ) -> Result<Self, ArchiveError> {
        let parts = crate::normalized::build(archive, limits, stage)?;
        Ok(Self {
            input: parts.input,
            index: parts.index,
            format,
            warnings: parts.warnings,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.index.len()
    }

    /// Structurally classified container format. JAR and APK are ZIP
    /// containers with distinguishing root metadata; extraction semantics are
    /// the same validated ZIP32 Store/Deflate path.
    pub const fn format(&self) -> ArchiveFormat {
        self.format
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Return one page of entries. IDs are dense positions in central-directory
    /// order and are valid only for this session.
    pub fn list(&self, offset: usize, limit: usize) -> EntryPage {
        self.list_with_legacy(offset, limit, None)
    }

    /// List entries while optionally applying an explicit legacy-name policy
    /// to the display name. Without a policy, ambiguous raw bytes are escaped;
    /// with `Windows31J`, valid CP932 names can be shown decoded. This only
    /// affects the returned display names, never the stored raw metadata.
    pub fn list_with_legacy(
        &self,
        offset: usize,
        limit: usize,
        legacy: Option<LegacyNameEncoding>,
    ) -> EntryPage {
        let total = self.index.len();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let entries = self.index.entries()[start..end]
            .iter()
            .map(|entry| entry_info(entry, legacy))
            .collect();
        let next_offset = if end < total { Some(end) } else { None };
        EntryPage {
            offset: start,
            total,
            entries,
            next_offset,
        }
    }

    /// Build a validated extraction plan from an explicit selection and policy.
    pub fn plan(
        &self,
        selection: Selection,
        options: &PlanOptions,
    ) -> Result<ExtractionPlan, ArchiveError> {
        arcty_extract::plan_extraction(&self.index, selection, options)
            .map_err(ArchiveError::from_plan)
    }

    /// Verify a plan without writing files or mutating job state.
    pub fn verify(&self, plan: &ExtractionPlan) -> Result<VerificationReport, ArchiveError> {
        self.verify_with_cancel(plan, &CancelToken::new())
    }

    pub fn verify_with_cancel(
        &self,
        plan: &ExtractionPlan,
        cancel: &CancelToken,
    ) -> Result<VerificationReport, ArchiveError> {
        self.verify_with_cancel_and_progress(plan, cancel, &mut |_| {})
    }

    /// Verify a plan and report live per-entry and per-chunk progress.
    pub fn verify_with_cancel_and_progress(
        &self,
        plan: &ExtractionPlan,
        cancel: &CancelToken,
        progress: &mut dyn FnMut(ProgressEvent),
    ) -> Result<VerificationReport, ArchiveError> {
        arcty_extract::verify_with_progress(&*self.input, plan, cancel, progress)
            .map_err(|error| ArchiveError::from_extract(ErrorStage::Verify, error))
    }

    /// Verify a plan using a bounded worker pool (`jobs` workers).
    pub fn verify_parallel(
        &self,
        plan: &ExtractionPlan,
        cancel: &CancelToken,
        jobs: usize,
    ) -> Result<VerificationReport, ArchiveError> {
        arcty_extract::verify_parallel(&*self.input, plan, cancel, jobs)
            .map_err(|error| ArchiveError::from_extract(ErrorStage::Verify, error))
    }

    /// Extract into a fresh private workspace under `workspace_base`, then
    /// return the committed result. External export is a separate operation.
    pub fn extract(
        &self,
        plan: &ExtractionPlan,
        workspace_base: impl AsRef<Path>,
    ) -> Result<ExtractionResult, ArchiveError> {
        let control = ExtractionControl::for_plan(plan);
        self.extract_with_control(plan, workspace_base, &control)
    }

    pub fn extract_with_control(
        &self,
        plan: &ExtractionPlan,
        workspace_base: impl AsRef<Path>,
        control: &ExtractionControl,
    ) -> Result<ExtractionResult, ArchiveError> {
        self.extract_with_control_and_progress(plan, workspace_base, control, &mut |_| {})
    }

    /// Extract into a fresh private workspace while reporting live progress.
    pub fn extract_with_control_and_progress(
        &self,
        plan: &ExtractionPlan,
        workspace_base: impl AsRef<Path>,
        control: &ExtractionControl,
        progress: &mut dyn FnMut(ProgressEvent),
    ) -> Result<ExtractionResult, ArchiveError> {
        let workspace = match FsWorkspace::create_in(workspace_base.as_ref()) {
            Ok(workspace) => workspace,
            Err(error) => {
                let _ = control.job().fail();
                return Err(ArchiveError::io(
                    ErrorStage::Extract,
                    format!("could not create workspace: {error}"),
                ));
            }
        };
        let completed = arcty_extract::extract_into_with_progress(
            &*self.input,
            plan,
            workspace,
            control,
            progress,
        )
        .map_err(|error| ArchiveError::from_extract(ErrorStage::Extract, error))?;
        Ok(ExtractionResult::new(completed))
    }

    /// Extract into a fresh private workspace, optionally decoding small
    /// independent entries on a bounded worker pool. Large plans fall back to
    /// the streaming sequential path.
    pub fn extract_with_control_and_progress_parallel(
        &self,
        plan: &ExtractionPlan,
        workspace_base: impl AsRef<Path>,
        control: &ExtractionControl,
        progress: &mut dyn FnMut(ProgressEvent),
        jobs: usize,
        max_buffered_bytes: u64,
    ) -> Result<ExtractionResult, ArchiveError> {
        let workspace = match FsWorkspace::create_in(workspace_base.as_ref()) {
            Ok(workspace) => workspace,
            Err(error) => {
                let _ = control.job().fail();
                return Err(ArchiveError::io(
                    ErrorStage::Extract,
                    format!("could not create workspace: {error}"),
                ));
            }
        };
        let completed = arcty_extract::extract_into_with_progress_parallel(
            &*self.input,
            plan,
            workspace,
            control,
            progress,
            jobs,
            max_buffered_bytes,
        )
        .map_err(|error| ArchiveError::from_extract(ErrorStage::Extract, error))?;
        Ok(ExtractionResult::new(completed))
    }

    /// Extract into a caller-supplied [`Workspace`] adapter (for tests, FFI,
    /// or host-specific temporary storage).
    pub fn extract_into<W: Workspace>(
        &self,
        plan: &ExtractionPlan,
        workspace: W,
        control: &ExtractionControl,
    ) -> Result<arcty_extract::CompletedExtraction<W::Finished>, ArchiveError> {
        arcty_extract::extract_into(&*self.input, plan, workspace, control)
            .map_err(|error| ArchiveError::from_extract(ErrorStage::Extract, error))
    }
}

fn probe_input(
    input: &dyn ArchiveInput,
    path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
    zstd_dictionary: Option<&[u8]>,
) -> Result<ProbeReport, ArchiveError> {
    let prefix = adapters::read_prefix(input, 32, stage)?;
    if adapters::looks_like_zip(&prefix) {
        let index = ArchiveIndex::parse_zip(input, limits)
            .map_err(|error| ArchiveError::from_format(stage, error))?;
        let format = classify_zip_format(&index);
        return Ok(ProbeReport {
            format,
            entry_count: index.len(),
            warnings: Vec::new(),
        });
    }
    if adapters::ar_looks_like(&prefix) {
        let (format, index) = adapters::open_ar(input, limits, stage)?;
        return Ok(ProbeReport {
            format,
            entry_count: index.len(),
            warnings: Vec::new(),
        });
    }
    if adapters::cpio_looks_like(&prefix) {
        let (format, index) = adapters::open_cpio(input, limits, stage)?;
        return Ok(ProbeReport {
            format,
            entry_count: index.len(),
            warnings: Vec::new(),
        });
    }
    if prefix.starts_with(b"Rar!\x1a\x07\x00") {
        let (format, index) = adapters::rar::open_rar4(input, limits, stage)?;
        if adapters::rar::needs_rar_spool(&index) {
            let archive = adapters::rar::open_rar_spooled(input, limits, stage)?;
            return Ok(ProbeReport {
                format: archive.format,
                entry_count: archive.index.len(),
                warnings: archive.warnings,
            });
        }
        return Ok(ProbeReport {
            format,
            entry_count: index.len(),
            warnings: Vec::new(),
        });
    }
    if prefix.starts_with(b"Rar!\x1a\x07\x01\x00") {
        let (format, index) = adapters::open_rar(input, limits, stage)?;
        if adapters::rar::needs_rar_spool(&index) {
            let archive = adapters::rar::open_rar_spooled(input, limits, stage)?;
            return Ok(ProbeReport {
                format: archive.format,
                entry_count: archive.index.len(),
                warnings: archive.warnings,
            });
        }
        return Ok(ProbeReport {
            format,
            entry_count: index.len(),
            warnings: Vec::new(),
        });
    }
    if prefix.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        let archive = adapters::sevenz::open_sevenz_spooled(input, limits, stage, zstd_dictionary)?;
        return Ok(ProbeReport {
            format: archive.format,
            entry_count: archive.index.len(),
            warnings: archive.warnings,
        });
    }
    if adapters::lha::looks_like_lha(&prefix) || path_hint.is_some_and(adapters::lha::is_lha_name) {
        let archive = adapters::lha::open_lha_spooled(input, limits, stage)?;
        return Ok(ProbeReport {
            format: archive.format,
            entry_count: archive.index.len(),
            warnings: archive.warnings,
        });
    }
    if adapters::compress::looks_like_compress(&prefix) {
        let archive = adapters::compress::open_compress_spooled(input, path_hint, limits, stage)?;
        return Ok(ProbeReport {
            format: archive.format,
            entry_count: archive.index.len(),
            warnings: archive.warnings,
        });
    }
    if path_hint.is_some_and(adapters::lzma::is_lzma_name) {
        let archive = adapters::lzma::open_lzma_spooled(input, path_hint, limits, stage)?;
        return Ok(ProbeReport {
            format: archive.format,
            entry_count: archive.index.len(),
            warnings: archive.warnings,
        });
    }
    #[cfg(feature = "deflate")]
    if prefix.starts_with(&[0x1f, 0x8b]) {
        if let Some(archive) = adapters::gzip::open_gzip_spooled(input, path_hint, limits, stage)? {
            return Ok(ProbeReport {
                format: archive.format,
                entry_count: archive.index.len(),
                warnings: archive.warnings,
            });
        }
    }
    if adapters::lz4::looks_like_lz4(&prefix) {
        let archive = adapters::lz4::open_lz4_spooled(input, path_hint, limits, stage)?;
        return Ok(ProbeReport {
            format: archive.format,
            entry_count: archive.index.len(),
            warnings: archive.warnings,
        });
    }
    if adapters::bzip2::looks_like_bzip2(&prefix) {
        let archive = adapters::bzip2::open_bzip2_spooled(input, path_hint, limits, stage)?;
        return Ok(ProbeReport {
            format: archive.format,
            entry_count: archive.index.len(),
            warnings: archive.warnings,
        });
    }
    if adapters::cab::looks_like_cab(&prefix) {
        let archive = adapters::cab::open_cab_spooled(input, path_hint, limits, stage)?;
        return Ok(ProbeReport {
            format: archive.format,
            entry_count: archive.index.len(),
            warnings: archive.warnings,
        });
    }
    if adapters::zstd::looks_like_zstd(&prefix) {
        let archive =
            adapters::zstd::open_zstd_spooled(input, path_hint, limits, stage, zstd_dictionary)?;
        return Ok(ProbeReport {
            format: archive.format,
            entry_count: archive.index.len(),
            warnings: archive.warnings,
        });
    }
    if adapters::xz::looks_like_xz(&prefix) {
        let archive = adapters::xz::open_xz_spooled(input, path_hint, limits, stage)?;
        return Ok(ProbeReport {
            format: archive.format,
            entry_count: archive.index.len(),
            warnings: archive.warnings,
        });
    }
    if input.len() >= 512 {
        let mut tar_block = [0u8; 512];
        input.read_exact_at(0, &mut tar_block).map_err(|error| {
            ArchiveError::io(
                stage,
                format!("could not read TAR header: {}", error.message),
            )
        })?;
        if adapters::tar::looks_like_tar_header(&tar_block) {
            let entry_count = adapters::tar::probe_tar_direct(input, limits, stage)?;
            return Ok(ProbeReport {
                format: ArchiveFormat::Tar,
                entry_count,
                warnings: Vec::new(),
            });
        }
    }
    if let Some(start) = adapters::rar::locate_rar4(input, stage)? {
        let (format, index) = adapters::rar::open_rar4_at(input, start, limits, stage)?;
        if adapters::rar::needs_rar_spool(&index) {
            let archive = adapters::rar::open_rar_spooled(input, limits, stage)?;
            return Ok(ProbeReport {
                format: archive.format,
                entry_count: archive.index.len(),
                warnings: archive.warnings,
            });
        }
        return Ok(ProbeReport {
            format,
            entry_count: index.len(),
            warnings: Vec::new(),
        });
    }
    let bytes = adapters::read_all_bounded(input, limits, stage)?;
    let (format, normalized) = adapters::normalize_bytes(&bytes, path_hint, limits, stage)?;
    let archive = Archive::from_normalized(format, normalized, limits, stage)?;
    Ok(ProbeReport {
        format: archive.format,
        entry_count: archive.index.len(),
        warnings: archive.warnings,
    })
}

fn entry_info(entry: &ArchiveEntry, legacy: Option<LegacyNameEncoding>) -> EntryInfo {
    let raw_name = display_name(&entry.raw_name);
    let unicode_path = match &entry.unicode_path {
        UnicodePathState::Valid(bytes) => Some(display_name(bytes)),
        UnicodePathState::Absent | UnicodePathState::Invalid(_) => None,
    };
    let name = resolve_entry_name(entry, legacy)
        .map(|text| escape_text(&text))
        .unwrap_or_else(|_| raw_name.clone());
    EntryInfo {
        id: entry.id,
        name,
        raw_name,
        unicode_path,
        method: entry.method,
        kind: entry.kind,
        encrypted: entry.flags & (0x0001 | 0x0040 | 0x1000) != 0,
        compressed_size: Some(entry.compressed_size),
        uncompressed_size: Some(entry.uncompressed_size),
        crc32: Some(entry.crc32),
        flags: entry.flags,
    }
}

fn classify_zip_format(index: &ArchiveIndex) -> ArchiveFormat {
    let mut has_jar_manifest = false;
    let mut has_android_manifest = false;
    for entry in index.entries() {
        if entry.kind != EntryKind::File {
            continue;
        }
        match entry.raw_name.as_slice() {
            b"AndroidManifest.xml" => has_android_manifest = true,
            b"META-INF/MANIFEST.MF" => has_jar_manifest = true,
            _ => {}
        }
    }
    if has_android_manifest {
        ArchiveFormat::Apk
    } else if has_jar_manifest {
        ArchiveFormat::Jar
    } else {
        ArchiveFormat::Zip
    }
}

fn display_name(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(text) => escape_text(text),
        Err(_) => raw
            .iter()
            .map(|&byte| {
                if byte.is_ascii_graphic() && byte != b'\\' {
                    char::from(byte).to_string()
                } else {
                    format!("\\x{byte:02X}")
                }
            })
            .collect(),
    }
}

fn escape_text(text: &str) -> String {
    text.chars()
        .map(|ch| {
            if is_display_hazard(ch) {
                ch.escape_default().collect::<String>()
            } else {
                ch.to_string()
            }
        })
        .collect()
}

fn is_display_hazard(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200D}'
                | '\u{FEFF}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use arcty_formats::{
        ByteRange, DescriptorKind, FormatErrorKind, NameEncoding, UnicodePathState,
    };

    #[test]
    fn list_entry_info_prefers_valid_unicode_path_and_keeps_raw_name() {
        let entry = ArchiveEntry {
            id: EntryId(0),
            raw_name: vec![0x97, 0x5C, 0x92, 0xE8, 0x95, 0x5C, b'.', b'c', b's', b'v'],
            name_encoding: NameEncoding::Unknown,
            unicode_path: UnicodePathState::Valid("日本語.txt".as_bytes().to_vec()),
            method: CompressionMethod::Store,
            flags: 0,
            crc32: 0,
            compressed_size: 0,
            uncompressed_size: 0,
            local_header_offset: 0,
            data_range: ByteRange::new(0, 0).unwrap(),
            descriptor_kind: DescriptorKind::None,
            kind: EntryKind::File,
            external_attributes: 0,
            version_made_by: 0,
            decoded: false,
            has_integrity: true,
            zip64: false,
        };
        let info = entry_info(&entry, None);
        assert_eq!(info.name, "日本語.txt");
        assert_eq!(info.unicode_path.as_deref(), Some("日本語.txt"));
        assert_eq!(info.raw_name, r"\x97\x5C\x92\xE8\x95\x5C.csv");
    }

    #[test]
    fn list_entry_info_can_show_explicitly_decoded_legacy_name() {
        let entry = ArchiveEntry {
            id: EntryId(0),
            raw_name: vec![0x97, 0x5C, 0x92, 0xE8, 0x95, 0x5C, b'.', b'c', b's', b'v'],
            name_encoding: NameEncoding::Unknown,
            unicode_path: UnicodePathState::Absent,
            method: CompressionMethod::Store,
            flags: 0,
            crc32: 0,
            compressed_size: 0,
            uncompressed_size: 0,
            local_header_offset: 0,
            data_range: ByteRange::new(0, 0).unwrap(),
            descriptor_kind: DescriptorKind::None,
            kind: EntryKind::File,
            external_attributes: 0,
            version_made_by: 0,
            decoded: false,
            has_integrity: true,
            zip64: false,
        };
        assert_eq!(
            entry_info(&entry, None).name,
            r"\x97\x5C\x92\xE8\x95\x5C.csv"
        );
        assert_eq!(
            entry_info(&entry, Some(LegacyNameEncoding::Windows31J)).name,
            "予定表.csv"
        );
    }

    #[test]
    fn display_name_escapes_bidi_and_zero_width_format_characters() {
        let rendered = display_name("safe\u{202E}txt\u{200B}.exe".as_bytes());
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains('\u{200B}'));
        assert!(rendered.contains("\\u{202e}"));
        assert!(rendered.contains("\\u{200b}"));
    }

    fn normalized_entry(
        raw_name: &[u8],
        method: CompressionMethod,
        data: Option<Vec<u8>>,
    ) -> crate::normalized::NormalizedEntry {
        crate::normalized::NormalizedEntry {
            raw_name: raw_name.to_vec(),
            name_encoding: NameEncoding::Utf8,
            kind: EntryKind::File,
            method,
            encrypted: false,
            crc32: None,
            declared_size: Some(4),
            data,
        }
    }

    #[test]
    fn normalized_builder_marks_payload_integrity_and_unsupported_entries() {
        let archive = NormalizedArchive {
            entries: vec![
                normalized_entry(
                    "日本語.txt".as_bytes(),
                    CompressionMethod::Lha(*b"-lh5-"),
                    Some(b"data".to_vec()),
                ),
                normalized_entry(b"unsupported.bin", CompressionMethod::Rar(3), None),
                normalized_entry(b"missing.bin", CompressionMethod::Store, None),
            ],
            warnings: vec!["warning".to_owned()],
        };
        let built = Archive::from_normalized(
            ArchiveFormat::Lha,
            archive,
            &IndexLimits::default(),
            ErrorStage::Open,
        )
        .unwrap();
        assert_eq!(built.format(), ArchiveFormat::Lha);
        assert_eq!(built.warnings(), ["warning"]);
        assert_eq!(built.index.len(), 3);
        let decoded = &built.index.entries()[0];
        assert!(decoded.decoded);
        assert!(!decoded.has_integrity);
        assert_eq!(decoded.flags & 0x0800, 0x0800);
        assert_eq!(decoded.uncompressed_size, 4);
        let unsupported = &built.index.entries()[1];
        assert!(!unsupported.decoded);
        assert_eq!(unsupported.method, CompressionMethod::Rar(3));
        let guarded = &built.index.entries()[2];
        assert!(!guarded.decoded);
        assert_eq!(guarded.method, CompressionMethod::Other(u16::MAX));
    }

    #[test]
    fn normalized_builder_enforces_memory_limit_before_allocation() {
        let archive = NormalizedArchive {
            entries: vec![normalized_entry(
                b"a.bin",
                CompressionMethod::Store,
                Some(vec![0; 8]),
            )],
            warnings: Vec::new(),
        };
        let limits = IndexLimits {
            max_normalized_bytes: 4,
            ..IndexLimits::default()
        };
        let error =
            Archive::from_normalized(ArchiveFormat::Tar, archive, &limits, ErrorStage::Open)
                .unwrap_err();
        assert!(matches!(
            error.kind,
            ErrorKind::Format(FormatErrorKind::LimitExceeded {
                resource: "normalized_bytes",
                limit: 4
            })
        ));
    }
}
