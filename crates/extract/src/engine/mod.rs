//! Verification and transactional extraction use cases.

use std::fmt;

use arcty_codecs::crc32::Crc32;
use arcty_codecs::CodecError;
use arcty_formats::{ArchiveInput, CompressionMethod, EntryId};

use crate::job::{CancelToken, ExtractionControl, JobError, JobPhase};
use crate::path::SafeRelativePath;
use crate::plan::{ExtractionPlan, PlannedEntry};

mod extract;
mod verify;

pub use extract::{extract_into, extract_into_with_progress, extract_into_with_progress_parallel};
pub use verify::{verify, verify_parallel, verify_with_progress};

/// Integrity or decompression failure for one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityFailure {
    ChecksumMismatch {
        expected: u32,
        actual: u32,
    },
    SizeMismatch {
        expected: u64,
        actual: u64,
    },
    SizeLimitExceeded {
        expected: u64,
        limit: u64,
    },
    InvalidCompressedData(CodecError),
    /// A non-DEFLATE codec (for example bzip2 or LZMA1) rejected the data.
    InvalidCompressedDataText(String),
}

impl fmt::Display for IntegrityFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "CRC-32 mismatch: expected {expected:08x}, actual {actual:08x}"
                )
            }
            Self::SizeMismatch { expected, actual } => {
                write!(
                    f,
                    "size mismatch: expected {expected} bytes, decoded {actual}"
                )
            }
            Self::SizeLimitExceeded { expected, limit } => {
                write!(
                    f,
                    "decoded output would exceed declared size {expected} (limit {limit})"
                )
            }
            Self::InvalidCompressedData(error) => write!(f, "invalid compressed data: {error}"),
            Self::InvalidCompressedDataText(message) => {
                write!(f, "invalid compressed data: {message}")
            }
        }
    }
}

/// Per-entry outcome of a non-writing verification run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    Verified { bytes: u64 },
    Mismatch { failure: IntegrityFailure },
    NoIntegrityInformation,
    NotChecked { reason: String },
}

/// Live progress notification emitted by verification and extraction.
///
/// Events are advisory: they never change transaction state and a slow
/// observer only delays the worker that called it. `bytes` counts verified or
/// written output bytes, never compressed input bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgressEvent {
    EntryStarted {
        entry: EntryId,
        path: SafeRelativePath,
        index: usize,
        total_entries: usize,
        uncompressed_size: u64,
        total_bytes: u64,
    },
    EntryProgress {
        entry: EntryId,
        bytes: u64,
        uncompressed_size: u64,
        total_written: u64,
        total_bytes: u64,
    },
    EntryFinished {
        entry: EntryId,
        index: usize,
        total_entries: usize,
        bytes: u64,
        total_written: u64,
    },
}

impl VerificationOutcome {
    pub const fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    pub const fn bytes(&self) -> u64 {
        match self {
            Self::Verified { bytes } => *bytes,
            _ => 0,
        }
    }
}

/// Verification result for one planned entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryVerification {
    pub id: EntryId,
    pub path: SafeRelativePath,
    pub outcome: VerificationOutcome,
}

/// Report over exactly the entries in a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub entries: Vec<EntryVerification>,
}

impl VerificationReport {
    pub fn is_all_verified(&self) -> bool {
        self.entries.iter().all(|entry| entry.outcome.is_verified())
    }

    pub fn mismatches(&self) -> impl Iterator<Item = &EntryVerification> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.outcome, VerificationOutcome::Mismatch { .. }))
    }
}

/// Failure of a verify or extract operation as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractError {
    Cancelled {
        entry: Option<EntryId>,
    },
    Input {
        entry: Option<EntryId>,
        offset: u64,
        message: String,
    },
    Output {
        entry: Option<EntryId>,
        operation: &'static str,
        message: String,
    },
    Integrity {
        entry: EntryId,
        failure: IntegrityFailure,
    },
    UnsupportedMethod {
        entry: EntryId,
        method: u16,
    },
    Job(JobError),
    ControlMismatch {
        expected: u64,
        actual: u64,
    },
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled { entry } => {
                if let Some(id) = entry {
                    write!(f, "extraction cancelled at entry {}", id.0)
                } else {
                    f.write_str("extraction cancelled")
                }
            }
            Self::Input {
                entry,
                offset,
                message,
            } => {
                if let Some(id) = entry {
                    write!(f, "entry {}: ", id.0)?;
                }
                write!(f, "input read failed at offset {offset}: {message}")
            }
            Self::Output {
                entry,
                operation,
                message,
            } => {
                if let Some(id) = entry {
                    write!(f, "entry {}: ", id.0)?;
                }
                write!(f, "workspace {operation} failed: {message}")
            }
            Self::Integrity { entry, failure } => {
                write!(f, "entry {}: {failure}", entry.0)
            }
            Self::UnsupportedMethod { entry, method } => {
                write!(
                    f,
                    "entry {}: compression method {method} is unsupported",
                    entry.0
                )
            }
            Self::Job(error) => write!(f, "job error: {error}"),
            Self::ControlMismatch { expected, actual } => {
                write!(
                    f,
                    "control expects {expected} bytes but plan requires {actual}"
                )
            }
        }
    }
}

impl std::error::Error for ExtractError {}

impl From<JobError> for ExtractError {
    fn from(error: JobError) -> Self {
        Self::Job(error)
    }
}

/// Metadata for one file in a committed extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedFile {
    pub id: EntryId,
    pub path: SafeRelativePath,
    pub bytes: u64,
    pub crc32: u32,
}

/// A committed extraction: only values of this type carry a finished workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedExtraction<F> {
    pub workspace: F,
    pub files: Vec<CompletedFile>,
}

#[allow(dead_code)]
enum DecodeFailure {
    Cancelled,
    Input { offset: u64, message: String },
    Codec(CodecError),
    Sink(ExtractError),
    Unsupported(u16),
    Data(String),
}

/// Per-job scratch storage reused across entries. The 32 KiB DEFLATE history
/// and the 16 KiB/64 KiB streaming buffers are allocated once instead of once
/// per small file.
struct DecoderReuse {
    #[cfg(feature = "deflate")]
    deflate: Option<arcty_codecs::deflate::DeflateDecoder>,
    #[cfg(feature = "deflate")]
    deflate64: Option<arcty_codecs::deflate64::Deflate64Decoder>,
    #[cfg(feature = "deflate")]
    input_buffer: Box<[u8; 16_384]>,
    #[cfg(feature = "deflate")]
    output_buffer: Box<[u8; 65_536]>,
}

#[allow(clippy::derivable_impls)]
impl Default for DecoderReuse {
    fn default() -> Self {
        Self {
            #[cfg(feature = "deflate")]
            deflate: None,
            #[cfg(feature = "deflate")]
            deflate64: None,
            #[cfg(feature = "deflate")]
            input_buffer: Box::new([0u8; 16_384]),
            #[cfg(feature = "deflate")]
            output_buffer: Box::new([0u8; 65_536]),
        }
    }
}

fn check_integrity(
    entry: &PlannedEntry,
    actual: u64,
    actual_crc: u32,
) -> Result<bool, IntegrityFailure> {
    if actual != entry.uncompressed_size {
        return Err(IntegrityFailure::SizeMismatch {
            expected: entry.uncompressed_size,
            actual,
        });
    }
    if !entry.has_integrity {
        return Ok(false);
    }
    if actual_crc != entry.crc32 {
        return Err(IntegrityFailure::ChecksumMismatch {
            expected: entry.crc32,
            actual: actual_crc,
        });
    }
    Ok(true)
}

fn codec_failure(entry: &PlannedEntry, error: CodecError) -> IntegrityFailure {
    match error {
        CodecError::OutputLimitExceeded { limit, .. } => IntegrityFailure::SizeLimitExceeded {
            expected: entry.uncompressed_size,
            limit,
        },
        other => IntegrityFailure::InvalidCompressedData(other),
    }
}

fn decode_failure(entry: &PlannedEntry, failure: DecodeFailure) -> ExtractError {
    match failure {
        DecodeFailure::Cancelled => ExtractError::Cancelled {
            entry: Some(entry.id),
        },
        DecodeFailure::Input { offset, message } => ExtractError::Input {
            entry: Some(entry.id),
            offset,
            message,
        },
        DecodeFailure::Codec(error) => ExtractError::Integrity {
            entry: entry.id,
            failure: codec_failure(entry, error),
        },
        DecodeFailure::Sink(error) => error,
        DecodeFailure::Unsupported(method) => ExtractError::UnsupportedMethod {
            entry: entry.id,
            method,
        },
        DecodeFailure::Data(message) => ExtractError::Integrity {
            entry: entry.id,
            failure: IntegrityFailure::InvalidCompressedDataText(message),
        },
    }
}

fn stream_entry<F>(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    on_output: &mut F,
    reuse: &mut DecoderReuse,
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
    #[cfg(not(feature = "deflate"))]
    let _ = reuse;
    if cancel.is_cancelled() {
        return Err(DecodeFailure::Cancelled);
    }
    if entry.decoded {
        stream_store(input, entry, cancel, on_output)?;
        if cancel.is_cancelled() {
            return Err(DecodeFailure::Cancelled);
        }
        return Ok(());
    }
    match entry.method {
        CompressionMethod::Store => stream_store(input, entry, cancel, on_output)?,
        CompressionMethod::Deflate => {
            #[cfg(feature = "deflate")]
            {
                stream_deflate(input, entry, cancel, on_output, reuse)?;
            }
            #[cfg(not(feature = "deflate"))]
            {
                return Err(DecodeFailure::Unsupported(8));
            }
        }
        CompressionMethod::Deflate64 => {
            #[cfg(feature = "deflate")]
            {
                stream_deflate64(input, entry, cancel, on_output, reuse)?;
            }
            #[cfg(not(feature = "deflate"))]
            {
                return Err(DecodeFailure::Unsupported(9));
            }
        }
        CompressionMethod::Bzip2 => stream_bzip2(input, entry, cancel, on_output)?,
        CompressionMethod::Lzma => stream_lzma(input, entry, cancel, on_output)?,
        CompressionMethod::Xz => stream_xz(input, entry, cancel, on_output)?,
        CompressionMethod::Zstd => stream_zstd(
            input,
            entry,
            cancel,
            on_output,
            entry.zstd_dictionary.as_deref().map(|dict| dict.as_slice()),
        )?,
        CompressionMethod::Other(method) => return Err(DecodeFailure::Unsupported(method)),
        CompressionMethod::Gzip
        | CompressionMethod::Lha(_)
        | CompressionMethod::SevenZip(_)
        | CompressionMethod::Rar(_) => return Err(DecodeFailure::Unsupported(u16::MAX)),
    }
    if cancel.is_cancelled() {
        return Err(DecodeFailure::Cancelled);
    }
    Ok(())
}

fn stream_bzip2<F>(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    on_output: &mut F,
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
    let reader = RangeReader {
        input,
        offset: entry.data_range.offset(),
        remaining: entry.data_range.len(),
    };
    let mut sink_failure: Option<ExtractError> = None;
    let mut cancelled = false;
    let mut sink = |chunk: &[u8]| -> Result<(), String> {
        if cancel.is_cancelled() {
            cancelled = true;
            return Err("cancelled".to_owned());
        }
        match on_output(chunk) {
            Ok(()) => Ok(()),
            Err(error) => {
                sink_failure = Some(error);
                Err("sink failed".to_owned())
            }
        }
    };
    let result = arcty_codecs::bzip2::decompress_bzip2_reader_to_sink(
        reader,
        entry.uncompressed_size,
        &mut sink,
    );
    if cancelled {
        return Err(DecodeFailure::Cancelled);
    }
    if let Some(error) = sink_failure {
        return Err(DecodeFailure::Sink(error));
    }
    result.map_err(|error| DecodeFailure::Data(format!("bzip2: {error}")))?;
    Ok(())
}

fn stream_lzma<F>(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    on_output: &mut F,
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
    if entry.data_range.len() < 9 {
        return Err(DecodeFailure::Data(
            "ZIP LZMA header is truncated".to_owned(),
        ));
    }
    let data_start = entry.data_range.offset();
    let mut header = [0u8; 9];
    input
        .read_exact_at(data_start, &mut header)
        .map_err(|error| DecodeFailure::Data(format!("lzma header: {}", error.message)))?;
    let properties_size = u16::from_le_bytes([header[2], header[3]]) as usize;
    if properties_size != 5 {
        return Err(DecodeFailure::Data(format!(
            "unsupported ZIP LZMA properties size {properties_size}"
        )));
    }
    let limits = arcty_codecs::lzma::LzmaLimits {
        max_output_size: entry.uncompressed_size,
        ..arcty_codecs::lzma::LzmaLimits::default()
    };
    let reader = RangeReader {
        input,
        offset: data_start + 9,
        remaining: entry.data_range.len() - 9,
    };
    let mut sink_failure: Option<ExtractError> = None;
    let mut cancelled = false;
    let mut sink = |chunk: &[u8]| -> Result<(), String> {
        if cancel.is_cancelled() {
            cancelled = true;
            return Err("cancelled".to_owned());
        }
        match on_output(chunk) {
            Ok(()) => Ok(()),
            Err(error) => {
                sink_failure = Some(error);
                Err("sink failed".to_owned())
            }
        }
    };
    let result = arcty_codecs::lzma::decompress_lzma_reader_to_sink(
        reader,
        &header[4..9],
        entry.uncompressed_size,
        limits,
        &mut sink,
    );
    if cancelled {
        return Err(DecodeFailure::Cancelled);
    }
    if let Some(error) = sink_failure {
        return Err(DecodeFailure::Sink(error));
    }
    result.map_err(|error| DecodeFailure::Data(format!("lzma: {error}")))?;
    Ok(())
}

fn stream_xz<F>(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    on_output: &mut F,
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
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
            let end = start
                .checked_add(len)
                .filter(|&end| end <= self.len)
                .ok_or(arcty_codecs::xz::XzError::Truncated)?;
            let _ = end;
            let mut buffer = vec![0u8; len];
            self.input
                .read_exact_at(self.base + start as u64, &mut buffer)
                .map_err(|error| arcty_codecs::xz::XzError::Io(error.message))?;
            Ok(buffer)
        }
    }
    let range_input = RangeXzInput {
        input,
        base: entry.data_range.offset(),
        len: usize::try_from(entry.data_range.len()).unwrap_or(usize::MAX),
    };
    let mut sink_failure: Option<ExtractError> = None;
    let mut cancelled = false;
    let mut sink = |chunk: &[u8]| -> Result<(), String> {
        if cancel.is_cancelled() {
            cancelled = true;
            return Err("cancelled".to_owned());
        }
        match on_output(chunk) {
            Ok(()) => Ok(()),
            Err(error) => {
                sink_failure = Some(error);
                Err("sink failed".to_owned())
            }
        }
    };
    let result = arcty_codecs::xz::decompress_xz_input_streams_to_sink(
        &range_input,
        entry.uncompressed_size,
        &mut sink,
    );
    if cancelled {
        return Err(DecodeFailure::Cancelled);
    }
    if let Some(error) = sink_failure {
        return Err(DecodeFailure::Sink(error));
    }
    result.map_err(|error| DecodeFailure::Data(format!("xz: {error}")))?;
    Ok(())
}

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

fn stream_zstd<F>(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    on_output: &mut F,
    dictionary: Option<&[u8]>,
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
    let reader = RangeReader {
        input,
        offset: entry.data_range.offset(),
        remaining: entry.data_range.len(),
    };
    let mut sink_failure: Option<ExtractError> = None;
    let mut cancelled = false;
    let mut sink = |chunk: &[u8]| -> Result<(), String> {
        if cancel.is_cancelled() {
            cancelled = true;
            return Err("cancelled".to_owned());
        }
        match on_output(chunk) {
            Ok(()) => Ok(()),
            Err(error) => {
                sink_failure = Some(error);
                Err("sink failed".to_owned())
            }
        }
    };
    let result = arcty_codecs::zstd::decompress_zstd_reader_to_sink(
        reader,
        entry.uncompressed_size,
        dictionary,
        &mut sink,
    );
    if cancelled {
        return Err(DecodeFailure::Cancelled);
    }
    if let Some(error) = sink_failure {
        return Err(DecodeFailure::Sink(error));
    }
    result.map_err(|error| DecodeFailure::Data(format!("zstd: {error}")))?;
    Ok(())
}

fn stream_store<F>(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    on_output: &mut F,
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
    let mut buffer = [0u8; 65_536];
    let mut offset = entry.data_range.offset();
    let mut remaining = entry.data_range.len();
    while remaining > 0 {
        if cancel.is_cancelled() {
            return Err(DecodeFailure::Cancelled);
        }
        let count = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        input
            .read_exact_at(offset, &mut buffer[..count])
            .map_err(|error| DecodeFailure::Input {
                offset: error.offset,
                message: error.message,
            })?;
        on_output(&buffer[..count]).map_err(DecodeFailure::Sink)?;
        offset += count as u64;
        remaining -= count as u64;
    }
    Ok(())
}

#[cfg(feature = "deflate")]
fn stream_deflate<F>(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    on_output: &mut F,
    reuse: &mut DecoderReuse,
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
    use arcty_codecs::deflate::{DecodeStatus, DeflateDecoder};

    let DecoderReuse {
        deflate,
        input_buffer,
        output_buffer,
        ..
    } = reuse;
    let decoder = deflate.get_or_insert_with(|| DeflateDecoder::with_output_limit(0));
    decoder.reset_with_output_limit(entry.uncompressed_size);
    let mut offset = entry.data_range.offset();
    let mut remaining = entry.data_range.len();
    let mut feed_more = true;
    loop {
        if cancel.is_cancelled() {
            return Err(DecodeFailure::Cancelled);
        }
        let chunk = if feed_more && remaining > 0 {
            let count = usize::try_from(remaining.min(input_buffer.len() as u64))
                .unwrap_or(input_buffer.len());
            input
                .read_exact_at(offset, &mut input_buffer[..count])
                .map_err(|error| DecodeFailure::Input {
                    offset: error.offset,
                    message: error.message,
                })?;
            offset += count as u64;
            remaining -= count as u64;
            &input_buffer[..count]
        } else {
            &[]
        };
        let outcome = decoder
            .decode(chunk, &mut output_buffer[..])
            .map_err(DecodeFailure::Codec)?;
        if outcome.produced_output > 0 {
            on_output(&output_buffer[..outcome.produced_output]).map_err(DecodeFailure::Sink)?;
        }
        match outcome.status {
            DecodeStatus::Finished => {
                if decoder.stream_bytes_consumed() != entry.data_range.len() {
                    return Err(DecodeFailure::Codec(CodecError::TrailingData));
                }
                return Ok(());
            }
            DecodeStatus::NeedOutput => feed_more = false,
            DecodeStatus::NeedInput => {
                if remaining == 0 {
                    return Err(DecodeFailure::Codec(CodecError::UnexpectedEof));
                }
                feed_more = true;
            }
        }
    }
}

#[cfg(feature = "deflate")]
fn stream_deflate64<F>(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    on_output: &mut F,
    reuse: &mut DecoderReuse,
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
    use arcty_codecs::deflate::DecodeStatus;
    use arcty_codecs::deflate64::Deflate64Decoder;

    let DecoderReuse {
        deflate64,
        input_buffer,
        output_buffer,
        ..
    } = reuse;
    let decoder = deflate64.get_or_insert_with(|| Deflate64Decoder::with_output_limit(0));
    decoder.reset_with_output_limit(entry.uncompressed_size);
    let mut offset = entry.data_range.offset();
    let mut remaining = entry.data_range.len();
    let mut feed_more = true;
    loop {
        if cancel.is_cancelled() {
            return Err(DecodeFailure::Cancelled);
        }
        let chunk = if feed_more && remaining > 0 {
            let count = usize::try_from(remaining.min(input_buffer.len() as u64))
                .unwrap_or(input_buffer.len());
            input
                .read_exact_at(offset, &mut input_buffer[..count])
                .map_err(|error| DecodeFailure::Input {
                    offset: error.offset,
                    message: error.message,
                })?;
            offset += count as u64;
            remaining -= count as u64;
            &input_buffer[..count]
        } else {
            &[]
        };
        let outcome = decoder
            .decode(chunk, &mut output_buffer[..])
            .map_err(DecodeFailure::Codec)?;
        if outcome.produced_output > 0 {
            on_output(&output_buffer[..outcome.produced_output]).map_err(DecodeFailure::Sink)?;
        }
        match outcome.status {
            DecodeStatus::Finished => {
                if decoder.stream_bytes_consumed() != entry.data_range.len() {
                    return Err(DecodeFailure::Codec(CodecError::TrailingData));
                }
                return Ok(());
            }
            DecodeStatus::NeedOutput => feed_more = false,
            DecodeStatus::NeedInput => {
                if remaining == 0 {
                    return Err(DecodeFailure::Codec(CodecError::UnexpectedEof));
                }
                feed_more = true;
            }
        }
    }
}
