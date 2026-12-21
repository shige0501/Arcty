//! Verification and transactional extraction use cases.

use std::fmt;

use arcty_codecs::crc32::Crc32;
use arcty_codecs::CodecError;
use arcty_formats::{ArchiveInput, CompressionMethod, EntryId};

use crate::job::{CancelToken, ExtractionControl, JobError, JobPhase};
use crate::path::SafeRelativePath;
use crate::plan::{ExtractionPlan, PlannedEntry};
use crate::workspace::Workspace;

/// Integrity or decompression failure for one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityFailure {
    ChecksumMismatch { expected: u32, actual: u32 },
    SizeMismatch { expected: u64, actual: u64 },
    SizeLimitExceeded { expected: u64, limit: u64 },
    InvalidCompressedData(CodecError),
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
}

/// Verify a plan without creating files or mutating job state.
///
/// Checksum, size, and compressed-data failures are returned per entry. A
/// cancellation or input-adapter failure aborts the whole report.
pub fn verify(
    input: &dyn ArchiveInput,
    plan: &ExtractionPlan,
    cancel: &CancelToken,
) -> Result<VerificationReport, ExtractError> {
    verify_with_progress(input, plan, cancel, &mut |_| {})
}

/// Verify a plan while reporting live entry and byte progress.
pub fn verify_with_progress(
    input: &dyn ArchiveInput,
    plan: &ExtractionPlan,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(ProgressEvent),
) -> Result<VerificationReport, ExtractError> {
    let mut results = Vec::with_capacity(plan.entries().len());
    let total_entries = plan.entries().len();
    let total_bytes = plan.total_output();
    let mut total_written = 0u64;
    for (index, entry) in plan.entries().iter().enumerate() {
        if cancel.is_cancelled() {
            return Err(ExtractError::Cancelled {
                entry: Some(entry.id),
            });
        }
        progress(ProgressEvent::EntryStarted {
            entry: entry.id,
            path: entry.save_path.clone(),
            index,
            total_entries,
            uncompressed_size: entry.uncompressed_size,
            total_bytes,
        });
        let mut crc = Crc32::new();
        let mut actual = 0u64;
        let outcome = {
            let mut sink = |chunk: &[u8]| -> Result<(), ExtractError> {
                let length = chunk.len() as u64;
                let Some(next) = actual.checked_add(length) else {
                    return Err(ExtractError::Integrity {
                        entry: entry.id,
                        failure: IntegrityFailure::SizeLimitExceeded {
                            expected: entry.uncompressed_size,
                            limit: entry.uncompressed_size,
                        },
                    });
                };
                actual = next;
                crc.update(chunk);
                total_written = total_written.saturating_add(length);
                progress(ProgressEvent::EntryProgress {
                    entry: entry.id,
                    bytes: actual,
                    uncompressed_size: entry.uncompressed_size,
                    total_written,
                    total_bytes,
                });
                Ok(())
            };
            match stream_entry(input, entry, cancel, &mut sink) {
                Ok(()) => {
                    let actual_crc = crc.finalize();
                    match check_integrity(entry, actual, actual_crc) {
                        Ok(true) => VerificationOutcome::Verified { bytes: actual },
                        Ok(false) => VerificationOutcome::NoIntegrityInformation,
                        Err(failure) => VerificationOutcome::Mismatch { failure },
                    }
                }
                Err(DecodeFailure::Cancelled) => {
                    return Err(ExtractError::Cancelled {
                        entry: Some(entry.id),
                    });
                }
                Err(DecodeFailure::Input { offset, message }) => {
                    return Err(ExtractError::Input {
                        entry: Some(entry.id),
                        offset,
                        message,
                    });
                }
                Err(DecodeFailure::Codec(error)) => VerificationOutcome::Mismatch {
                    failure: codec_failure(entry, error),
                },
                Err(DecodeFailure::Sink(error)) => return Err(error),
                Err(DecodeFailure::Unsupported(method)) => VerificationOutcome::NotChecked {
                    reason: format!("compression method {method} is unsupported"),
                },
            }
        };
        results.push(EntryVerification {
            id: entry.id,
            path: entry.save_path.clone(),
            outcome,
        });
        progress(ProgressEvent::EntryFinished {
            entry: entry.id,
            index,
            total_entries,
            bytes: actual,
            total_written,
        });
    }
    Ok(VerificationReport { entries: results })
}

/// Execute a plan transactionally into `workspace`.
///
/// Output is written only to the private workspace. On any decode, integrity,
/// output, or cancellation failure the workspace is aborted, the job is
/// terminal and invisible, and no [`CompletedExtraction`] is returned.
pub fn extract_into<W: Workspace>(
    input: &dyn ArchiveInput,
    plan: &ExtractionPlan,
    workspace: W,
    control: &ExtractionControl,
) -> Result<CompletedExtraction<W::Finished>, ExtractError> {
    extract_into_with_progress(input, plan, workspace, control, &mut |_| {})
}

/// Execute a plan while reporting live entry and byte progress.
pub fn extract_into_with_progress<W: Workspace>(
    input: &dyn ArchiveInput,
    plan: &ExtractionPlan,
    workspace: W,
    control: &ExtractionControl,
    progress: &mut dyn FnMut(ProgressEvent),
) -> Result<CompletedExtraction<W::Finished>, ExtractError> {
    let phase = control.job.phase();
    if phase == JobPhase::Cancelled || control.is_cancelled() {
        workspace.abort();
        return Err(ExtractError::Cancelled { entry: None });
    }
    if phase != JobPhase::Writing {
        workspace.abort();
        return Err(ExtractError::Job(JobError::InvalidTransition {
            phase,
            action: "extract",
        }));
    }
    let expected = control.job.expected();
    if expected != plan.total_output() {
        workspace.abort();
        return Err(ExtractError::ControlMismatch {
            expected,
            actual: plan.total_output(),
        });
    }

    let mut workspace = workspace;
    let mut files = Vec::with_capacity(plan.entries().len());
    let total_entries = plan.entries().len();
    let total_bytes = plan.total_output();
    let mut total_written = 0u64;
    for (index, entry) in plan.entries().iter().enumerate() {
        if control.is_cancelled() {
            return abort_with(
                control,
                workspace,
                ExtractError::Cancelled {
                    entry: Some(entry.id),
                },
            );
        }
        progress(ProgressEvent::EntryStarted {
            entry: entry.id,
            path: entry.save_path.clone(),
            index,
            total_entries,
            uncompressed_size: entry.uncompressed_size,
            total_bytes,
        });
        let mut entry_written = 0u64;
        let mut on_bytes = |bytes: u64| {
            let delta = bytes.saturating_sub(entry_written);
            entry_written = bytes;
            total_written = total_written.saturating_add(delta);
            progress(ProgressEvent::EntryProgress {
                entry: entry.id,
                bytes,
                uncompressed_size: entry.uncompressed_size,
                total_written,
                total_bytes,
            });
        };
        match extract_one(&mut workspace, input, entry, control, &mut on_bytes) {
            Ok(file) => {
                progress(ProgressEvent::EntryFinished {
                    entry: entry.id,
                    index,
                    total_entries,
                    bytes: file.bytes,
                    total_written,
                });
                files.push(file);
            }
            Err(error) => return abort_with(control, workspace, error),
        }
    }

    if control.is_cancelled() {
        return abort_with(control, workspace, ExtractError::Cancelled { entry: None });
    }
    let finished = match workspace.finish() {
        Ok(finished) => finished,
        Err(error) => {
            if control.job.phase() == JobPhase::Cancelled || control.is_cancelled() {
                let _ = control.job.cancel();
                return Err(ExtractError::Cancelled { entry: None });
            }
            let _ = control.job.fail();
            return Err(ExtractError::Output {
                entry: None,
                operation: error.operation(),
                message: error.message().to_owned(),
            });
        }
    };
    if control.is_cancelled() {
        let _ = control.job.cancel();
        drop(finished);
        return Err(ExtractError::Cancelled { entry: None });
    }
    if let Err(error) = control.job.finish_verification() {
        drop(finished);
        if control.job.phase() == JobPhase::Cancelled || control.is_cancelled() {
            let _ = control.job.cancel();
            return Err(ExtractError::Cancelled { entry: None });
        }
        if control.job.phase() == JobPhase::Writing {
            let _ = control.job.fail();
        }
        return Err(ExtractError::Job(error));
    }
    if let Err(error) = control.job.commit() {
        drop(finished);
        if control.job.phase() == JobPhase::Writing {
            let _ = control.job.fail();
        }
        return Err(match error {
            JobError::Cancelled => ExtractError::Cancelled { entry: None },
            other => ExtractError::Job(other),
        });
    }
    Ok(CompletedExtraction {
        workspace: finished,
        files,
    })
}

fn extract_one<W: Workspace>(
    workspace: &mut W,
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    control: &ExtractionControl,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<CompletedFile, ExtractError> {
    let mut writer =
        workspace
            .create_file(&entry.save_path)
            .map_err(|error| ExtractError::Output {
                entry: Some(entry.id),
                operation: error.operation(),
                message: error.message().to_owned(),
            })?;
    let mut crc = Crc32::new();
    let mut actual = 0u64;
    let stream_result = {
        let mut sink = |chunk: &[u8]| -> Result<(), ExtractError> {
            let length = chunk.len() as u64;
            if let Err(error) = control.job.record_written(length) {
                return Err(match error {
                    JobError::InvalidTransition {
                        phase: JobPhase::Cancelled,
                        ..
                    } => ExtractError::Cancelled {
                        entry: Some(entry.id),
                    },
                    other => ExtractError::Job(other),
                });
            }
            writer
                .write_chunk(chunk)
                .map_err(|error| ExtractError::Output {
                    entry: Some(entry.id),
                    operation: error.operation(),
                    message: error.message().to_owned(),
                })?;
            crc.update(chunk);
            actual = actual.checked_add(length).ok_or(ExtractError::Integrity {
                entry: entry.id,
                failure: IntegrityFailure::SizeLimitExceeded {
                    expected: entry.uncompressed_size,
                    limit: entry.uncompressed_size,
                },
            })?;
            on_bytes(actual);
            Ok(())
        };
        stream_entry(input, entry, &control.token, &mut sink)
    };
    if let Err(failure) = stream_result {
        drop(writer);
        return Err(decode_failure(entry, failure));
    }
    if let Err(failure) = check_integrity(entry, actual, crc.finalize()) {
        drop(writer);
        return Err(ExtractError::Integrity {
            entry: entry.id,
            failure,
        });
    }
    if let Err(error) = writer.finish() {
        return Err(ExtractError::Output {
            entry: Some(entry.id),
            operation: error.operation(),
            message: error.message().to_owned(),
        });
    }
    Ok(CompletedFile {
        id: entry.id,
        path: entry.save_path.clone(),
        bytes: entry.uncompressed_size,
        crc32: entry.crc32,
    })
}

fn abort_with<W: Workspace, T>(
    control: &ExtractionControl,
    workspace: W,
    error: ExtractError,
) -> Result<T, ExtractError> {
    if matches!(error, ExtractError::Cancelled { .. }) {
        let _ = control.job.cancel();
    } else {
        let _ = control.job.fail();
    }
    workspace.abort();
    Err(error)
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
    }
}

fn stream_entry<F>(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    on_output: &mut F,
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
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
                stream_deflate(input, entry, cancel, on_output)?;
            }
            #[cfg(not(feature = "deflate"))]
            {
                return Err(DecodeFailure::Unsupported(8));
            }
        }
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
) -> Result<(), DecodeFailure>
where
    F: FnMut(&[u8]) -> Result<(), ExtractError>,
{
    use arcty_codecs::deflate::{DecodeStatus, DeflateDecoder};

    let mut decoder = DeflateDecoder::with_output_limit(entry.uncompressed_size);
    let mut input_buffer = [0u8; 16_384];
    let mut output_buffer = [0u8; 65_536];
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
            .decode(chunk, &mut output_buffer)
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
