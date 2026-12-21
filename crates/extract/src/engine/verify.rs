use super::*;
use arcty_codecs::crc32::Crc32;
use arcty_formats::ArchiveInput;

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
    let mut reuse = DecoderReuse::default();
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
            match stream_entry(input, entry, cancel, &mut sink, &mut reuse) {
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
                Err(DecodeFailure::Data(message)) => VerificationOutcome::Mismatch {
                    failure: IntegrityFailure::InvalidCompressedDataText(message),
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

/// Verify a plan using a bounded worker pool. Results retain plan order.
/// Each worker owns its decoder and buffers; no workspace is touched.
pub fn verify_parallel(
    input: &dyn ArchiveInput,
    plan: &ExtractionPlan,
    cancel: &CancelToken,
    jobs: usize,
) -> Result<VerificationReport, ExtractError> {
    let entries = plan.entries();
    let jobs = jobs.max(1).min(entries.len().max(1));
    if jobs == 1 {
        return verify(input, plan, cancel);
    }
    let results: Vec<std::sync::Mutex<Option<EntryVerification>>> = entries
        .iter()
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failure: std::sync::Mutex<Option<ExtractError>> = std::sync::Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                let mut reuse = DecoderReuse::default();
                loop {
                    if cancel.is_cancelled() {
                        let mut guard = failure.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(ExtractError::Cancelled { entry: None });
                        }
                        break;
                    }
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let Some(entry) = entries.get(index) else {
                        break;
                    };
                    match verify_entry(input, entry, cancel, &mut reuse) {
                        Ok(result) => {
                            *results[index].lock().unwrap() = Some(result);
                        }
                        Err(error) => {
                            let mut guard = failure.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(error);
                            }
                            break;
                        }
                    }
                }
            });
        }
    });
    if let Some(error) = failure.into_inner().unwrap() {
        return Err(error);
    }
    let mut output = Vec::with_capacity(entries.len());
    for slot in results {
        let Some(result) = slot.into_inner().unwrap() else {
            return Err(ExtractError::Cancelled { entry: None });
        };
        output.push(result);
    }
    Ok(VerificationReport { entries: output })
}

fn verify_entry(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    reuse: &mut DecoderReuse,
) -> Result<EntryVerification, ExtractError> {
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
            Ok(())
        };
        match stream_entry(input, entry, cancel, &mut sink, reuse) {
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
            Err(DecodeFailure::Data(message)) => VerificationOutcome::Mismatch {
                failure: IntegrityFailure::InvalidCompressedDataText(message),
            },
        }
    };
    Ok(EntryVerification {
        id: entry.id,
        path: entry.save_path.clone(),
        outcome,
    })
}
