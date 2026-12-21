use super::*;
use crate::workspace::Workspace;
use arcty_formats::ArchiveInput;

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
    let mut reuse = DecoderReuse::default();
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
        match extract_one(
            &mut workspace,
            input,
            entry,
            control,
            &mut reuse,
            &mut on_bytes,
        ) {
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

/// Execute a plan with parallel decode for many small entries.
///
/// Decoding runs on `jobs` workers into bounded buffers, then files are written
/// sequentially through the normal transactional workspace. When the plan's
/// total output exceeds `max_buffered_bytes`, this falls back to the streaming
/// sequential path so large archives do not double their memory use.
pub fn extract_into_with_progress_parallel<W: Workspace>(
    input: &dyn ArchiveInput,
    plan: &ExtractionPlan,
    workspace: W,
    control: &ExtractionControl,
    progress: &mut dyn FnMut(ProgressEvent),
    jobs: usize,
    max_buffered_bytes: u64,
) -> Result<CompletedExtraction<W::Finished>, ExtractError> {
    let entries = plan.entries();
    let jobs = jobs.max(1).min(entries.len().max(1));
    if jobs <= 1 || entries.len() <= 1 {
        return extract_into_with_progress(input, plan, workspace, control, progress);
    }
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
    if control.job.expected() != plan.total_output() {
        let expected = control.job.expected();
        workspace.abort();
        return Err(ExtractError::ControlMismatch {
            expected,
            actual: plan.total_output(),
        });
    }
    let mut workspace = workspace;
    let mut files = Vec::with_capacity(entries.len());
    let total_entries = entries.len();
    let total_bytes = plan.total_output();
    let mut total_written = 0u64;
    let mut reuse = DecoderReuse::default();
    let mut batch_start = 0usize;
    while batch_start < entries.len() {
        if control.is_cancelled() {
            return abort_with(control, workspace, ExtractError::Cancelled { entry: None });
        }
        // A single entry larger than the parallel buffer is streamed directly
        // through the normal sequential path instead of being materialized.
        if entries[batch_start].uncompressed_size > max_buffered_bytes {
            let index = batch_start;
            let entry = &entries[index];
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
            match extract_one(
                &mut workspace,
                input,
                entry,
                control,
                &mut reuse,
                &mut on_bytes,
            ) {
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
            batch_start += 1;
            continue;
        }
        let mut batch_end = batch_start;
        let mut batch_bytes = 0u64;
        while batch_end < entries.len() {
            let size = entries[batch_end].uncompressed_size;
            if batch_end > batch_start && batch_bytes.saturating_add(size) > max_buffered_bytes {
                break;
            }
            batch_bytes = batch_bytes.saturating_add(size);
            batch_end += 1;
        }
        let batch = &entries[batch_start..batch_end];
        let batch_jobs = jobs.min(batch.len());
        let buffers: Vec<std::sync::Mutex<Option<Vec<u8>>>> =
            batch.iter().map(|_| std::sync::Mutex::new(None)).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let failure: std::sync::Mutex<Option<ExtractError>> = std::sync::Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..batch_jobs {
                scope.spawn(|| {
                    let mut reuse = DecoderReuse::default();
                    loop {
                        if control.is_cancelled() {
                            let mut guard = failure.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(ExtractError::Cancelled { entry: None });
                            }
                            break;
                        }
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let Some(entry) = batch.get(index) else {
                            break;
                        };
                        match decode_entry_to_vec(input, entry, &control.token, &mut reuse) {
                            Ok(data) => *buffers[index].lock().unwrap() = Some(data),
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
            return abort_with(control, workspace, error);
        }
        let mut decoded = Vec::with_capacity(buffers.len());
        for slot in buffers {
            let Some(data) = slot.into_inner().unwrap() else {
                return abort_with(control, workspace, ExtractError::Cancelled { entry: None });
            };
            decoded.push(data);
        }
        for (offset, entry) in batch.iter().enumerate() {
            let index = batch_start + offset;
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
            let write_result = (|| -> Result<(), ExtractError> {
                let mut writer = workspace.create_file(&entry.save_path).map_err(|error| {
                    ExtractError::Output {
                        entry: Some(entry.id),
                        operation: error.operation(),
                        message: error.message().to_owned(),
                    }
                })?;
                let mut entry_written = 0u64;
                for chunk in decoded[offset].chunks(65_536) {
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
                    entry_written += length;
                    total_written = total_written.saturating_add(length);
                    progress(ProgressEvent::EntryProgress {
                        entry: entry.id,
                        bytes: entry_written,
                        uncompressed_size: entry.uncompressed_size,
                        total_written,
                        total_bytes,
                    });
                }
                writer.finish().map_err(|error| ExtractError::Output {
                    entry: Some(entry.id),
                    operation: error.operation(),
                    message: error.message().to_owned(),
                })
            })();
            if let Err(error) = write_result {
                return abort_with(control, workspace, error);
            }
            progress(ProgressEvent::EntryFinished {
                entry: entry.id,
                index,
                total_entries,
                bytes: entry.uncompressed_size,
                total_written,
            });
            files.push(CompletedFile {
                id: entry.id,
                path: entry.save_path.clone(),
                bytes: entry.uncompressed_size,
                crc32: entry.crc32,
            });
        }
        batch_start = batch_end;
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

fn decode_entry_to_vec(
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    cancel: &CancelToken,
    reuse: &mut DecoderReuse,
) -> Result<Vec<u8>, ExtractError> {
    let mut data = Vec::new();
    let mut crc = Crc32::new();
    let mut actual = 0u64;
    let result = {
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
            data.try_reserve(chunk.len())
                .map_err(|_| ExtractError::Output {
                    entry: Some(entry.id),
                    operation: "reserve",
                    message: "could not reserve parallel decode buffer".to_owned(),
                })?;
            data.extend_from_slice(chunk);
            Ok(())
        };
        stream_entry(input, entry, cancel, &mut sink, reuse)
    };
    if let Err(failure) = result {
        return Err(decode_failure(entry, failure));
    }
    check_integrity(entry, actual, crc.finalize()).map_err(|failure| ExtractError::Integrity {
        entry: entry.id,
        failure,
    })?;
    Ok(data)
}

fn extract_one<W: Workspace>(
    workspace: &mut W,
    input: &dyn ArchiveInput,
    entry: &PlannedEntry,
    control: &ExtractionControl,
    reuse: &mut DecoderReuse,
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
        stream_entry(input, entry, &control.token, &mut sink, reuse)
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
