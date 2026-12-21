mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use arcty_codecs::crc32::crc32;
use arcty_codecs::CodecError;
use arcty_extract::{
    extract_into, extract_into_with_progress, plan_extraction, verify, verify_parallel,
    verify_with_progress, CancelOutcome, CancelToken, CompletedExtraction, ExtractError,
    ExtractionControl, IntegrityFailure, MemoryWorkspace, OutputError, OutputFile, PlanOptions,
    ProgressEvent, SafeRelativePath, Selection, VerificationOutcome, Workspace,
};
use arcty_formats::{ArchiveIndex, ArchiveInput, BytesInput, EntryId, IndexLimits, InputError};
use common::{build_zip, Entry};

fn corpus_bytes() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus/archive-design-examples.zip");
    std::fs::read(path).expect("read corpus fixture")
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn sample_central_offset(bytes: &[u8]) -> usize {
    let eocd = bytes.len() - 22;
    read_u32(bytes, eocd + 16) as usize
}

fn sample_first_data_offset(bytes: &[u8]) -> usize {
    let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
    let extra_len = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
    30 + name_len + extra_len
}

fn sample_plan(
    bytes: Vec<u8>,
    selection: Selection,
) -> (BytesInput, arcty_extract::ExtractionPlan) {
    let input = BytesInput::new(bytes);
    let index = ArchiveIndex::parse_zip(&input, &IndexLimits::default()).unwrap();
    let plan = plan_extraction(&index, selection, &PlanOptions::default()).unwrap();
    (input, plan)
}

#[test]
fn verify_and_extract_emit_live_progress_events() {
    let bytes = build_zip(&[Entry::store(b"a.txt".to_vec(), b"hello".to_vec())]);
    let (input, plan) = sample_plan(bytes, Selection::All);
    let mut events = Vec::new();
    let report = verify_with_progress(&input, &plan, &CancelToken::new(), &mut |event| {
        events.push(event)
    })
    .unwrap();
    assert!(report.is_all_verified());
    assert!(matches!(
        events.first(),
        Some(ProgressEvent::EntryStarted {
            index: 0,
            total_entries: 1,
            uncompressed_size: 5,
            total_bytes: 5,
            ..
        })
    ));
    assert!(events.iter().any(|event| matches!(
        event,
        ProgressEvent::EntryProgress {
            bytes: 5,
            total_written: 5,
            ..
        }
    )));
    assert!(matches!(
        events.last(),
        Some(ProgressEvent::EntryFinished {
            index: 0,
            total_entries: 1,
            bytes: 5,
            total_written: 5,
            ..
        })
    ));

    let control = ExtractionControl::for_plan(&plan);
    let mut events = Vec::new();
    extract_into_with_progress(
        &input,
        &plan,
        MemoryWorkspace::new(),
        &control,
        &mut |event| events.push(event),
    )
    .unwrap();
    assert!(events
        .iter()
        .any(|event| matches!(event, ProgressEvent::EntryProgress { bytes: 5, .. })));
    assert!(matches!(
        events.last(),
        Some(ProgressEvent::EntryFinished { bytes: 5, .. })
    ));
}

#[test]
fn verify_corpus_all_and_selected_entries_without_writing_files() {
    let bytes = corpus_bytes();
    let (input, plan) = sample_plan(bytes.clone(), Selection::All);
    let report = verify(&input, &plan, &CancelToken::new()).unwrap();
    assert_eq!(report.entries.len(), 5);
    assert!(report.is_all_verified());
    assert_eq!(report.mismatches().count(), 0);
    for (item, planned) in report.entries.iter().zip(plan.entries()) {
        assert_eq!(item.id, planned.id);
        assert_eq!(item.path, planned.save_path);
        assert_eq!(
            item.outcome,
            VerificationOutcome::Verified {
                bytes: planned.uncompressed_size
            }
        );
    }
    assert_eq!(
        report
            .entries
            .iter()
            .map(|entry| entry.outcome.bytes())
            .sum::<u64>(),
        7961
    );

    let (input, selected) = sample_plan(bytes, Selection::single(EntryId(4)));
    let report = verify(&input, &selected, &CancelToken::new()).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].id, EntryId(4));
    assert_eq!(
        report.entries[0].outcome,
        VerificationOutcome::Verified { bytes: 113 }
    );
}

#[test]
fn extract_corpus_all_into_memory_workspace_commits_only_after_verification() {
    let (input, plan) = sample_plan(corpus_bytes(), Selection::All);
    let control = ExtractionControl::for_plan(&plan);
    let completed: CompletedExtraction<_> =
        extract_into(&input, &plan, MemoryWorkspace::new(), &control).unwrap();
    assert_eq!(completed.files.len(), 5);
    assert_eq!(completed.workspace.files.len(), 5);
    assert_eq!(control.job().written(), 7961);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Done);
    assert!(control.job().is_visible());

    let mut total = 0u64;
    for (file, planned) in completed.files.iter().zip(plan.entries()) {
        assert_eq!(file.id, planned.id);
        assert_eq!(file.path, planned.save_path);
        let data = completed
            .workspace
            .files
            .get(file.path.as_str())
            .expect("planned path exists in finished workspace");
        assert_eq!(data.len() as u64, planned.uncompressed_size);
        assert_eq!(file.bytes, planned.uncompressed_size);
        assert_eq!(crc32(data), planned.crc32);
        assert_eq!(file.crc32, planned.crc32);
        total += data.len() as u64;
    }
    assert_eq!(total, 7961);
    let readme = &completed.workspace.files["archive-design-examples/README.md"];
    assert!(readme.starts_with("# 解凍ライブラリ設計の検証例".as_bytes()));
    let nested = &completed.workspace.files["archive-design-examples/overlap.zip"];
    assert_eq!(nested.len(), 113);
    assert_eq!(crc32(nested), 0xB18E_E14F);
    assert!(nested.starts_with(b"PK\x03\x04"));
}

#[test]
fn extract_selected_overlap_entry_writes_only_that_entry() {
    let (input, plan) = sample_plan(corpus_bytes(), Selection::single(EntryId(4)));
    let control = ExtractionControl::for_plan(&plan);
    let completed: CompletedExtraction<_> =
        extract_into(&input, &plan, MemoryWorkspace::new(), &control).unwrap();
    assert_eq!(completed.files.len(), 1);
    assert_eq!(completed.workspace.files.len(), 1);
    let path = "archive-design-examples/overlap.zip";
    assert_eq!(completed.files[0].path.as_str(), path);
    let data = &completed.workspace.files[path];
    assert_eq!(data.len(), 113);
    assert_eq!(crc32(data), 0xB18E_E14F);
    assert_eq!(control.job().written(), 113);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Done);
}

#[test]
fn extract_store_and_deflate_entries_with_multiple_output_files() {
    let raw_deflate = [0x4B, 0x4C, 0x4A, 0x4E, 0x04, 0x23, 0x00];
    let entries = [
        Entry::store("a.txt", b"hello".to_vec()),
        Entry::store("dir/b.bin", vec![0, 1, 2, 3, 255]),
        Entry::store("deflated.txt", raw_deflate.to_vec())
            .deflated()
            .with_sizes(7, 9)
            .crc32_override(crc32(b"abcabcabc")),
    ];
    let bytes = build_zip(&entries);
    let (input, plan) = sample_plan(bytes, Selection::All);
    let control = ExtractionControl::for_plan(&plan);
    let completed: CompletedExtraction<_> =
        extract_into(&input, &plan, MemoryWorkspace::new(), &control).unwrap();
    assert_eq!(completed.workspace.files["a.txt"], b"hello");
    assert_eq!(completed.workspace.files["dir/b.bin"], [0, 1, 2, 3, 255]);
    assert_eq!(completed.workspace.files["deflated.txt"], b"abcabcabc");
    assert_eq!(control.job().written(), 19);
    assert!(control.job().is_visible());
    let report = verify(&input, &plan, &CancelToken::new()).unwrap();
    assert!(report.is_all_verified());
}

#[test]
fn verify_reports_checksum_mismatch_and_extract_aborts_without_result() {
    let mut bytes = corpus_bytes();
    let central = sample_central_offset(&bytes);
    write_u32(&mut bytes, 14, 0);
    write_u32(&mut bytes, central + 16, 0);
    let (input, plan) = sample_plan(bytes, Selection::All);
    let report = verify(&input, &plan, &CancelToken::new()).unwrap();
    assert!(!report.is_all_verified());
    assert_eq!(report.mismatches().count(), 1);
    assert_eq!(
        report.entries[0].outcome,
        VerificationOutcome::Mismatch {
            failure: IntegrityFailure::ChecksumMismatch {
                expected: 0,
                actual: 0x4E7A_3A31,
            }
        }
    );
    assert_eq!(
        report.entries[1].outcome,
        VerificationOutcome::Verified { bytes: 2111 }
    );

    let control = ExtractionControl::for_plan(&plan);
    let (workspace, aborts, _) = TrackingWorkspace::new(FailMode::None);
    let error = extract_into(&input, &plan, workspace, &control).unwrap_err();
    assert_eq!(
        error,
        ExtractError::Integrity {
            entry: EntryId(0),
            failure: IntegrityFailure::ChecksumMismatch {
                expected: 0,
                actual: 0x4E7A_3A31,
            }
        }
    );
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Failed);
    assert!(!control.job().is_visible());
}

#[test]
fn verify_reports_size_mismatch_and_extract_aborts_without_result() {
    let mut larger = corpus_bytes();
    let central = sample_central_offset(&larger);
    write_u32(&mut larger, 22, 1792);
    write_u32(&mut larger, central + 24, 1792);
    let (input, plan) = sample_plan(larger, Selection::All);
    let report = verify(&input, &plan, &CancelToken::new()).unwrap();
    assert_eq!(
        report.entries[0].outcome,
        VerificationOutcome::Mismatch {
            failure: IntegrityFailure::SizeMismatch {
                expected: 1792,
                actual: 1791,
            }
        }
    );
    let control = ExtractionControl::for_plan(&plan);
    let (workspace, aborts, _) = TrackingWorkspace::new(FailMode::None);
    assert!(matches!(
        extract_into(&input, &plan, workspace, &control).unwrap_err(),
        ExtractError::Integrity {
            entry: EntryId(0),
            failure: IntegrityFailure::SizeMismatch {
                expected: 1792,
                actual: 1791
            }
        }
    ));
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Failed);
    assert!(!control.job().is_visible());

    let mut smaller = corpus_bytes();
    let central = sample_central_offset(&smaller);
    write_u32(&mut smaller, 22, 1790);
    write_u32(&mut smaller, central + 24, 1790);
    let (input, plan) = sample_plan(smaller, Selection::single(EntryId(0)));
    let report = verify(&input, &plan, &CancelToken::new()).unwrap();
    assert_eq!(
        report.entries[0].outcome,
        VerificationOutcome::Mismatch {
            failure: IntegrityFailure::SizeLimitExceeded {
                expected: 1790,
                limit: 1790,
            }
        }
    );
}

#[test]
fn verify_reports_invalid_compressed_data_and_extract_aborts() {
    let mut bytes = corpus_bytes();
    let data_offset = sample_first_data_offset(&bytes);
    bytes[data_offset] = 0x07; // BFINAL=1, BTYPE=3 (reserved)
    let (input, plan) = sample_plan(bytes, Selection::single(EntryId(0)));
    let report = verify(&input, &plan, &CancelToken::new()).unwrap();
    assert_eq!(
        report.entries[0].outcome,
        VerificationOutcome::Mismatch {
            failure: IntegrityFailure::InvalidCompressedData(CodecError::InvalidBlockType(3))
        }
    );
    let control = ExtractionControl::for_plan(&plan);
    let (workspace, aborts, _) = TrackingWorkspace::new(FailMode::None);
    assert!(matches!(
        extract_into(&input, &plan, workspace, &control).unwrap_err(),
        ExtractError::Integrity {
            entry: EntryId(0),
            failure: IntegrityFailure::InvalidCompressedData(CodecError::InvalidBlockType(3))
        }
    ));
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Failed);
    assert!(!control.job().is_visible());
}

#[test]
fn verify_rejects_trailing_complete_bytes_after_the_deflate_stream() {
    let data = vec![0x8B, 0x88, 0x04, 0x43, 0x00, 0x00];
    let entry = Entry::store("trail.txt", data)
        .deflated()
        .with_sizes(6, 7)
        .crc32_override(0x74D7_A560);
    let (input, plan) = sample_plan(build_zip(&[entry]), Selection::All);
    let report = verify(&input, &plan, &CancelToken::new()).unwrap();
    assert_eq!(
        report.entries[0].outcome,
        VerificationOutcome::Mismatch {
            failure: IntegrityFailure::InvalidCompressedData(CodecError::TrailingData)
        }
    );
    let control = ExtractionControl::for_plan(&plan);
    let (workspace, aborts, _) = TrackingWorkspace::new(FailMode::None);
    assert!(matches!(
        extract_into(&input, &plan, workspace, &control).unwrap_err(),
        ExtractError::Integrity {
            entry: EntryId(0),
            failure: IntegrityFailure::InvalidCompressedData(CodecError::TrailingData)
        }
    ));
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
}

#[test]
fn empty_plan_finishes_workspace_and_commits_zero_output_job() {
    let (input, plan) = sample_plan(corpus_bytes(), Selection::ids([]));
    let control = ExtractionControl::for_plan(&plan);
    let completed: CompletedExtraction<_> =
        extract_into(&input, &plan, MemoryWorkspace::new(), &control).unwrap();
    assert!(completed.files.is_empty());
    assert!(completed.workspace.files.is_empty());
    assert_eq!(control.job().written(), 0);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Done);
    assert!(control.job().is_visible());
    let report = verify(&input, &plan, &CancelToken::new()).unwrap();
    assert!(report.entries.is_empty());
    assert!(report.is_all_verified());
}

#[test]
fn workspace_create_write_and_finish_failures_fail_job_and_clean_up() {
    let (input, plan) = sample_plan(corpus_bytes(), Selection::single(EntryId(4)));
    for mode in [FailMode::Create, FailMode::Write] {
        let control = ExtractionControl::for_plan(&plan);
        let (workspace, aborts, _) = TrackingWorkspace::new(mode);
        let error = extract_into(&input, &plan, workspace, &control).unwrap_err();
        assert!(
            matches!(error, ExtractError::Output { .. }),
            "{mode:?}: {error:?}"
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 1, "{mode:?}");
        assert_eq!(
            control.job().phase(),
            arcty_extract::JobPhase::Failed,
            "{mode:?}"
        );
        assert!(!control.job().is_visible());
    }
    let control = ExtractionControl::for_plan(&plan);
    let (workspace, aborts, cleans) = TrackingWorkspace::new(FailMode::Finish);
    let error = extract_into(&input, &plan, workspace, &control).unwrap_err();
    assert!(matches!(error, ExtractError::Output { .. }));
    assert_eq!(aborts.load(Ordering::SeqCst), 0);
    assert_eq!(cleans.load(Ordering::SeqCst), 1);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Failed);
    assert!(!control.job().is_visible());
}

#[test]
fn cancellation_before_start_and_during_write_aborts_without_publishing() {
    let (input, plan) = sample_plan(corpus_bytes(), Selection::single(EntryId(4)));
    let control = ExtractionControl::for_plan(&plan);
    assert_eq!(control.cancel(), Ok(CancelOutcome::Cancelled));
    let (workspace, aborts, _) = TrackingWorkspace::new(FailMode::None);
    let error = extract_into(&input, &plan, workspace, &control).unwrap_err();
    assert!(matches!(error, ExtractError::Cancelled { .. }));
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Cancelled);
    assert!(!control.job().is_visible());

    let control = ExtractionControl::for_plan(&plan);
    let (workspace, aborts, _) = TrackingWorkspace::new_cancel_on_write(control.clone());
    let error = extract_into(&input, &plan, workspace, &control).unwrap_err();
    assert!(matches!(error, ExtractError::Cancelled { .. }), "{error:?}");
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Cancelled);
    assert!(!control.job().is_visible());
    assert!(control.cancel_token().is_cancelled());
}

#[test]
fn cancel_after_commit_is_toolate_and_committed_workspace_remains_readable() {
    let (input, plan) = sample_plan(corpus_bytes(), Selection::single(EntryId(4)));
    let control = ExtractionControl::for_plan(&plan);
    let completed: CompletedExtraction<_> =
        extract_into(&input, &plan, MemoryWorkspace::new(), &control).unwrap();
    assert_eq!(control.cancel(), Ok(CancelOutcome::TooLate));
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Done);
    assert!(control.job().is_visible());
    assert_eq!(completed.workspace.files.len(), 1);
    assert_eq!(completed.files.len(), 1);
}

#[test]
fn read_failure_is_reported_and_extract_aborts_workspace() {
    let fail = Arc::new(AtomicBool::new(false));
    let input = ToggleInput {
        inner: BytesInput::new(corpus_bytes()),
        fail: Arc::clone(&fail),
    };
    let index = ArchiveIndex::parse_zip(&input, &IndexLimits::default()).unwrap();
    let plan = plan_extraction(
        &index,
        Selection::single(EntryId(4)),
        &PlanOptions::default(),
    )
    .unwrap();
    fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        verify(&input, &plan, &CancelToken::new()).unwrap_err(),
        ExtractError::Input {
            entry: Some(EntryId(4)),
            ..
        }
    ));
    let control = ExtractionControl::for_plan(&plan);
    let (workspace, aborts, _) = TrackingWorkspace::new(FailMode::None);
    assert!(matches!(
        extract_into(&input, &plan, workspace, &control).unwrap_err(),
        ExtractError::Input {
            entry: Some(EntryId(4)),
            ..
        }
    ));
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Failed);
    assert!(!control.job().is_visible());
}

#[test]
fn control_for_another_plan_is_rejected_and_workspace_is_aborted() {
    let (input, plan) = sample_plan(corpus_bytes(), Selection::single(EntryId(4)));
    let control = ExtractionControl::new(999, 999);
    let (workspace, aborts, _) = TrackingWorkspace::new(FailMode::None);
    let error = extract_into(&input, &plan, workspace, &control).unwrap_err();
    assert_eq!(
        error,
        ExtractError::ControlMismatch {
            expected: 999,
            actual: 113
        }
    );
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
    assert_eq!(control.job().phase(), arcty_extract::JobPhase::Writing);
    assert!(!control.job().is_visible());
}

#[test]
fn already_cancelled_token_stops_verification() {
    let (input, plan) = sample_plan(corpus_bytes(), Selection::single(EntryId(4)));
    let token = CancelToken::new();
    token.cancel();
    assert!(matches!(
        verify(&input, &plan, &token).unwrap_err(),
        ExtractError::Cancelled {
            entry: Some(EntryId(4))
        }
    ));
}

#[test]
fn cancellation_during_finalization_is_classified_as_cancelled_for_success_and_failure() {
    let (input, plan) = sample_plan(corpus_bytes(), Selection::single(EntryId(4)));
    for fail_finish in [false, true] {
        let control = ExtractionControl::for_plan(&plan);
        let workspace = FinalizeCancelWorkspace {
            control: control.clone(),
            fail_finish,
        };
        let error = extract_into(&input, &plan, workspace, &control).unwrap_err();
        assert!(
            matches!(error, ExtractError::Cancelled { .. }),
            "fail_finish={fail_finish}: {error:?}"
        );
        assert_eq!(control.job().phase(), arcty_extract::JobPhase::Cancelled);
        assert!(!control.job().is_visible());
        assert!(control.cancel_token().is_cancelled());
    }
}

struct FinalizeCancelWorkspace {
    control: ExtractionControl,
    fail_finish: bool,
}

impl Workspace for FinalizeCancelWorkspace {
    type Finished = ();

    fn create_file(
        &mut self,
        _path: &SafeRelativePath,
    ) -> Result<Box<dyn OutputFile + '_>, OutputError> {
        Ok(Box::new(NullOutputFile))
    }

    fn finish(self) -> Result<Self::Finished, OutputError> {
        let _ = self.control.cancel();
        if self.fail_finish {
            Err(OutputError::Io {
                operation: "finish",
                message: "simulated finish failure after cancellation".to_owned(),
            })
        } else {
            Ok(())
        }
    }

    fn abort(self) {}
}

struct NullOutputFile;

impl OutputFile for NullOutputFile {
    fn write_chunk(&mut self, _bytes: &[u8]) -> Result<(), OutputError> {
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<(), OutputError> {
        Ok(())
    }
}

struct ToggleInput {
    inner: BytesInput,
    fail: Arc<AtomicBool>,
}

impl ArchiveInput for ToggleInput {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), InputError> {
        if self.fail.load(Ordering::SeqCst) {
            Err(InputError {
                offset,
                message: "simulated device loss".to_owned(),
            })
        } else {
            self.inner.read_exact_at(offset, buf)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailMode {
    None,
    Create,
    Write,
    Finish,
}

struct TrackingWorkspace {
    mode: FailMode,
    cancel_on_write: Option<ExtractionControl>,
    aborts: Arc<AtomicUsize>,
    cleans: Arc<AtomicUsize>,
}

impl TrackingWorkspace {
    fn new(mode: FailMode) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let aborts = Arc::new(AtomicUsize::new(0));
        let cleans = Arc::new(AtomicUsize::new(0));
        (
            Self {
                mode,
                cancel_on_write: None,
                aborts: Arc::clone(&aborts),
                cleans: Arc::clone(&cleans),
            },
            aborts,
            cleans,
        )
    }

    fn new_cancel_on_write(
        control: ExtractionControl,
    ) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let aborts = Arc::new(AtomicUsize::new(0));
        let cleans = Arc::new(AtomicUsize::new(0));
        (
            Self {
                mode: FailMode::None,
                cancel_on_write: Some(control),
                aborts: Arc::clone(&aborts),
                cleans: Arc::clone(&cleans),
            },
            aborts,
            cleans,
        )
    }
}

impl Workspace for TrackingWorkspace {
    type Finished = ();

    fn create_file(
        &mut self,
        _path: &SafeRelativePath,
    ) -> Result<Box<dyn OutputFile + '_>, OutputError> {
        if self.mode == FailMode::Create {
            return Err(OutputError::Io {
                operation: "create",
                message: "simulated create failure".to_owned(),
            });
        }
        Ok(Box::new(TrackingFile {
            fail_write: self.mode == FailMode::Write,
            cancel_on_write: self.cancel_on_write.clone(),
        }))
    }

    fn finish(self) -> Result<Self::Finished, OutputError> {
        if self.mode == FailMode::Finish {
            self.cleans.fetch_add(1, Ordering::SeqCst);
            Err(OutputError::Io {
                operation: "finish",
                message: "simulated finish failure".to_owned(),
            })
        } else {
            Ok(())
        }
    }

    fn abort(self) {
        self.aborts.fetch_add(1, Ordering::SeqCst);
    }
}

struct TrackingFile {
    fail_write: bool,
    cancel_on_write: Option<ExtractionControl>,
}

impl OutputFile for TrackingFile {
    fn write_chunk(&mut self, _bytes: &[u8]) -> Result<(), OutputError> {
        if self.fail_write {
            return Err(OutputError::Io {
                operation: "write",
                message: "simulated write failure".to_owned(),
            });
        }
        if let Some(control) = &self.cancel_on_write {
            let _ = control.cancel();
        }
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<(), OutputError> {
        Ok(())
    }
}

#[test]
fn parallel_verify_and_buffered_extract_match_sequential_results() {
    let entries: Vec<Entry> = (0..8)
        .map(|index| Entry::store(format!("f{index}.txt"), format!("payload-{index}")))
        .collect();
    let bytes = build_zip(&entries);
    let (input, plan) = sample_plan(bytes, Selection::All);
    let sequential = verify(&input, &plan, &CancelToken::new()).unwrap();
    let parallel = verify_parallel(&input, &plan, &CancelToken::new(), 4).unwrap();
    assert_eq!(sequential, parallel);

    let control = ExtractionControl::for_plan(&plan);
    let mut events = Vec::new();
    let completed = arcty_extract::extract_into_with_progress_parallel(
        &input,
        &plan,
        MemoryWorkspace::new(),
        &control,
        &mut |event| events.push(event),
        4,
        1024,
    )
    .unwrap();
    for index in 0..8 {
        assert_eq!(
            completed.workspace.files[&format!("f{index}.txt")],
            format!("payload-{index}").as_bytes()
        );
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, ProgressEvent::EntryFinished { .. }))
            .count(),
        8
    );
    assert!(events
        .iter()
        .any(|event| matches!(event, ProgressEvent::EntryProgress { .. })));

    // Total output is larger than the per-batch buffer: entries are split into
    // bounded batches (and a single oversized entry falls back to streaming).
    let control = ExtractionControl::for_plan(&plan);
    let completed = arcty_extract::extract_into_with_progress_parallel(
        &input,
        &plan,
        MemoryWorkspace::new(),
        &control,
        &mut |_| {},
        4,
        16,
    )
    .unwrap();
    assert_eq!(completed.files.len(), 8);
}
