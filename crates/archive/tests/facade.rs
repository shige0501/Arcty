use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use arcty_archive::CompressionMethod;
#[cfg(feature = "deflate")]
use arcty_archive::EntryKind;
use arcty_archive::{
    Archive, ArchiveError, ArchiveFormat, CancelToken, EntryId, ErrorKind, ErrorStage,
    ExportStatus, ExtractionControl, FileInput, MemoryWorkspace, PathError, PlanErrorKind,
    PlanOptions, Selection, VerificationOutcome,
};
use arcty_codecs::crc32::crc32;
use arcty_formats::{ArchiveInput, FormatErrorKind};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "arcty-test-{label}-{}-{nanos}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/archive-design-examples.zip")
}

#[test]
#[cfg(feature = "deflate")]
fn probe_list_verify_extract_export_and_close_the_corpus_end_to_end() {
    let path = sample_path();
    let bytes = fs::read(&path).unwrap();
    let probe = Archive::probe_file(&path).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Zip);
    assert_eq!(probe.entry_count, 5);
    assert!(probe.warnings.is_empty());
    assert_eq!(Archive::probe_bytes(&bytes).unwrap(), probe);

    let archive = Archive::open_file(&path).unwrap();
    let first_page = archive.list(0, 2);
    assert_eq!(first_page.total, 5);
    assert_eq!(first_page.offset, 0);
    assert_eq!(first_page.entries.len(), 2);
    assert_eq!(first_page.next_offset, Some(2));
    let first = &first_page.entries[0];
    assert_eq!(first.id, EntryId(0));
    assert_eq!(first.name, "archive-design-examples/README.md");
    assert_eq!(first.method, CompressionMethod::Deflate);
    assert_eq!(first.kind, EntryKind::File);
    assert_eq!(first.compressed_size, Some(1138));
    assert_eq!(first.uncompressed_size, Some(1791));
    assert_eq!(first.crc32, Some(0x4E7A_3A31));
    assert!(!first.encrypted);
    let last_page = archive.list(4, 10);
    assert_eq!(last_page.entries.len(), 1);
    assert_eq!(last_page.next_offset, None);
    assert_eq!(last_page.entries[0].id, EntryId(4));
    assert!(archive.list(99, 10).entries.is_empty());

    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    assert_eq!(plan.entries().len(), 5);
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    assert_eq!(report.entries.len(), 5);

    let temp = TestDir::new("end-to-end");
    let work = temp.path().join("work");
    let destination = temp.path().join("exported");
    let result = archive.extract(&plan, &work).unwrap();
    assert_eq!(result.files().len(), 5);
    let workspace_root = result.workspace().path().to_path_buf();
    assert!(workspace_root.starts_with(&work));
    assert!(workspace_root.is_dir());
    assert_eq!(
        fs::read(workspace_root.join("archive-design-examples/overlap.zip"))
            .unwrap()
            .len(),
        113
    );
    assert!(
        fs::read_to_string(workspace_root.join("archive-design-examples/README.md"))
            .unwrap()
            .starts_with("# 解凍ライブラリ設計の検証例")
    );

    let export = result.export_to(&destination);
    assert!(export.is_complete());
    assert_eq!(export.saved_count(), 5);
    assert!(matches!(export.items[0].status, ExportStatus::Saved));
    assert_eq!(
        fs::read(destination.join("archive-design-examples/overlap.zip")).unwrap(),
        fs::read(workspace_root.join("archive-design-examples/overlap.zip")).unwrap()
    );
    // Exporting again is idempotent for this completed result and does not
    // re-extract or overwrite files.
    let again = result.export_to(&destination);
    assert!(again.is_complete());
    assert_eq!(again.saved_count(), 5);

    drop(result);
    assert!(
        !workspace_root.exists(),
        "closing the result must release its private workspace"
    );
    assert!(destination
        .join("archive-design-examples/README.md")
        .is_file());
}

#[test]
fn export_refuses_to_overwrite_and_retries_only_unsaved_items_without_reextracting() {
    let bytes = build_store_zip(&[("a.txt", b"alpha", None), ("dir/b.txt", b"beta", None)]);
    let archive = Archive::open_bytes(bytes).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let temp = TestDir::new("export-retry");
    let work = temp.path().join("work");
    let destination = temp.path().join("dest");
    fs::create_dir_all(destination.join("a.txt")).unwrap();
    fs::write(destination.join("a.txt").join("keep"), b"keep").unwrap();
    let result = archive.extract(&plan, &work).unwrap();
    let workspace_root = result.workspace().path().to_path_buf();

    let first = result.export_to(&destination);
    assert!(!first.is_complete());
    assert_eq!(first.saved_count(), 1);
    assert!(matches!(
        first.items[0].status,
        ExportStatus::NotSaved { .. }
    ));
    assert!(matches!(first.items[1].status, ExportStatus::Saved));
    assert_eq!(fs::read(destination.join("a.txt/keep")).unwrap(), b"keep");
    assert_eq!(fs::read(destination.join("dir/b.txt")).unwrap(), b"beta");
    let source_before = fs::read(workspace_root.join("a.txt")).unwrap();
    assert_eq!(source_before, b"alpha");

    fs::remove_dir_all(destination.join("a.txt")).unwrap();
    let second = result.export_to(&destination);
    assert!(second.is_complete());
    assert_eq!(second.saved_count(), 2);
    assert_eq!(fs::read(destination.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(destination.join("dir/b.txt")).unwrap(), b"beta");
    assert_eq!(fs::read(workspace_root.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(workspace_root, result.workspace().path());
}

#[test]
fn export_to_an_unusable_destination_reports_every_item_as_not_saved() {
    let bytes = build_store_zip(&[("a.txt", b"alpha", None)]);
    let archive = Archive::open_bytes(bytes).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let temp = TestDir::new("bad-dest");
    let result = archive.extract(&plan, temp.path().join("work")).unwrap();
    let destination = temp.path().join("not-a-directory");
    fs::write(&destination, b"file").unwrap();
    let report = result.export_to(&destination);
    assert!(!report.is_complete());
    assert_eq!(report.saved_count(), 0);
    assert!(matches!(
        report.items[0].status,
        ExportStatus::NotSaved { .. }
    ));
    assert_eq!(fs::read(&destination).unwrap(), b"file");
}

#[test]
fn export_cache_rechecks_targets_and_normalizes_destination_aliases() {
    let bytes = build_store_zip(&[("a.txt", b"alpha", None)]);
    let archive = Archive::open_bytes(bytes).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let temp = TestDir::new("export-cache");
    let result = archive.extract(&plan, temp.path().join("work")).unwrap();
    let destination = temp.path().join("dest");
    assert!(result.export_to(&destination).is_complete());
    let target = destination.join("a.txt");
    assert_eq!(fs::read(&target).unwrap(), b"alpha");

    // An equivalent relative spelling resolves to the same cached destination.
    let alias = destination.join(".");
    let aliased = result.export_to(&alias);
    assert!(aliased.is_complete());
    assert!(matches!(aliased.items[0].status, ExportStatus::Saved));

    // A deleted export is not reported as saved; retry copies it again.
    fs::remove_file(&target).unwrap();
    let retried = result.export_to(&destination);
    assert!(retried.is_complete());
    assert_eq!(fs::read(&target).unwrap(), b"alpha");

    // Replacing the exported file with different content invalidates the cache.
    fs::write(&target, b"omega!").unwrap();
    let changed = result.export_to(&destination);
    assert!(matches!(
        changed.items[0].status,
        ExportStatus::NotSaved { .. }
    ));
    assert_eq!(fs::read(&target).unwrap(), b"omega!");
}

#[cfg(unix)]
#[test]
fn export_rejects_symlinked_destination_root_and_internal_parents() {
    use std::os::unix::fs::symlink;

    let bytes = build_store_zip(&[
        ("a.txt", b"alpha", None),
        ("sub/escaped.txt", b"payload", None),
    ]);
    let archive = Archive::open_bytes(bytes).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let temp = TestDir::new("export-symlink");
    let result = archive.extract(&plan, temp.path().join("work")).unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let destination = temp.path().join("dest");
    fs::create_dir_all(&destination).unwrap();
    symlink(&outside, destination.join("sub")).unwrap();
    let report = result.export_to(&destination);
    assert!(!report.is_complete());
    assert!(matches!(report.items[0].status, ExportStatus::Saved));
    assert!(matches!(
        report.items[1].status,
        ExportStatus::NotSaved { .. }
    ));
    assert!(!outside.join("escaped.txt").exists());

    let linked_root = temp.path().join("linked-root");
    symlink(&outside, &linked_root).unwrap();
    let report = result.export_to(&linked_root);
    assert_eq!(report.saved_count(), 0);
    assert!(report
        .items
        .iter()
        .all(|item| matches!(item.status, ExportStatus::NotSaved { .. })));
    assert!(!outside.join("a.txt").exists());
    assert!(!outside.join("sub/escaped.txt").exists());
}

#[test]
fn export_with_cancelled_token_writes_nothing_and_can_be_retried_with_a_fresh_token() {
    let bytes = build_store_zip(&[("a.txt", b"alpha", None), ("dir/b.txt", b"beta", None)]);
    let archive = Archive::open_bytes(bytes).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let temp = TestDir::new("export-cancel");
    let result = archive.extract(&plan, temp.path().join("work")).unwrap();
    let destination = temp.path().join("dest");
    let cancelled = CancelToken::new();
    cancelled.cancel();
    let report = result.export_to_with_cancel(&destination, &cancelled);
    assert!(!report.is_complete());
    assert_eq!(report.saved_count(), 0);
    assert_eq!(report.cancelled_count(), 2);
    assert!(report
        .items
        .iter()
        .all(|item| matches!(item.status, ExportStatus::Cancelled)));
    assert!(!destination.join("a.txt").exists());
    assert!(!destination.join("dir/b.txt").exists());

    let retry = result.export_to(&destination);
    assert!(retry.is_complete());
    assert_eq!(retry.saved_count(), 2);
    assert_eq!(fs::read(destination.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(destination.join("dir/b.txt")).unwrap(), b"beta");
}

#[test]
fn facade_reports_plan_verify_and_extract_errors_with_stage_and_entry() {
    let unsafe_zip = build_store_zip(&[("../evil.txt", b"x", None)]);
    let archive = Archive::open_bytes(unsafe_zip).unwrap();
    let error = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap_err();
    assert_eq!(error.stage, ErrorStage::Plan);
    assert_eq!(error.entry, Some(EntryId(0)));
    assert!(matches!(
        error.kind,
        ErrorKind::Plan(PlanErrorKind::UnsafePath(PathError::ParentReference))
    ));

    let corrupted = build_store_zip(&[("a.txt", b"hello", Some(0))]);
    let archive = Archive::open_bytes(corrupted).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(!report.is_all_verified());
    assert_eq!(report.mismatches().count(), 1);
    let temp = TestDir::new("extract-error");
    let base = temp.path().join("work");
    let error = archive.extract(&plan, &base).unwrap_err();
    assert_eq!(error.stage, ErrorStage::Extract);
    assert_eq!(error.entry, Some(EntryId(0)));
    assert!(matches!(error.kind, ErrorKind::Extract(_)));
    assert!(
        fs::read_dir(&base).unwrap().next().is_none(),
        "aborted workspace must be removed"
    );
    assert!(!base.join("a.txt").exists());
}

#[test]
fn invalid_archives_report_probe_or_open_stage() {
    let error = Archive::probe_bytes(b"not an archive").unwrap_err();
    assert_eq!(error.stage, ErrorStage::Probe);
    assert!(matches!(
        error.kind,
        ErrorKind::Format(FormatErrorKind::InvalidHeader(_))
    ));
    let error = Archive::open_bytes(b"not an archive").unwrap_err();
    assert_eq!(error.stage, ErrorStage::Open);
    let error = Archive::open_file("/definitely/not/a/real/arcty/archive.zip").unwrap_err();
    assert_eq!(error.stage, ErrorStage::Open);
    assert!(matches!(error.kind, ErrorKind::Io(_)));
}

#[test]
#[cfg(feature = "deflate")]
fn archive_control_can_cancel_and_memory_workspace_is_supported_through_the_facade() {
    let archive = Archive::open_file(sample_path()).unwrap();
    let plan = archive
        .plan(Selection::single(EntryId(4)), &PlanOptions::default())
        .unwrap();
    let temp = TestDir::new("facade-cancel");
    let base = temp.path().join("work");
    let control = ExtractionControl::for_plan(&plan);
    control.cancel().unwrap();
    let error = archive
        .extract_with_control(&plan, &base, &control)
        .unwrap_err();
    assert_eq!(error.stage, ErrorStage::Extract);
    assert!(matches!(error.kind, ErrorKind::Extract(_)));
    assert!(fs::read_dir(&base).unwrap().next().is_none());

    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.files.len(), 1);
    assert_eq!(completed.workspace.files.len(), 1);
    assert_eq!(
        completed.workspace.files["archive-design-examples/overlap.zip"].len(),
        113
    );
    assert!(control.job().is_visible());
}

#[test]
fn classifies_and_extracts_jar_and_apk_zip_containers() {
    let jar = build_store_zip(&[
        (
            "META-INF/MANIFEST.MF",
            b"Manifest-Version: 1.0\r\n\r\n",
            None,
        ),
        ("com/example/App.class", b"CAFEBABE", None),
    ]);
    let probe = Archive::probe_bytes(&jar).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Jar);
    let archive = Archive::open_bytes(jar).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::Jar);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    assert!(archive.verify(&plan).unwrap().is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.files.len(), 2);
    assert_eq!(
        completed.workspace.files["com/example/App.class"],
        b"CAFEBABE"
    );
    assert_eq!(
        completed.workspace.files["META-INF/MANIFEST.MF"],
        b"Manifest-Version: 1.0\r\n\r\n"
    );

    // APK v2 signing blocks live between the last local record and the central
    // directory. The ZIP index validates that the central directory starts at
    // its declared offset, so a non-overlapping signing block is accepted.
    let apk = build_store_zip_with_gap(
        &[
            ("AndroidManifest.xml", b"binary-android-manifest", None),
            ("classes.dex", b"dex\n035\0", None),
            ("resources.arsc", b"arsc-table", None),
            (
                "META-INF/MANIFEST.MF",
                b"Manifest-Version: 1.0\r\n\r\n",
                None,
            ),
            ("lib/arm64-v8a/libdemo.so", b"\x7fELFdemo", None),
        ],
        b"APK Sig Block 42 simulated signing block",
    );
    assert_eq!(
        Archive::probe_bytes(&apk).unwrap().format,
        ArchiveFormat::Apk
    );
    let archive = Archive::open_bytes(apk).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::Apk);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.files.len(), 5);
    assert_eq!(
        completed.workspace.files["AndroidManifest.xml"],
        b"binary-android-manifest"
    );
    assert_eq!(
        completed.workspace.files["lib/arm64-v8a/libdemo.so"],
        b"\x7fELFdemo"
    );
}

#[test]
fn file_input_is_read_only_range_addressed_and_reports_short_reads() {
    let temp = TestDir::new("file-input");
    let path = temp.path().join("bytes.bin");
    fs::write(&path, b"0123456789").unwrap();
    let input = FileInput::open(&path).unwrap();
    assert_eq!(input.len(), 10);
    let mut buf = [0u8; 4];
    input.read_exact_at(3, &mut buf).unwrap();
    assert_eq!(&buf, b"3456");
    let mut too_big = [0u8; 4];
    assert!(input.read_exact_at(8, &mut too_big).is_err());
}

#[test]
fn supports_tar_archives_and_distinguishes_missing_per_entry_integrity() {
    let tar = build_tar(&[("dir/a.txt", b"alpha"), ("b.txt", b"beta")]);
    let probe = Archive::probe_bytes(&tar).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Tar);
    assert_eq!(probe.entry_count, 2);
    let archive = Archive::open_bytes(tar).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::Tar);
    let page = archive.list(0, 10);
    assert_eq!(page.entries.len(), 2);
    assert_eq!(page.entries[0].name, "dir/a.txt");
    assert_eq!(page.entries[1].name, "b.txt");
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(!report.is_all_verified());
    assert_eq_no_integrity(&report.entries);
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["dir/a.txt"], b"alpha");
    assert_eq!(completed.workspace.files["b.txt"], b"beta");
    assert!(control.job().is_visible());
}

fn assert_eq_no_integrity(entries: &[arcty_archive::EntryVerification]) {
    assert!(!entries.is_empty());
    assert!(entries
        .iter()
        .all(|entry| entry.outcome == VerificationOutcome::NoIntegrityInformation));
}

/// Old GNU sparse header with four inline extents, followed by a normal TAR
/// member so the lazy and expanded ranges share one input adapter.
fn build_old_gnu_sparse_tar(real_size: u64, extents: &[(u64, u64)], stored: &[u8]) -> Vec<u8> {
    let mut tar = Vec::new();
    let mut header = [0u8; 512];
    header[..10].copy_from_slice(b"sparse.bin");
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", stored.len()).as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[156] = b'S';
    header[257..265].copy_from_slice(b"ustar  \0");
    for (index, &(offset, length)) in extents.iter().take(4).enumerate() {
        let base = 386 + index * 24;
        header[base..base + 12].copy_from_slice(format!("{offset:011o}\0").as_bytes());
        header[base + 12..base + 24].copy_from_slice(format!("{length:011o}\0").as_bytes());
    }
    header[483..495].copy_from_slice(format!("{real_size:011o}\0").as_bytes());
    header[148..156].fill(b' ');
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    tar.extend_from_slice(&header);
    tar.extend_from_slice(stored);
    let padding = (512 - stored.len() % 512) % 512;
    tar.extend(std::iter::repeat_n(0u8, padding));
    let mut tail = build_tar(&[("tail.txt", b"tail")]);
    tail.truncate(tail.len() - 1024);
    tar.extend_from_slice(&tail);
    tar.extend(std::iter::repeat_n(0u8, 1024));
    tar
}

#[test]
fn tar_gnu_sparse_members_are_listed_expanded_verified_and_extracted() {
    let real_size = 5000u64;
    let extents = [(0u64, 3u64), (100, 2), (4096, 4)];
    let chunks: [&[u8]; 3] = [b"abc", b"de", b"WXYZ"];
    let stored = chunks.concat();
    let tar = build_old_gnu_sparse_tar(real_size, &extents, &stored);
    let mut expected = vec![0u8; real_size as usize];
    for (&(offset, _), chunk) in extents.iter().zip(chunks.iter()) {
        let start = offset as usize;
        expected[start..start + chunk.len()].copy_from_slice(chunk);
    }

    let probe = Archive::probe_bytes(&tar).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Tar);
    assert_eq!(probe.entry_count, 2);
    let archive = Archive::open_bytes(tar.clone()).unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries[0].name, "sparse.bin");
    assert_eq!(page.entries[0].kind, arcty_archive::EntryKind::File);
    assert_eq!(page.entries[0].compressed_size, Some(stored.len() as u64));
    assert_eq!(page.entries[0].uncompressed_size, Some(real_size));
    assert_eq!(page.entries[1].name, "tail.txt");

    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(!report.is_all_verified());
    assert_eq_no_integrity(&report.entries);
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["sparse.bin"], expected);
    assert_eq!(completed.workspace.files["tail.txt"], b"tail");

    // File-backed input exercises the original-range / appended-range split.
    let temp = TestDir::new("tar-sparse");
    let path = temp.path().join("sparse.tar");
    fs::write(&path, &tar).unwrap();
    let file_archive = Archive::open_file(&path).unwrap();
    let plan = file_archive
        .plan(Selection::single(EntryId(0)), &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = file_archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["sparse.bin"], expected);

    // Sparse content is exposed through a zero-copy virtual overlay, so even
    // a logical size far above the normalized-bytes budget opens and extracts.
    let limits = arcty_formats::IndexLimits {
        max_normalized_bytes: 100,
        ..arcty_formats::IndexLimits::default()
    };
    let archive = Archive::open_bytes_with_index_limits(tar, &limits).unwrap();
    let plan = archive
        .plan(Selection::single(EntryId(0)), &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["sparse.bin"], expected);
}

#[cfg(feature = "deflate")]
#[test]
fn tar_gz_sparse_member_expands_through_the_spool_path() {
    let extents = [(10u64, 4u64), (200, 3)];
    let stored = b"AAAABBB";
    let tar = build_old_gnu_sparse_tar(300, &extents, stored);
    let gz = build_gzip(&tar, Some("sparse.tar"));
    let archive = Archive::open_bytes(gz).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::TarGzip);
    let plan = archive
        .plan(Selection::single(EntryId(0)), &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    let mut expected = vec![0u8; 300];
    expected[10..14].copy_from_slice(b"AAAA");
    expected[200..203].copy_from_slice(b"BBB");
    assert_eq!(completed.workspace.files["sparse.bin"], expected);
}

#[cfg(feature = "deflate")]
#[test]
fn supports_single_gzip_with_header_name_and_path_derived_name() {
    let gz = build_gzip(b"hello gzip\n", Some("hello.txt"));
    let probe = Archive::probe_bytes(&gz).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Gzip);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(gz).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::Gzip);
    assert_eq!(archive.list(0, 10).entries[0].name, "hello.txt");
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    assert_eq!(
        report.entries[0].outcome,
        VerificationOutcome::Verified { bytes: 11 }
    );
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["hello.txt"], b"hello gzip\n");

    let temp = TestDir::new("gzip-name");
    let path = temp.path().join("notes.txt.gz");
    fs::write(&path, build_gzip(b"payload", None)).unwrap();
    let archive = Archive::open_file(&path).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::Gzip);
    assert_eq!(archive.list(0, 10).entries[0].name, "notes.txt");
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["notes.txt"], b"payload");
}

#[cfg(feature = "deflate")]
#[test]
fn supports_tar_gz_as_a_composite_archive() {
    let tar = build_tar(&[("dir/a.txt", b"alpha"), ("b.txt", b"beta")]);
    let gz = build_gzip(&tar, None);
    let probe = Archive::probe_bytes(&gz).unwrap();
    assert_eq!(probe.format, ArchiveFormat::TarGzip);
    assert_eq!(probe.entry_count, 2);
    let archive = Archive::open_bytes(gz).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::TarGzip);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert_eq_no_integrity(&report.entries);
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["dir/a.txt"], b"alpha");
    assert_eq!(completed.workspace.files["b.txt"], b"beta");
    assert!(control.job().is_visible());
}

#[cfg(feature = "deflate")]
#[test]
fn corrupt_gzip_crc_is_rejected_before_an_archive_is_opened() {
    let mut gz = build_gzip(b"payload", Some("a.txt"));
    let trailer_crc = gz.len() - 8;
    gz[trailer_crc] ^= 0xff;
    let error = Archive::open_bytes(gz).unwrap_err();
    assert_eq!(error.stage, ErrorStage::Open);
    assert!(matches!(
        error.kind,
        ErrorKind::Format(FormatErrorKind::InvalidData(_))
    ));
}

fn rar_fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus/rar")
        .join(name);
    fs::read(path).expect("read RAR fixture")
}

#[test]
fn supports_rar5_store_listing_verification_and_extraction() {
    let bytes = rar_fixture("rar5_store.rar");
    let probe = Archive::probe_bytes(&bytes).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Rar);
    assert_eq!(probe.entry_count, 5);
    let archive = Archive::open_bytes(bytes).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::Rar);
    let names: Vec<String> = archive
        .list(0, 10)
        .entries
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(
        names,
        [
            "hello.txt",
            "dir/nested.bin",
            "empty.txt",
            "unicode/日本語.txt",
            "empty-dir"
        ]
    );
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    assert_eq!(plan.entries().len(), 4);
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["hello.txt"], b"hello rar5\n");
    assert_eq!(
        completed.workspace.files["unicode/日本語.txt"],
        "日本語の内容\n".as_bytes()
    );
    assert!(completed.workspace.files["empty.txt"].is_empty());
    assert_eq!(completed.workspace.files["dir/nested.bin"].len(), 266);
}

#[test]
fn rar5_and_rar4_compressed_entries_extract_and_encrypted_cases_fail_explicitly() {
    let repeat = b"arcty rar5 compression fixture line\n".repeat(200);
    for method in 1..=5 {
        let archive =
            Archive::open_bytes(rar_fixture(&format!("rar5_method{method}.rar"))).unwrap();
        assert_eq!(archive.list(0, 10).entries[0].name, "repeat.txt");
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        let report = archive.verify(&plan).unwrap();
        assert!(report.is_all_verified(), "method {method}");
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(
            completed.workspace.files["repeat.txt"], repeat,
            "method {method}"
        );
    }

    let mixed = Archive::open_bytes(rar_fixture("rar5_mixed.rar")).unwrap();
    let plan = mixed.plan(Selection::All, &PlanOptions::default()).unwrap();
    let report = mixed.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = mixed
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["repeat.txt"], repeat);
    assert_eq!(completed.workspace.files["random.bin"].len(), 2048);

    let solid = Archive::open_bytes(rar_fixture("rar5_solid.rar")).unwrap();
    let plan = solid.plan(Selection::All, &PlanOptions::default()).unwrap();
    let report = solid.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = solid
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    let solid_a = b"solid stream shared prefix alpha beta gamma\n".repeat(150);
    let mut solid_b = solid_a.clone();
    solid_b.extend_from_slice(b"second file suffix\n");
    assert_eq!(completed.workspace.files["solid_a.txt"], solid_a);
    assert_eq!(completed.workspace.files["solid_b.txt"], solid_b);

    let rar4_compressed = Archive::open_bytes(rar_fixture("rar4_method3.rar")).unwrap();
    let plan = rar4_compressed
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = rar4_compressed.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = rar4_compressed
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["repeat.txt"], repeat);

    let encrypted = rar_fixture("rar5_encrypted_entry.rar");
    let archive = Archive::open_bytes(encrypted).unwrap();
    let error = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap_err();
    assert!(matches!(
        error.kind,
        ErrorKind::Plan(PlanErrorKind::Encrypted)
    ));

    let rar4 = rar_fixture("rar4_store.rar");
    let probe = Archive::probe_bytes(&rar4).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Rar);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(rar4).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["hello.txt"], b"hello rar5\n");
    let mut sfx = b"MZ".to_vec();
    sfx.extend(std::iter::repeat_n(0u8, 510));
    sfx.extend_from_slice(&rar_fixture("rar4_store.rar"));
    let probe = Archive::probe_bytes(&sfx).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Rar);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(sfx).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["hello.txt"], b"hello rar5\n");

    let mut corrupt_data = rar_fixture("rar4_store.rar");
    corrupt_data[63] ^= 0x01;
    let archive = Archive::open_bytes(corrupt_data).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(!report.is_all_verified());

    let mut corrupt_header = rar_fixture("rar4_store.rar");
    corrupt_header[0] ^= 0x01;
    assert!(Archive::open_bytes(corrupt_header).is_err());
}

fn sevenz_fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus/sevenz")
        .join(name);
    fs::read(path).expect("read 7z fixture")
}

#[test]
fn supports_7z_copy_lzma2_and_solid_archives() {
    for fixture in ["copy_unencoded.7z", "lzma2_encoded.7z", "lzma2_solid.7z"] {
        let bytes = sevenz_fixture(fixture);
        let probe = Archive::probe_bytes(&bytes).unwrap();
        assert_eq!(probe.format, ArchiveFormat::SevenZ, "{fixture}");
        assert_eq!(probe.entry_count, 9, "{fixture}");
        let archive = Archive::open_bytes(bytes).unwrap();
        assert_eq!(archive.format(), ArchiveFormat::SevenZ);
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        assert_eq!(plan.entries().len(), 7, "{fixture}");
        let report = archive.verify(&plan).unwrap();
        let verified = report
            .entries
            .iter()
            .filter(|entry| entry.outcome.is_verified())
            .count();
        assert_eq!(verified, 6, "{fixture}: only empty.txt lacks a CRC");
        let empty = report
            .entries
            .iter()
            .find(|entry| entry.path.as_str() == "empty.txt")
            .unwrap();
        assert_eq!(empty.outcome, VerificationOutcome::NoIntegrityInformation);
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(
            completed.workspace.files["alpha.txt"],
            b"hello, 7z! Copy method stores these bytes verbatim.\n"
        );
        assert_eq!(completed.workspace.files["beta.txt"].len(), 123);
        assert_eq!(completed.workspace.files["gamma.bin"].len(), 7493);
        assert!(completed.workspace.files["empty.txt"].is_empty());
        assert_eq!(
            completed.workspace.files["日本語ファイル.txt"],
            "日本語のファイル名と内容。\n".as_bytes()
        );
        assert_eq!(
            completed.workspace.files["dir/nested.txt"],
            b"nested file\n"
        );
        assert_eq!(
            completed.workspace.files["dir/subdir/deep.txt"],
            b"deep file\n"
        );
        assert!(control.job().is_visible());
    }
}

#[test]
fn supports_7z_large_lzma2_and_lzma_variants() {
    let bytes = sevenz_fixture("lzma2_large.7z");
    let archive = Archive::open_bytes(bytes).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    let data = &completed.workspace.files["large_repeat.bin"];
    assert_eq!(data.len(), 4_526_500);
    assert!(data.ends_with(b"chunk-marker-01099-"));

    for fixture in ["lzma_unencoded.7z", "lzma_encoded.7z", "lzma_solid.7z"] {
        let archive = Archive::open_bytes(sevenz_fixture(fixture)).unwrap();
        let plan = archive
            .plan(Selection::single(EntryId(3)), &PlanOptions::default())
            .unwrap();
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(
            completed.workspace.files["alpha.txt"],
            b"hello, 7z! Copy method stores these bytes verbatim.\n",
            "{fixture}"
        );
    }
}

#[test]
fn unsupported_7z_filters_encryption_and_split_volumes_fail_explicitly() {
    let bcj = sevenz_fixture("bcj.7z");
    let archive = Archive::open_bytes(bcj).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["alpha.txt"],
        b"hello, 7z! Copy method stores these bytes verbatim.\n"
    );
    assert_eq!(
        completed.workspace.files["beta.txt"],
        b"The quick brown fox jumps over the lazy dog.\nThe quick brown fox jumps over the lazy dog.\n0123456789 0123456789 0123456789\n"
    );
    assert_eq!(completed.workspace.files["gamma.bin"].len(), 7493);

    for fixture in [
        "encrypted_data.7z",
        "encrypted_header.7z",
        "split_first_volume.7z.001",
    ] {
        let error = Archive::open_bytes(sevenz_fixture(fixture)).unwrap_err();
        assert_eq!(error.stage, ErrorStage::Open, "{fixture}");
        let expected_encrypted = fixture.starts_with("encrypted_");
        if expected_encrypted {
            assert!(
                matches!(error.kind, ErrorKind::Format(FormatErrorKind::Encrypted)),
                "{fixture}: {error:?}"
            );
        } else {
            assert!(
                matches!(
                    error.kind,
                    ErrorKind::Format(FormatErrorKind::MissingVolume)
                ),
                "{fixture}: {error:?}"
            );
        }
    }
}

fn lha_fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/formats/tests/fixtures/lha")
        .join(name);
    fs::read(path).expect("read LHA fixture")
}

/// Minimal level-0 LHA member with an explicit method ID.
fn lha_level0_member(method: &[u8; 5], name: &[u8], data: &[u8]) -> Vec<u8> {
    lha_level0_member_compressed(method, name, data, data)
}

fn lha_level0_member_compressed(
    method: &[u8; 5],
    name: &[u8],
    uncompressed: &[u8],
    compressed: &[u8],
) -> Vec<u8> {
    let total = 24 + name.len();
    assert!(total - 2 <= 255);
    let mut bytes = vec![0u8; total];
    bytes[0] = (total - 2) as u8;
    bytes[2..7].copy_from_slice(method);
    bytes[7..11].copy_from_slice(&(compressed.len() as u32).to_le_bytes());
    bytes[11..15].copy_from_slice(&(uncompressed.len() as u32).to_le_bytes());
    bytes[19] = 0x20;
    bytes[21] = name.len() as u8;
    bytes[22..22 + name.len()].copy_from_slice(name);
    let crc = arcty_codecs::crc16::crc16(uncompressed);
    bytes[22 + name.len()..24 + name.len()].copy_from_slice(&crc.to_le_bytes());
    bytes[1] = bytes[2..]
        .iter()
        .fold(0u8, |sum, &byte| sum.wrapping_add(byte));
    bytes.extend_from_slice(compressed);
    bytes
}

#[test]
fn supports_lha_levels_0_to_2_and_lh0_lh1_lh5_lh6_lh7() {
    for (fixture, expected_entries) in [
        ("level0_lh0.lzh", 3),
        ("level0_lh5.lzh", 4),
        ("level1_lh5.lzh", 4),
        ("level2_lh5.lzh", 4),
        ("level2_lh6.lzh", 4),
        ("level2_lh7.lzh", 4),
        ("level2_lh1.lzh", 3),
    ] {
        let bytes = lha_fixture(fixture);
        let probe = Archive::probe_bytes(&bytes).unwrap();
        assert_eq!(probe.format, ArchiveFormat::Lha, "{fixture}");
        assert_eq!(probe.entry_count, expected_entries, "{fixture}");
        let archive = Archive::open_bytes(bytes).unwrap();
        assert_eq!(archive.format(), ArchiveFormat::Lha);
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        assert_eq!(plan.entries().len(), expected_entries, "{fixture}");
        let report = archive.verify(&plan).unwrap();
        assert!(report.is_all_verified(), "{fixture}: {report:?}");
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(
            completed.workspace.files["hello.txt"],
            b"Hello, LHA world!\n"
        );
        assert_eq!(completed.workspace.files["repeat.txt"].len(), 3364);
        if expected_entries == 4 {
            assert_eq!(completed.workspace.files["sub/random.bin"].len(), 1500);
        }
        assert!(completed.workspace.files["empty.txt"].is_empty());
        assert!(control.job().is_visible());
    }

    let dict = Archive::open_bytes(lha_fixture("level2_dict_lh5.lzh")).unwrap();
    let plan = dict.plan(Selection::All, &PlanOptions::default()).unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = dict
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["dict.bin"].len(), 10239);
}

#[test]
fn lha_links_directories_and_unsupported_methods_are_explicit() {
    let archive = Archive::open_bytes(lha_fixture("level2_meta.lzh")).unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries.len(), 5);
    assert!(page
        .entries
        .iter()
        .any(|entry| entry.name.starts_with("emptydir")));
    assert!(page
        .entries
        .iter()
        .any(|entry| entry.name.starts_with("link.txt|")));
    let hello = page
        .entries
        .iter()
        .find(|entry| entry.name == "hello.txt")
        .unwrap();
    let plan = archive
        .plan(Selection::single(hello.id), &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["hello.txt"],
        b"Hello, LHA world!\n"
    );
    let all_error = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap_err();
    assert!(matches!(
        all_error.kind,
        ErrorKind::Plan(PlanErrorKind::UnsupportedEntryKind(_))
    ));

    let mut synthetic = lha_level0_member(b"-lh3-", b"mystery.txt", b"opaque");
    synthetic.extend_from_slice(&lha_level0_member(b"-lh0-", b"empty.txt", b""));
    synthetic.push(0);
    let unsupported = Archive::open_bytes(synthetic).unwrap();
    let page = unsupported.list(0, 10);
    assert_eq!(page.entries.len(), 2);
    assert_eq!(page.entries[0].name, "mystery.txt");
    let error = unsupported
        .plan(Selection::All, &PlanOptions::default())
        .unwrap_err();
    assert!(matches!(
        error.kind,
        ErrorKind::Plan(PlanErrorKind::UnsupportedMethodName(_))
    ));
    let stored = page
        .entries
        .iter()
        .find(|entry| entry.name == "empty.txt")
        .unwrap();
    let plan = unsupported
        .plan(Selection::single(stored.id), &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = unsupported
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert!(completed.workspace.files["empty.txt"].is_empty());
}

fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, data) in entries {
        let is_dir = name.ends_with('/');
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(format!("{:07o}\0", 0o644).as_bytes());
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = if is_dir { b'5' } else { b'0' };
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        tar.extend_from_slice(&header);
        if !is_dir {
            tar.extend_from_slice(data);
            let padding = (512 - data.len() % 512) % 512;
            tar.extend(std::iter::repeat_n(0u8, padding));
        }
    }
    tar.extend(std::iter::repeat_n(0u8, 1024));
    tar
}

#[cfg(feature = "deflate")]
fn build_gzip(data: &[u8], name: Option<&str>) -> Vec<u8> {
    let mut gz = vec![
        0x1f,
        0x8b,
        8,
        if name.is_some() { 8 } else { 0 },
        0,
        0,
        0,
        0,
        0,
        0xff,
    ];
    if let Some(name) = name {
        gz.extend_from_slice(name.as_bytes());
        gz.push(0);
    }
    gz.push(0x01); // final stored DEFLATE block
    let len = u16::try_from(data.len()).expect("test gzip payload fits a stored block");
    gz.extend_from_slice(&len.to_le_bytes());
    gz.extend_from_slice(&(!len).to_le_bytes());
    gz.extend_from_slice(data);
    gz.extend_from_slice(&crc32(data).to_le_bytes());
    gz.extend_from_slice(&(data.len() as u32).to_le_bytes());
    gz
}

fn build_store_zip(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
    build_store_zip_with_gap(entries, &[])
}

/// Single-entry ZIP with an explicit method and pre-compressed payload.
fn build_single_method_zip(name: &[u8], method: u16, data: &[u8], compressed: &[u8]) -> Vec<u8> {
    let crc = crc32(data);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    bytes.extend_from_slice(&20u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&method.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&crc.to_le_bytes());
    bytes.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(compressed);
    let cd_offset = bytes.len() as u32;
    let mut central = Vec::new();
    central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
    central.extend_from_slice(&20u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&method.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&crc.to_le_bytes());
    central.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    central.extend_from_slice(&(data.len() as u32).to_le_bytes());
    central.extend_from_slice(&(name.len() as u16).to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&(0o100_644u32 << 16).to_le_bytes());
    central.extend_from_slice(&0u32.to_le_bytes());
    central.extend_from_slice(name);
    let cd_size = central.len() as u32;
    bytes.extend_from_slice(&central);
    bytes.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&cd_size.to_le_bytes());
    bytes.extend_from_slice(&cd_offset.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

#[cfg(feature = "deflate")]
#[test]
fn zip_method9_deflate64_is_listed_verified_and_extracted() {
    // Fixed-Huffman Deflate64: literal 'A', length code 285 with extra 96
    // (length 99) at distance 1, then end-of-block. Output is 100 'A' bytes.
    let data = vec![b'A'; 100];
    let compressed = [115u8, 28, 5, 3, 0, 0];
    let bytes = build_single_method_zip(b"a100.txt", 9, &data, &compressed);
    let probe = Archive::probe_bytes(&bytes).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Zip);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(bytes).unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries[0].name, "a100.txt");
    assert_eq!(page.entries[0].method, CompressionMethod::Deflate64);
    assert_eq!(page.entries[0].kind, arcty_archive::EntryKind::File);
    assert_eq!(
        page.entries[0].compressed_size,
        Some(compressed.len() as u64)
    );
    assert_eq!(page.entries[0].uncompressed_size, Some(data.len() as u64));
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    assert_eq!(
        report.entries[0].outcome,
        VerificationOutcome::Verified { bytes: 100 }
    );
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["a100.txt"], data);

    // A corrupted compressed payload fails integrity verification instead of
    // producing the declared bytes.
    let mut corrupted = build_single_method_zip(b"a100.txt", 9, &data, &compressed);
    let payload_start = 30 + b"a100.txt".len();
    corrupted[payload_start] ^= 0x01;
    let archive = Archive::open_bytes(corrupted).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(!report.is_all_verified());
}

#[cfg(not(feature = "deflate"))]
#[test]
fn store_only_build_rejects_deflate64_entries_explicitly() {
    let bytes = build_single_method_zip(b"a100.txt", 9, &[b'A'; 100], &[115, 28, 5, 3, 0, 0]);
    let archive = Archive::open_bytes(bytes).unwrap();
    assert_eq!(
        archive.list(0, 10).entries[0].method,
        CompressionMethod::Deflate64
    );
    let error = archive
        .plan(Selection::single(EntryId(0)), &PlanOptions::default())
        .unwrap_err();
    assert!(matches!(
        error.kind,
        ErrorKind::Plan(PlanErrorKind::UnsupportedMethod(9))
    ));
}

fn build_store_zip_with_gap(entries: &[(&str, &[u8], Option<u32>)], gap: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut central = Vec::new();
    for (name, data, crc_override) in entries {
        let name = name.as_bytes();
        let crc = crc_override.unwrap_or_else(|| crc32(data));
        let local_offset = bytes.len() as u32;
        bytes.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        bytes.extend_from_slice(&20u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&(0o100_644u32 << 16).to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    bytes.extend_from_slice(gap);
    let cd_offset = bytes.len() as u32;
    let cd_size = central.len() as u32;
    bytes.extend_from_slice(&central);
    bytes.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&cd_size.to_le_bytes());
    bytes.extend_from_slice(&cd_offset.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

#[cfg(not(feature = "deflate"))]
#[test]
fn store_only_build_identifies_deflate_entries_as_unsupported() {
    let archive = Archive::open_file(sample_path()).unwrap();
    let error = archive
        .plan(Selection::single(EntryId(0)), &PlanOptions::default())
        .unwrap_err();
    assert_eq!(error.stage, ErrorStage::Plan);
    assert!(matches!(
        error.kind,
        ErrorKind::Plan(PlanErrorKind::UnsupportedMethod(8))
    ));
}

#[allow(dead_code)]
fn _assert_error_is_send_sync(_: ArchiveError) {}

#[test]
fn extracts_selected_entry_from_zip64_archive_end_to_end() {
    let bytes = build_zip64_single_entry(b"big.txt", b"hello zip64\n");
    let probe = Archive::probe_bytes(&bytes).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Zip);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(bytes).unwrap();
    let plan = archive
        .plan(Selection::single(EntryId(0)), &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["big.txt"], b"hello zip64\n");
}

fn build_zip64_single_entry(name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let crc = crc32(data);
    let len = data.len() as u64;
    bytes.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    bytes.extend_from_slice(&45u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&crc.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&20u16.to_le_bytes());
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&16u16.to_le_bytes());
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(data);
    let cd_offset = bytes.len() as u64;
    let mut central = Vec::new();
    central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    central.extend_from_slice(&((3u16 << 8) | 45).to_le_bytes());
    central.extend_from_slice(&45u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&crc.to_le_bytes());
    central.extend_from_slice(&u32::MAX.to_le_bytes());
    central.extend_from_slice(&u32::MAX.to_le_bytes());
    central.extend_from_slice(&(name.len() as u16).to_le_bytes());
    central.extend_from_slice(&28u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&(0o100_644u32 << 16).to_le_bytes());
    central.extend_from_slice(&u32::MAX.to_le_bytes());
    central.extend_from_slice(name);
    central.extend_from_slice(&1u16.to_le_bytes());
    central.extend_from_slice(&24u16.to_le_bytes());
    central.extend_from_slice(&len.to_le_bytes());
    central.extend_from_slice(&len.to_le_bytes());
    central.extend_from_slice(&0u64.to_le_bytes());
    let cd_size = central.len() as u64;
    bytes.extend_from_slice(&central);
    let zip64_eocd_offset = bytes.len() as u64;
    bytes.extend_from_slice(&0x0606_4B50u32.to_le_bytes());
    bytes.extend_from_slice(&44u64.to_le_bytes());
    bytes.extend_from_slice(&((3u16 << 8) | 45).to_le_bytes());
    bytes.extend_from_slice(&45u16.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&cd_size.to_le_bytes());
    bytes.extend_from_slice(&cd_offset.to_le_bytes());
    bytes.extend_from_slice(&0x0706_4B50u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&zip64_eocd_offset.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

#[test]
fn supports_ar_deb_and_static_library_ar_containers() {
    let mut ar = b"!<arch>\n".to_vec();
    for (name, data) in [
        ("hello.txt", b"hello ar".as_slice()),
        ("second.bin", b"two".as_slice()),
    ] {
        ar.extend_from_slice(&ar_test_header(name, data.len()));
        ar.extend_from_slice(data);
        if data.len() % 2 == 1 {
            ar.push(b'\n');
        }
    }
    let probe = Archive::probe_bytes(&ar).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Ar);
    assert_eq!(probe.entry_count, 2);
    let archive = Archive::open_bytes(ar).unwrap();
    let plan = archive
        .plan(Selection::single(EntryId(0)), &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert_eq!(
        report.entries[0].outcome,
        VerificationOutcome::NoIntegrityInformation
    );
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["hello.txt"], b"hello ar");

    let mut deb = b"!<arch>\n".to_vec();
    for (name, data) in [
        ("debian-binary", b"2.0\n".as_slice()),
        ("control.tar.gz", b"control".as_slice()),
        ("data.tar.gz", b"payload".as_slice()),
    ] {
        deb.extend_from_slice(&ar_test_header(name, data.len()));
        deb.extend_from_slice(data);
        if data.len() % 2 == 1 {
            deb.push(b'\n');
        }
    }
    let probe = Archive::probe_bytes(&deb).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Deb);
    assert_eq!(probe.entry_count, 3);
    let archive = Archive::open_bytes(deb).unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries[2].name, "data.tar.gz");
}

fn ar_test_header(name: &str, len: usize) -> Vec<u8> {
    let mut out = vec![b' '; 60];
    let name_bytes = format!("{name}/").into_bytes();
    out[..name_bytes.len()].copy_from_slice(&name_bytes);
    out[16..28].copy_from_slice(format!("{:<12}", 1).as_bytes());
    out[28..34].copy_from_slice(format!("{:<6}", 0).as_bytes());
    out[34..40].copy_from_slice(format!("{:<6}", 0).as_bytes());
    out[40..48].copy_from_slice(format!("{:<8o}", 0o100_644).as_bytes());
    out[48..58].copy_from_slice(format!("{:<10}", len).as_bytes());
    out[58..60].copy_from_slice(b"`\n");
    out
}

#[test]
fn supports_cpio_newc_and_crc_verification() {
    for (magic, crc) in [("070701", false), ("070702", true)] {
        let bytes = build_cpio_fixture(magic, crc);
        let probe = Archive::probe_bytes(&bytes).unwrap();
        assert_eq!(probe.format, ArchiveFormat::Cpio);
        assert_eq!(probe.entry_count, 2);
        let archive = Archive::open_bytes(bytes).unwrap();
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        let report = archive.verify(&plan).unwrap();
        // Direct CPIO indexing keeps payloads lazy. The crc variant validates
        // its byte-sum during parsing; per-entry verification has no CRC-32.
        assert!(report
            .entries
            .iter()
            .all(|entry| entry.outcome == VerificationOutcome::NoIntegrityInformation));
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(completed.workspace.files["hello.txt"], b"hello cpio");
        assert!(!completed.workspace.files.contains_key("dir/"));
    }
}

fn build_cpio_fixture(magic: &str, crc: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, mode, data) in [
        ("hello.txt", 0o100_644u32, b"hello cpio".as_slice()),
        ("dir/", 0o040_755, b"".as_slice()),
    ] {
        let name_bytes = name.as_bytes();
        let check = if crc {
            data.iter().map(|&byte| u32::from(byte)).sum::<u32>()
        } else {
            0
        };
        let mut header = String::from(magic);
        for value in [
            1u32,
            mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            (name_bytes.len() + 1) as u32,
            check,
        ] {
            header.push_str(&format!("{value:08x}"));
        }
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(name_bytes);
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    let trailer = "TRAILER!!!";
    let mut header = String::from(magic);
    for value in [
        0u32,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        (trailer.len() + 1) as u32,
        0,
    ] {
        header.push_str(&format!("{value:08x}"));
    }
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(trailer.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn lz4_stored_frame(data: &[u8]) -> Vec<u8> {
    let mut out = 0x184D_2204u32.to_le_bytes().to_vec();
    let mut header = vec![0x40 | 0x20 | 0x04, 0x40];
    let checksum = (arcty_codecs::lz4::xxhash32(&header, 0) >> 8) as u8;
    header.push(checksum);
    out.extend_from_slice(&header);
    if !data.is_empty() {
        out.extend_from_slice(&((data.len() as u32) | 0x8000_0000).to_le_bytes());
        out.extend_from_slice(data);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&arcty_codecs::lz4::xxhash32(data, 0).to_le_bytes());
    out
}

#[test]
fn supports_lz4_single_file_and_tar_lz4_through_file_api() {
    let temp = TestDir::new("lz4");
    let single = temp.path().join("notes.txt.lz4");
    fs::write(&single, lz4_stored_frame(b"hello lz4\n")).unwrap();
    let probe = Archive::probe_file(&single).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Lz4);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_file(&single).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    assert!(archive.verify(&plan).unwrap().is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["notes.txt"], b"hello lz4\n");

    let tar = build_tar(&[("dir/a.txt", b"alpha"), ("b.txt", b"beta")]);
    let composite = temp.path().join("sample.tar.lz4");
    fs::write(&composite, lz4_stored_frame(&tar)).unwrap();
    let probe = Archive::probe_file(&composite).unwrap();
    assert_eq!(probe.format, ArchiveFormat::TarLz4);
    assert_eq!(probe.entry_count, 2);
    let archive = Archive::open_file(&composite).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["dir/a.txt"], b"alpha");
    assert_eq!(completed.workspace.files["b.txt"], b"beta");
}

#[cfg(feature = "deflate")]
#[test]
fn single_gzip_streams_to_spool_beyond_normalized_memory_limit() {
    let payload = vec![b'z'; 4096];
    let bytes = build_gzip(&payload, Some("big.bin"));
    let limits = arcty_formats::IndexLimits {
        max_normalized_bytes: 128,
        ..arcty_formats::IndexLimits::default()
    };
    let archive = Archive::open_bytes_with_index_limits(bytes, &limits).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::Gzip);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["big.bin"], payload);
}

#[test]
fn single_lz4_streams_to_spool_beyond_normalized_memory_limit() {
    let payload = vec![b'q'; 4096];
    let bytes = lz4_stored_frame(&payload);
    let limits = arcty_formats::IndexLimits {
        max_normalized_bytes: 128,
        ..arcty_formats::IndexLimits::default()
    };
    let archive = Archive::open_bytes_with_index_limits(bytes, &limits).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::Lz4);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["data"], payload);
}

#[cfg(feature = "deflate")]
#[test]
fn tar_gz_and_tar_lz4_stream_their_tar_index_beyond_normalized_limit() {
    let payload = vec![b't'; 4096];
    let tar = build_tar(&[("streamed.bin", payload.as_slice())]);
    let limits = arcty_formats::IndexLimits {
        max_normalized_bytes: 128,
        ..arcty_formats::IndexLimits::default()
    };
    for (bytes, format) in [
        (build_gzip(&tar, None), ArchiveFormat::TarGzip),
        (lz4_stored_frame(&tar), ArchiveFormat::TarLz4),
    ] {
        let archive = Archive::open_bytes_with_index_limits(bytes, &limits).unwrap();
        assert_eq!(archive.format(), format);
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(completed.workspace.files["streamed.bin"], payload);
    }
}

#[test]
fn lha_spool_allows_total_payload_beyond_normalized_limit() {
    let limits = arcty_formats::IndexLimits {
        max_normalized_bytes: 4000,
        ..arcty_formats::IndexLimits::default()
    };
    let archive =
        Archive::open_bytes_with_index_limits(lha_fixture("level2_lh5.lzh"), &limits).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::Lha);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    assert_eq!(plan.entries().len(), 4);
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["repeat.txt"].len(), 3364);
    assert_eq!(completed.workspace.files["sub/random.bin"].len(), 1500);
}

fn decode_hex(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect()
}

#[test]
fn supports_xz_single_file_and_tar_xz_through_spool() {
    let single = decode_hex("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 00 21 01 16 00 00 00 74 2f e5 a3 e0 00 59 00 0f 5d 00 34 19 49 ee 8d e9 17 d0 b2 60 8a 37 42 00 00 00 00 42 78 49 05 f5 7d 19 e7 00 01 2b 5a a8 f0 48 dd 1f b6 f3 7d 01 00 00 00 00 04 59 5a");
    let probe = Archive::probe_bytes(&single).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Xz);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(single).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["data"], b"hello xz\n".repeat(10));

    let tar_xz = decode_hex("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 00 21 01 16 00 00 00 74 2f e5 a3 e0 27 ff 00 66 5d 00 30 8b 8a 87 c4 0e f2 97 a4 f8 75 3d c5 a9 ed d9 97 a9 98 26 47 44 ee e0 c4 3b bf 76 a9 59 e6 8a 40 c3 cc 8b d6 5a 88 08 1c 2d 74 eb 54 93 51 59 18 4c 97 3c d2 5e 5a 67 7d 58 9c d9 11 51 4f ab c4 2a a6 fe ec 49 a1 46 71 d7 3e 51 26 29 dc c4 1e 6f e7 97 88 6c 3b c6 22 c4 ea b4 72 b2 aa c9 f1 a0 6d 10 06 00 00 00 00 70 da 39 f6 cf ca 55 53 00 01 82 01 80 50 00 00 35 d0 a8 2c b1 c4 67 fb 02 00 00 00 00 04 59 5a");
    let probe = Archive::probe_bytes(&tar_xz).unwrap();
    assert_eq!(probe.format, ArchiveFormat::TarXz);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(tar_xz).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["a.txt"], b"hello xz tar\n");
}

#[test]
fn supports_bzip2_single_file_and_tar_bz2_through_spool() {
    let single = decode_hex("42 5a 68 39 31 41 59 26 53 59 0d ae 3e 14 00 00 1d d9 80 00 10 40 00 10 00 12 44 80 10 20 00 20 a5 50 69 e5 08 32 62 3b 4c 4d 4f 53 13 89 89 a4 d4 fc 5d c9 14 e1 42 40 36 b8 f8 50");
    let probe = Archive::probe_bytes(&single).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Bz2);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(single).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["data"], b"hello bz2\n".repeat(10));

    let tar_bz2 = decode_hex("42 5a 68 39 31 41 59 26 53 59 97 2d 93 35 00 00 70 fb 80 ca 90 04 00 40 01 75 80 00 08 72 44 9e 50 08 08 20 00 54 34 a7 a9 a1 ea 60 83 21 a6 9e 50 49 24 32 34 69 a0 0d 01 f7 51 1c 84 10 ad 08 44 a8 d0 27 1b 5e 81 0c 0f 71 4c b7 9b c5 63 08 a1 90 3d 96 a9 39 55 13 13 1c 8a 46 cd ed c5 c2 b3 22 b4 7c 99 11 01 f8 bb 92 29 c2 84 84 b9 6c 99 a8");
    let probe = Archive::probe_bytes(&tar_bz2).unwrap();
    assert_eq!(probe.format, ArchiveFormat::TarBz2);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(tar_bz2).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["b.txt"], b"hello bz2 tar\n");
}

#[test]
fn supports_legacy_lzma_file_through_spool() {
    let temp = TestDir::new("lzma");
    let path = temp.path().join("hello.txt.lzma");
    fs::write(&path, decode_hex("5d 00 00 80 00 ff ff ff ff ff ff ff ff 00 34 19 49 ee 8d e9 14 8a 6a a5 d6 b6 a5 f3 27 58 28 b8 bb c7 75 2a 68 2e 63 ff ff ef 39 80 00")).unwrap();
    let probe = Archive::probe_file(&path).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Lzma);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_file(&path).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["hello.txt"],
        b"hello lzma world\n".repeat(20)
    );
}

#[cfg(feature = "deflate")]
#[test]
fn detects_and_extracts_gzip_compressed_cpio_initramfs() {
    let cpio = build_cpio_fixture("070701", false);
    let bytes = build_gzip_compat(&cpio);
    let probe = Archive::probe_bytes(&bytes).unwrap();
    assert_eq!(probe.format, ArchiveFormat::GzipCpio);
    assert_eq!(probe.entry_count, 2);
    let archive = Archive::open_bytes(bytes).unwrap();
    assert_eq!(archive.format(), ArchiveFormat::GzipCpio);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["hello.txt"], b"hello cpio");
}

#[cfg(feature = "deflate")]
fn build_gzip_compat(data: &[u8]) -> Vec<u8> {
    // GZIP stored-block wrapper matching the test helper in this file.
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    gz.push(0x01);
    let len = data.len() as u16;
    gz.extend_from_slice(&len.to_le_bytes());
    gz.extend_from_slice(&(!len).to_le_bytes());
    gz.extend_from_slice(data);
    gz.extend_from_slice(&crc32(data).to_le_bytes());
    gz.extend_from_slice(&(data.len() as u32).to_le_bytes());
    gz
}

#[test]
fn detects_cpio_inside_xz_bzip2_lz4_and_lzma() {
    let xz = decode_hex("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 00 21 01 16 00 00 00 74 2f e5 a3 e0 00 f7 00 3e 5d 00 18 0d dd 04 63 9c 72 1b 76 a1 c0 28 f1 75 2e ab ee c0 18 46 76 fc b3 87 37 6c ec 2c 61 8d e9 95 06 41 d8 c5 a1 b4 0f 96 3b 54 97 81 6b 35 87 19 76 e4 87 ae 3d 12 f2 fb a0 55 7a 55 44 00 00 00 00 e7 a8 3e dd d9 07 35 93 00 01 5a f8 01 00 00 00 b5 83 b8 ae b1 c4 67 fb 02 00 00 00 00 04 59 5a");
    let bz2 = decode_hex("42 5a 68 39 31 41 59 26 53 59 69 ee cb cc 00 00 20 ff 80 4c 18 08 08 28 01 6c c0 22 24 14 00 32 64 84 40 20 00 54 44 99 32 33 41 34 c4 6d 00 34 d2 8f 50 34 d0 3d 46 86 8d 16 90 2b c2 84 0f 0a 30 92 d0 a2 04 cd 27 35 72 e5 86 e0 91 11 95 43 55 db 87 61 e0 03 a7 97 e4 56 a9 47 dc 72 27 c6 43 5a ce c5 dc 91 4e 14 24 1a 7b b2 f3 00");
    for (bytes, format) in [(xz, ArchiveFormat::XzCpio), (bz2, ArchiveFormat::Bz2Cpio)] {
        let probe = Archive::probe_bytes(&bytes).unwrap();
        assert_eq!(probe.format, format);
        assert_eq!(probe.entry_count, 1);
        let archive = Archive::open_bytes(bytes).unwrap();
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(completed.workspace.files["hello.txt"], b"hi\n");
    }
    let lz4 = lz4_stored_frame(&build_cpio_fixture("070701", false));
    let probe = Archive::probe_bytes(&lz4).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Lz4Cpio);
    assert_eq!(probe.entry_count, 2);
    let archive = Archive::open_bytes(lz4).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["hello.txt"], b"hello cpio");

    let temp = TestDir::new("lzma-cpio");
    let path = temp.path().join("initramfs.cpio.lzma");
    fs::write(&path, decode_hex("5d 00 00 80 00 ff ff ff ff ff ff ff ff 00 18 0d dd 04 63 9c 72 1b 76 a1 c0 28 f1 75 2e ab ee c0 18 46 76 fc b3 87 37 6c ec 2c 61 8d e9 95 06 41 d8 c5 a1 b4 0f 96 3b 54 97 81 6b 35 87 19 76 e4 87 ae 3d 12 f2 fb a0 55 88 d8 ba 18 ff f9 07 20 00")).unwrap();
    let probe = Archive::probe_file(&path).unwrap();
    assert_eq!(probe.format, ArchiveFormat::LzmaCpio);
    assert_eq!(probe.entry_count, 1);
}

#[test]
fn supports_binary_cpio_through_facade() {
    fn entry(name: &str, mode: u16, data: &[u8]) -> Vec<u8> {
        let mut words = vec![
            0o70707u16,
            0,
            1,
            mode,
            0,
            0,
            1,
            0,
            0,
            0,
            (name.len() + 1) as u16,
            0,
            data.len() as u16,
        ];
        let mut out = Vec::new();
        for word in words.drain(..) {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        if out.len() % 2 == 1 {
            out.push(0);
        }
        out.extend_from_slice(data);
        if out.len() % 2 == 1 {
            out.push(0);
        }
        out
    }
    let mut bytes = entry("a.txt", 0o100644, b"bin cpio\n");
    bytes.extend_from_slice(&entry("TRAILER!!!", 0, b""));
    let probe = Archive::probe_bytes(&bytes).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Cpio);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(bytes).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["a.txt"], b"bin cpio\n");
}

#[test]
fn supports_zip_bzip2_and_lzma_methods() {
    let bz = decode_hex("50 4b 03 04 2e 00 00 00 0c 00 f1 7e 95 5d f6 4f 19 0d 4f 00 00 00 e0 01 00 00 05 00 00 00 61 2e 74 78 74 42 5a 68 39 31 41 59 26 53 59 89 26 df b4 00 00 63 d1 80 00 10 40 00 2e 64 d8 90 20 00 70 53 00 00 14 aa 8c 8c 7a a6 6a 6e 4c 27 44 c2 61 3a 26 c4 dc 98 4e 09 84 d1 3f 13 b2 72 4e 44 d1 30 9a 27 64 d1 57 f1 77 24 53 85 09 08 92 6d fb 40 50 4b 01 02 2e 03 2e 00 00 00 0c 00 f1 7e 95 5d f6 4f 19 0d 4f 00 00 00 e0 01 00 00 05 00 00 00 00 00 00 00 00 00 00 00 80 01 00 00 00 00 61 2e 74 78 74 50 4b 05 06 00 00 00 00 01 00 01 00 33 00 00 00 72 00 00 00 00 00");
    let lz = decode_hex("50 4b 03 04 3f 00 02 00 0e 00 f1 7e 95 5d f6 4f 19 0d 30 00 00 00 e0 01 00 00 05 00 00 00 61 2e 74 78 74 09 04 05 00 5d 00 00 80 00 00 34 19 49 ee 8d e9 18 59 cc 25 09 e3 ec 77 9e 01 f6 1d ef e1 10 b9 04 9f 54 70 da ca 5a 1e 47 2b ff ff e2 7d 00 00 50 4b 01 02 3f 03 3f 00 02 00 0e 00 f1 7e 95 5d f6 4f 19 0d 30 00 00 00 e0 01 00 00 05 00 00 00 00 00 00 00 00 00 00 00 80 01 00 00 00 00 61 2e 74 78 74 50 4b 05 06 00 00 00 00 01 00 01 00 33 00 00 00 53 00 00 00 00 00");
    let expected = b"hello zip special world\n".repeat(20);
    for (bytes, method) in [
        (bz, arcty_archive::CompressionMethod::Bzip2),
        (lz, arcty_archive::CompressionMethod::Lzma),
    ] {
        let archive = Archive::open_bytes(bytes).unwrap();
        let page = archive.list(0, 10);
        assert_eq!(page.entries[0].method, method);
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        let report = archive.verify(&plan).unwrap();
        assert!(report.is_all_verified(), "{report:?}");
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(completed.workspace.files["a.txt"], expected);
    }
}

#[test]
fn supports_unix_compress_z_and_tar_z() {
    let single = decode_hex("1f 9d 90 68 ca b0 61 f3 06 c4 98 37 6d e0 c8 29 33 67 0e 88 3b 6f e4 b0 21 a3 20 e0 c0 82 07 13 2e 6c f8 30 e2 c4 8a 02 09 1a 44 a8 90 a1 43 88 12 29 5a 14 99 b1 24 47 94 1f 57 62 24 b9 f1 a4 47 95 21 67 6a 34 d9 31 25 c8 8b 23 77 be bc f9 93 25 4d 9e 30 71 02 6d 59 b3 67 cc 9c 41 5d da f4 29 33 6a d3 a4 45 75 4a 75 aa d4 a8 d0 a9 4f 97 1e 1d 4a 15 2a 53 a4 44 ab 9e 25 1b d6 eb 56 ac 6a c7 82 ed aa f5 6a 5a b3 72 b9 2a 00");
    let probe = Archive::probe_bytes(&single).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Compress);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(single).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["data"],
        b"hello compress world\n".repeat(20)
    );

    let tar_z = decode_hex("1f 9d 90 63 5c d0 c1 43 07 80 c1 83 08 13 2a 5c c8 b0 a1 c3 87 10 23 22 84 41 11 86 0d 1a 34 00 54 dc a8 71 23 c5 8e 1e 29 ca 98 01 32 e4 47 8a 36 6e 8c 04 00 02 86 c4 97 30 63 ca 9c 09 a0 ce 1c 3a 61 e4 74 a4 c9 b3 a7 cf 9f 40 83 0a 1d 4a d4 20 9a 32 6c d8 bc 01 31 e6 4d 1b 38 72 ca cc 99 03 02 a7 1c 05 45 b3 6a dd ca b5 ab d7 af 60 c3 8a 1d 4b b6 ac d9 b3 68 d3 aa 5d cb b6 ad db b7 70 e3 ca 9d 4b b7 ae dd bb 78 f3 ea dd cb b7 af df bf 80 03 0b 1e 4c b8 b0 e1 c3 88 13 2b 5e cc b8 b1 e3 c7 90 23 4b 9e 4c b9 b2 e5 cb 98 33 6b de cc b9 b3 e7 cf a0 43 8b 1e 4d ba b4 e9 d3 a8 53 ab 5e cd ba b5 eb d7 b0 63 cb 9e 4d bb b6 ed db b8 73 eb de cd bb b7 ef df c0 83 0b 1f 4e bc b8 f1 e3 bf 01");
    let probe = Archive::probe_bytes(&tar_z).unwrap();
    assert_eq!(probe.format, ArchiveFormat::TarCompress);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(tar_z).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["c.txt"], b"hello compress tar\n");
}

#[test]
fn detects_cpio_inside_unix_compress() {
    let bytes = decode_hex("1f 9d 90 30 6e 04 84 11 03 86 c1 83 04 11 e2 88 11 86 06 c2 87 10 23 26 94 08 b1 06 c5 8b 18 29 86 91 88 a6 0c 1b 36 6f 5c d0 c1 43 07 00 9a 34 20 b4 28 00 c0 72 a0 c0 82 10 61 66 9c 89 50 26 cd 9b 38 23 8a 91 48 45 4a 90 24 4c 8a 48 09 41 94 25 4b");
    let probe = Archive::probe_bytes(&bytes).unwrap();
    assert_eq!(probe.format, ArchiveFormat::CompressCpio);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(bytes).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["hello.txt"], b"hi Z\n");
}

#[test]
fn tar_probe_is_streamed_beyond_normalized_limit() {
    let payload = vec![b'a'; 4096];
    let bytes = build_tar(&[("big.bin", &payload)]);
    let temp = TestDir::new("tar-probe");
    let path = temp.path().join("big.tar");
    fs::write(&path, bytes).unwrap();
    let limits = arcty_formats::IndexLimits {
        max_normalized_bytes: 128,
        ..arcty_formats::IndexLimits::default()
    };
    let probe = Archive::probe_file_with_index_limits(&path, &limits).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Tar);
    assert_eq!(probe.entry_count, 1);
}

#[test]
fn supports_zip_xz_method_95() {
    let bytes = decode_hex("50 4b 03 04 14 00 00 00 5f 00 00 00 00 00 40 c3 8c 33 5c 00 00 00 7c 01 00 00 05 00 00 00 61 2e 74 78 74 fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 00 21 01 16 00 00 00 74 2f e5 a3 e0 01 7b 00 1c 5d 00 34 19 49 ee 8d e9 18 59 cc 25 0a 12 63 45 36 a8 d9 5e 50 66 7b 82 19 e7 74 ac 00 00 00 a0 4f 66 f5 4b 5f 9d 05 00 01 38 fc 02 00 00 00 ca 24 b1 0c b1 c4 67 fb 02 00 00 00 00 04 59 5a 50 4b 01 02 14 00 14 00 00 00 5f 00 00 00 00 00 40 c3 8c 33 5c 00 00 00 7c 01 00 00 05 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 61 2e 74 78 74 50 4b 05 06 00 00 00 00 01 00 01 00 33 00 00 00 7f 00 00 00 00 00");
    let archive = Archive::open_bytes(bytes).unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries[0].method, arcty_archive::CompressionMethod::Xz);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified(), "{report:?}");
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["a.txt"],
        b"hello zip xz world\n".repeat(20)
    );
}

#[test]
fn supports_legacy_lz4_single_file_and_tar() {
    let single = decode_hex("02 21 4c 18 2a 00 00 00 ff 08 68 65 6c 6c 6f 20 6c 7a 34 20 6c 65 67 61 63 79 20 66 72 61 6d 65 0a 17 00 ff ff ff ff ff ff ff ff d5 50 72 61 6d 65 0a");
    let probe = Archive::probe_bytes(&single).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Lz4);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(single).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["data"],
        b"hello lz4 legacy frame\n".repeat(100)
    );

    let tar_lz4 = decode_hex("02 21 4c 18 91 00 00 00 bf 6c 65 67 61 63 79 2e 74 78 74 00 01 00 46 71 30 30 30 30 36 34 34 08 00 3c 30 30 30 08 00 44 30 30 32 35 14 00 00 01 00 af 00 30 30 37 37 34 37 00 20 30 92 00 46 07 58 00 7f 75 73 74 61 72 00 30 6c 00 52 06 76 00 0f 09 00 76 62 68 65 6c 6c 6f 20 06 02 9f 20 6c 7a 34 20 74 61 72 0a 9e 00 76 0f 88 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 6f 50 00 00 00 00 00");
    let probe = Archive::probe_bytes(&tar_lz4).unwrap();
    assert_eq!(probe.format, ArchiveFormat::TarLz4);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(tar_lz4).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["legacy.txt"],
        b"hello legacy lz4 tar\n"
    );
}

#[test]
fn supports_zstd_single_tar_and_cpio() {
    let single = decode_hex("28 b5 2f fd 04 58 c5 00 00 88 68 65 6c 6c 6f 20 7a 73 74 64 20 77 6f 72 6c 64 0a 01 00 81 48 9d 4b 35 3c fc 3a");
    let probe = Archive::probe_bytes(&single).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Zstd);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(single).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["data"],
        b"hello zstd world\n".repeat(20)
    );

    let tar = decode_hex("28 b5 2f fd 04 58 95 02 00 74 03 7a 2e 74 78 74 00 30 30 30 30 36 34 34 30 30 30 30 30 31 37 00 00 30 30 36 37 35 35 00 20 30 00 75 73 74 61 72 00 30 68 65 6c 6c 6f 20 7a 73 74 64 20 74 61 72 0a 00 09 00 da 0b e0 17 02 14 10 6f 48 0d 00 c9 01 06 d0 6a 80 63 e5 32 3b 81 22 09 25 da 26");
    let probe = Archive::probe_bytes(&tar).unwrap();
    assert_eq!(probe.format, ArchiveFormat::TarZstd);
    let archive = Archive::open_bytes(tar).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["z.txt"], b"hello zstd tar\n");

    let cpio = decode_hex("28 b5 2f fd 04 58 85 02 00 14 03 30 37 30 37 30 31 30 38 31 61 34 38 30 61 30 68 65 6c 6c 6f 2e 74 78 74 00 68 69 20 7a 73 74 64 0a 62 30 54 52 41 49 4c 45 52 21 21 21 00 00 00 00 0d 00 20 c3 a0 0c 80 00 84 c0 c0 f8 00 b2 16 bc 06 c4 96 22 02 24 00 41 2b 17 0c c0 08 f5 45 3a 21");
    let probe = Archive::probe_bytes(&cpio).unwrap();
    assert_eq!(probe.format, ArchiveFormat::ZstdCpio);
    let archive = Archive::open_bytes(cpio).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["hello.txt"], b"hi zstd\n");
}

#[test]
fn supports_zip_zstd_method_93() {
    for method in [93u16, 20u16] {
        let mut bytes = decode_hex("50 4b 03 04 14 00 00 00 5d 00 00 00 00 00 78 82 ac 85 29 00 00 00 a4 01 00 00 05 00 00 00 61 2e 74 78 74 28 b5 2f fd 04 58 e5 00 00 a8 68 65 6c 6c 6f 20 7a 69 70 20 7a 73 74 64 20 77 6f 72 6c 64 0a 01 00 19 51 9d 4c 30 60 76 96 50 4b 01 02 14 00 14 00 00 00 5d 00 00 00 00 00 78 82 ac 85 29 00 00 00 a4 01 00 00 05 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 61 2e 74 78 74 50 4b 05 06 00 00 00 00 01 00 01 00 33 00 00 00 4c 00 00 00 00 00");
        bytes[8..10].copy_from_slice(&method.to_le_bytes());
        let central = bytes
            .windows(4)
            .position(|window| window == b"PK\x01\x02")
            .unwrap();
        bytes[central + 10..central + 12].copy_from_slice(&method.to_le_bytes());
        let archive = Archive::open_bytes(bytes).unwrap();
        let page = archive.list(0, 10);
        assert_eq!(
            page.entries[0].method,
            arcty_archive::CompressionMethod::Zstd
        );
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        let report = archive.verify(&plan).unwrap();
        assert!(report.is_all_verified(), "{report:?}");
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(
            completed.workspace.files["a.txt"],
            b"hello zip zstd world\n".repeat(20)
        );
    }
}

#[test]
fn supports_cab_uncompressed_and_mszip_folders() {
    let names: &[&str] = if cfg!(feature = "deflate") {
        &["plain.cab", "mszip.cab", "mszip_multi.cab"]
    } else {
        &["plain.cab"]
    };
    for &name in names {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/corpus/cab")
            .join(name);
        let probe = Archive::probe_file(&path).unwrap();
        assert_eq!(probe.format, ArchiveFormat::Cab, "{name}");
        let expected_entries = if name == "mszip_multi.cab" { 1 } else { 2 };
        assert_eq!(probe.entry_count, expected_entries, "{name}");
        let archive = Archive::open_file(&path).unwrap();
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        if name == "mszip_multi.cab" {
            assert_eq!(
                completed.workspace.files["big.bin"],
                b"mszip-multiblock-payload-0123456789\n".repeat(2000),
                "{name}"
            );
        } else {
            assert_eq!(
                completed.workspace.files["a.txt"],
                b"hello cab world\n".repeat(20),
                "{name}"
            );
            assert_eq!(
                completed.workspace.files["dir/b.txt"], b"second cab file\n",
                "{name}"
            );
        }
    }
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab/plain.cab");
    let mut corrupted = fs::read(path).unwrap();
    // The first CFDATA header starts at the folder's coffCabStart (92).
    corrupted[92] ^= 0xFF;
    assert!(Archive::open_bytes(corrupted).is_err());
}

#[test]
fn malformed_and_truncated_cab_inputs_never_panic() {
    for fixture in [
        "plain.cab",
        "multi_folder.cab",
        "multi_folder_mszip.cab",
        "lzx.cab",
        "lzx_e8.cab",
        "quantum_mixed.cab",
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/corpus/cab")
            .join(fixture);
        let good = fs::read(path).unwrap();
        for length in 0..good.len() {
            let _ = Archive::open_bytes(good[..length].to_vec());
        }
        for index in 0..good.len() {
            for bit in 0..8u8 {
                let mut mutated = good.clone();
                mutated[index] ^= 1 << bit;
                let _ = Archive::open_bytes(mutated);
            }
        }
    }
}

#[test]
fn malformed_and_truncated_7z_and_lha_inputs_never_panic() {
    let sevenz = sevenz_fixture("lzma2_encoded.7z");
    for length in 0..sevenz.len() {
        let _ = Archive::open_bytes(sevenz[..length].to_vec());
    }
    for index in 0..sevenz.len().min(96) {
        for bit in 0..8u8 {
            let mut mutated = sevenz.clone();
            mutated[index] ^= 1 << bit;
            let _ = Archive::open_bytes(mutated);
        }
    }
    let lha = lha_fixture("level2_lh5.lzh");
    for length in 0..lha.len() {
        let _ = Archive::open_bytes(lha[..length].to_vec());
    }
    for index in 0..lha.len().min(96) {
        for bit in 0..8u8 {
            let mut mutated = lha.clone();
            mutated[index] ^= 1 << bit;
            let _ = Archive::open_bytes(mutated);
        }
    }
}

#[test]
fn malformed_and_truncated_rar4_inputs_never_panic() {
    let good = rar_fixture("rar4_store.rar");
    for length in 0..good.len() {
        let _ = Archive::open_bytes(good[..length].to_vec());
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            let _ = Archive::open_bytes(mutated);
        }
    }
}

#[test]
fn supports_cab_multiple_folders_in_order() {
    let fixtures: &[&str] = if cfg!(feature = "deflate") {
        &["multi_folder.cab", "multi_folder_mszip.cab"]
    } else {
        &["multi_folder.cab"]
    };
    for fixture in fixtures {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/corpus/cab")
                .join(fixture),
        )
        .unwrap();
        let probe = Archive::probe_bytes(&bytes).unwrap();
        assert_eq!(probe.format, ArchiveFormat::Cab, "{fixture}");
        assert_eq!(probe.entry_count, 2, "{fixture}");
        let archive = Archive::open_bytes(bytes).unwrap();
        assert_eq!(archive.format(), ArchiveFormat::Cab, "{fixture}");
        let plan = archive
            .plan(Selection::All, &PlanOptions::default())
            .unwrap();
        let report = archive.verify(&plan).unwrap();
        assert!(report.is_all_verified(), "{fixture}: {report:?}");
        let control = ExtractionControl::for_plan(&plan);
        let completed = archive
            .extract_into(&plan, MemoryWorkspace::new(), &control)
            .unwrap();
        assert_eq!(completed.workspace.files["a.txt"], b"hello folder a\n");
        assert_eq!(completed.workspace.files["b.txt"], b"hello folder b\n");
    }
}

#[test]
fn legacy_lha_lzs_and_lz5_members_extract_through_the_facade() {
    let lzs_payload = b"ABCABCAB";
    let lz5_payload = b"ABCDEFGH";
    let mut archive = lha_level0_member_compressed(
        b"-lzs-",
        b"legacy.lzs",
        lzs_payload,
        &[160, 208, 168, 111, 222, 96],
    );
    archive.extend_from_slice(&lha_level0_member_compressed(
        b"-lz5-",
        b"legacy.lz5",
        lz5_payload,
        &[255, 65, 66, 67, 68, 69, 70, 71, 72],
    ));
    archive.push(0);
    let probe = Archive::probe_bytes(&archive).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Lha);
    assert_eq!(probe.entry_count, 2);
    let archive = Archive::open_bytes(archive).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["legacy.lzs"], lzs_payload);
    assert_eq!(completed.workspace.files["legacy.lz5"], lz5_payload);
}

fn bcj2_fixture_payload() -> Vec<u8> {
    let mut output = Vec::new();
    let mut target = 0u32;
    for i in 0..300u32 {
        output.push(0x90);
        let rel = i.wrapping_mul(37).wrapping_sub(target);
        output.push(0xe8);
        output.extend_from_slice(&rel.to_le_bytes());
        for j in 0..17u32 {
            output.push(((i * 13 + j * 7) % 251) as u8);
        }
        output.push(0xe9);
        let rel2 = (i.wrapping_mul(53) + 7).wrapping_sub(target);
        output.extend_from_slice(&rel2.to_le_bytes());
        for _ in 0..3 {
            output.extend_from_slice(b"The quick brown fox jumps over the lazy dog.\n");
        }
        target = output.len() as u32;
    }
    output
}

#[test]
fn supports_7z_bcj2_four_input_folder() {
    let expected = bcj2_fixture_payload();
    let bytes = sevenz_fixture("bcj2.7z");
    let probe = Archive::probe_bytes(&bytes).unwrap();
    assert_eq!(probe.format, ArchiveFormat::SevenZ);
    assert_eq!(probe.entry_count, 1);
    let archive = Archive::open_bytes(bytes).unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries[0].name, "code.bin");
    assert_eq!(
        page.entries[0].uncompressed_size,
        Some(expected.len() as u64)
    );
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["code.bin"], expected);
}

#[test]
fn supports_cab_lzx_folders_with_e8_and_multiple_blocks() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab");
    let lzx_path = base.join("lzx.cab");
    let probe = Archive::probe_file(&lzx_path).unwrap();
    assert_eq!(probe.format, ArchiveFormat::Cab);
    assert_eq!(probe.entry_count, 4);
    let archive = Archive::open_file(&lzx_path).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert!(completed.workspace.files["empty"].is_empty());
    assert_eq!(
        completed.workspace.files["dir1/file1"],
        b"                          file 1 contents\nhello\nhello\nhello\n"
    );
    assert_eq!(
        completed.workspace.files["dir2/file2"],
        b"                          file 2 contents\nhello\nhello\nhello\nhello\nhello\nhello\n"
    );
    assert_eq!(completed.workspace.files["zero"], vec![0u8; 33_000]);

    let e8_path = base.join("lzx_e8.cab");
    let archive = Archive::open_file(&e8_path).unwrap();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["e8.bin"],
        [
            0xe8, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x00, 0x00, 0x00, 0x80, 0xe8, 0xff, 0xff, 0xff,
            0x7f, 0xe8, 0xff, 0x00, 0x00, 0x00, 0xe8, 0x12, 0x34, 0x56, 0x78, 0xe8, 0x87, 0x65,
            0x43, 0x21,
        ]
    );
}

#[test]
fn supports_multi_cabinet_sets_across_parts() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab");
    let paths = [
        base.join("multi_volume.p1.cab"),
        base.join("multi_volume.p2.cab"),
    ];
    let archive = Archive::open_cab_files(&paths, &arcty_formats::IndexLimits::default()).unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, "ones");
    assert_eq!(page.entries[0].uncompressed_size, Some(512));
    assert_eq!(page.entries[0].kind, arcty_archive::EntryKind::File);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["ones"], vec![1u8; 512]);
    let reversed = [paths[1].clone(), paths[0].clone()];
    assert!(Archive::open_cab_files(&reversed, &arcty_formats::IndexLimits::default()).is_err());
}

#[test]
fn malformed_multi_cabinet_parts_never_panic() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab");
    let p1 = fs::read(base.join("multi_volume.p1.cab")).unwrap();
    let p2 = fs::read(base.join("multi_volume.p2.cab")).unwrap();
    let limits = arcty_formats::IndexLimits::default();
    for length in 0..p1.len() {
        let _ = Archive::open_cab_parts(&[p1[..length].to_vec(), p2.clone()], &limits);
    }
    for length in 0..p2.len() {
        let _ = Archive::open_cab_parts(&[p1.clone(), p2[..length].to_vec()], &limits);
    }
    for index in 0..p1.len() {
        for bit in 0..8u8 {
            let mut mutated = p1.clone();
            mutated[index] ^= 1 << bit;
            let _ = Archive::open_cab_parts(&[mutated, p2.clone()], &limits);
        }
    }
    for index in 0..p2.len() {
        for bit in 0..8u8 {
            let mut mutated = p2.clone();
            mutated[index] ^= 1 << bit;
            let _ = Archive::open_cab_parts(&[p1.clone(), mutated], &limits);
        }
    }
}

#[test]
fn supports_multi_volume_rar_sets_across_parts() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/rar");
    let paths = [
        base.join("rar5_multi.part1.rar"),
        base.join("rar5_multi.part2.rar"),
    ];
    let archive = Archive::open_rar_files(&paths, &arcty_formats::IndexLimits::default()).unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, "big.bin");
    assert_eq!(page.entries[0].uncompressed_size, Some(3000));
    let expected: Vec<u8> = (0..3000usize)
        .map(|i| ((i * 37 + 11) & 255) as u8)
        .collect();
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["big.bin"], expected);
    let parts = [fs::read(&paths[0]).unwrap(), fs::read(&paths[1]).unwrap()];
    let in_memory =
        Archive::open_rar_parts(&parts, &arcty_formats::IndexLimits::default()).unwrap();
    let plan = in_memory
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let control = ExtractionControl::for_plan(&plan);
    let completed = in_memory
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["big.bin"], expected);
    let reversed = [paths[1].clone(), paths[0].clone()];
    assert!(Archive::open_rar_files(&reversed, &arcty_formats::IndexLimits::default()).is_err());
}

#[test]
fn malformed_multi_volume_rar_parts_never_panic() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/rar");
    let p1 = fs::read(base.join("rar5_multi.part1.rar")).unwrap();
    let p2 = fs::read(base.join("rar5_multi.part2.rar")).unwrap();
    let limits = arcty_formats::IndexLimits::default();
    for cut in 0..p1.len() {
        let _ = Archive::open_rar_parts(&[p1[..cut].to_vec(), p2.clone()], &limits);
    }
    for cut in 0..p2.len() {
        let _ = Archive::open_rar_parts(&[p1.clone(), p2[..cut].to_vec()], &limits);
    }
    for index in 0..p1.len().min(64) {
        for bit in 0..8u8 {
            let mut mutated = p1.clone();
            mutated[index] ^= 1 << bit;
            let _ = Archive::open_rar_parts(&[mutated, p2.clone()], &limits);
        }
    }
    for index in 0..p2.len().min(64) {
        for bit in 0..8u8 {
            let mut mutated = p2.clone();
            mutated[index] ^= 1 << bit;
            let _ = Archive::open_rar_parts(&[p1.clone(), mutated], &limits);
        }
    }
}

#[cfg(feature = "deflate")]
#[test]
fn supports_cab_quantum_with_mszip_and_lzx_folders() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab/quantum_mixed.cab");
    let archive =
        Archive::open_file_with_index_limits(&path, &arcty_formats::IndexLimits::default())
            .unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries.len(), 3);
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(
        completed.workspace.files["mszip.txt"],
        b"If you can read this, the MSZIP decompressor is working!\n"
    );
    assert_eq!(
        completed.workspace.files["qtm.txt"],
        b"If you can read this, the Quantum decompressor is working!\n"
    );
    let lzx = &completed.workspace.files["lzx.txt"];
    assert_eq!(lzx.len(), 187);
    assert!(std::str::from_utf8(lzx)
        .unwrap()
        .contains("LZX decompressor is working!"));
}

#[cfg(feature = "deflate")]
#[test]
fn supports_split_cdata_blocks_and_merged_folders_across_cabinet_parts() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab");
    let paths: Vec<_> = (1..=5)
        .map(|index| base.join(format!("split_mszip.part{index}.cab")))
        .collect();
    let archive = Archive::open_cab_files(&paths, &arcty_formats::IndexLimits::default()).unwrap();
    let page = archive.list(0, 20);
    let mut names: Vec<_> = page
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "medium1.bin",
            "medium2.bin",
            "medium3.bin",
            "small1.bin",
            "small2.bin",
            "small3.bin"
        ]
    );
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    let expected = [
        ("small1.bin", 2000usize, 0x12d6_7cbd),
        ("small2.bin", 8000, 0x7ae7_cac3),
        ("medium1.bin", 40000, 0x6194_fa6f),
        ("medium2.bin", 50000, 0xc761_e509),
        ("small3.bin", 128, 0xb224_feb2),
        ("medium3.bin", 40000, 0x1884_4346),
    ];
    for (name, length, crc) in expected {
        let data = &completed.workspace.files[name];
        assert_eq!(data.len(), length, "{name}");
        assert_eq!(arcty_codecs::crc32::crc32(data), crc, "{name}");
    }
}

#[test]
fn supports_compressed_multi_volume_rar_sets() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/rar");
    let paths = [
        base.join("multi_compressed.part1.rar"),
        base.join("multi_compressed.part2.rar"),
    ];
    let archive = Archive::open_rar_files(&paths, &arcty_formats::IndexLimits::default()).unwrap();
    let page = archive.list(0, 10);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, "payload.bin");
    assert_eq!(page.entries[0].uncompressed_size, Some(50000));
    let plan = archive
        .plan(Selection::All, &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    let mut expected = Vec::with_capacity(50000);
    let mut x = 0x1234_5678u32;
    for i in 0..50000u32 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        expected.push(if i % 5 == 0 {
            (i * 7) as u8
        } else {
            (x >> 24) as u8
        });
    }
    assert_eq!(completed.workspace.files["payload.bin"], expected);
}

#[test]
fn tar_sparse_overlay_crosses_read_chunks_without_memory_budget() {
    let real_size = 200_000u64;
    let extents = [(0u64, 4u64), (70_000, 3), (199_990, 5)];
    let chunks: [&[u8]; 3] = [b"head", b"mid", b"tail!"];
    let stored = chunks.concat();
    let tar = build_old_gnu_sparse_tar(real_size, &extents, &stored);
    let mut expected = vec![0u8; real_size as usize];
    for (&(offset, _), chunk) in extents.iter().zip(chunks.iter()) {
        let start = offset as usize;
        expected[start..start + chunk.len()].copy_from_slice(chunk);
    }
    let limits = arcty_formats::IndexLimits {
        max_normalized_bytes: 100,
        ..arcty_formats::IndexLimits::default()
    };
    let archive = Archive::open_bytes_with_index_limits(tar, &limits).unwrap();
    let plan = archive
        .plan(Selection::single(EntryId(0)), &PlanOptions::default())
        .unwrap();
    let report = archive.verify(&plan).unwrap();
    assert!(!report.is_all_verified());
    let control = ExtractionControl::for_plan(&plan);
    let completed = archive
        .extract_into(&plan, MemoryWorkspace::new(), &control)
        .unwrap();
    assert_eq!(completed.workspace.files["sparse.bin"], expected);
}

#[cfg(feature = "deflate")]
#[test]
fn malformed_split_mszip_cabinet_parts_never_panic() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab");
    let parts: Vec<Vec<u8>> = (1..=5)
        .map(|index| fs::read(base.join(format!("split_mszip.part{index}.cab"))).unwrap())
        .collect();
    let limits = arcty_formats::IndexLimits::default();
    for cut in [0usize, 1, 16, 35, 36, 64, 128, 256] {
        let mut mutated = parts.clone();
        let cut = cut.min(mutated[0].len());
        mutated[0].truncate(cut);
        let _ = Archive::open_cab_parts(&mutated, &limits);
    }
    for part_index in 0..parts.len() {
        for index in 0..64.min(parts[part_index].len()) {
            for bit in 0..8u8 {
                let mut mutated = parts.clone();
                mutated[part_index][index] ^= 1 << bit;
                let _ = Archive::open_cab_parts(&mutated, &limits);
            }
        }
    }
    let mut reversed = parts.clone();
    reversed.reverse();
    assert!(Archive::open_cab_parts(&reversed, &limits).is_err());
    let _ = Archive::open_cab_parts(&parts[..4], &limits);
}
