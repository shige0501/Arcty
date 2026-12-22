use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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
            "arcty-cli-test-{label}-{}-{nanos}-{sequence}",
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

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_arcty")
}

fn sample_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../archive-design-examples.zip")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn probe_list_help_and_usage_exit_codes() {
    let probe = Command::new(binary())
        .arg("probe")
        .arg(sample_path())
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: zip"));
    assert!(stdout(&probe).contains("entries: 5"));

    let list = Command::new(binary())
        .arg("list")
        .arg(sample_path())
        .args(["--page-size", "2"])
        .output()
        .unwrap();
    assert!(list.status.success(), "{}", stderr(&list));
    let listed = stdout(&list);
    assert!(listed.contains("archive-design-examples/README.md"));
    assert!(listed.contains("archive-design-examples/overlap.zip"));
    assert!(listed.contains("deflate"));
    assert!(listed.contains("4E7A3A31"));

    let help = Command::new(binary()).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(stdout(&help).contains("USAGE:"));
    assert!(stdout(&help).contains("arcty extract"));

    let no_args = Command::new(binary()).output().unwrap();
    assert_eq!(no_args.status.code(), Some(2));
    assert!(stdout(&no_args).contains("USAGE:"));

    let unknown = Command::new(binary()).arg("unpack").output().unwrap();
    assert_eq!(unknown.status.code(), Some(2));
    assert!(stderr(&unknown).contains("unknown command"));

    let missing_output = Command::new(binary())
        .arg("extract")
        .arg(sample_path())
        .output()
        .unwrap();
    assert_eq!(missing_output.status.code(), Some(2));
    assert!(stderr(&missing_output).contains("--output"));

    let bad_page = Command::new(binary())
        .arg("list")
        .arg(sample_path())
        .args(["--page-size", "0"])
        .output()
        .unwrap();
    assert_eq!(bad_page.status.code(), Some(2));
    assert!(stderr(&bad_page).contains("--page-size"));

    let export_missing_workspace = Command::new(binary())
        .args(["export", "--output", "somewhere"])
        .output()
        .unwrap();
    assert_eq!(export_missing_workspace.status.code(), Some(2));
    assert!(stderr(&export_missing_workspace).contains("--workspace"));

    let export_missing_output = Command::new(binary())
        .args(["export", "--workspace", "somewhere"])
        .output()
        .unwrap();
    assert_eq!(export_missing_output.status.code(), Some(2));
    assert!(stderr(&export_missing_output).contains("--output"));
}

#[test]
fn verify_reports_success_selection_and_corruption_with_exit_status() {
    let good = Command::new(binary())
        .arg("verify")
        .arg(sample_path())
        .output()
        .unwrap();
    assert!(good.status.success(), "{}", stderr(&good));
    assert!(stdout(&good).contains("verified 5/5 entries"));
    assert!(stdout(&good).contains("[verified] #4 archive-design-examples/overlap.zip (113 bytes)"));

    let selected = Command::new(binary())
        .arg("verify")
        .arg(sample_path())
        .args(["--entry", "4"])
        .output()
        .unwrap();
    assert!(selected.status.success(), "{}", stderr(&selected));
    assert!(stdout(&selected).contains("verified 1/1 entries"));
    assert!(!stdout(&selected).contains("README.md"));

    let temp = TestDir::new("corrupt");
    let mut bytes = fs::read(sample_path()).unwrap();
    let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
    let extra_len = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
    bytes[30 + name_len + extra_len] = 0x07; // reserved DEFLATE block type
    let corrupt_path = temp.path().join("corrupt.zip");
    fs::write(&corrupt_path, bytes).unwrap();
    let corrupt = Command::new(binary())
        .arg("verify")
        .arg(&corrupt_path)
        .output()
        .unwrap();
    assert_eq!(corrupt.status.code(), Some(1));
    let report = stdout(&corrupt);
    assert!(report.contains("[mismatch] #0"));
    assert!(report.contains("invalid compressed data"));
    assert!(report.contains("verified 4/5 entries"));

    let unknown = Command::new(binary())
        .arg("verify")
        .arg(sample_path())
        .args(["--entry", "99"])
        .output()
        .unwrap();
    assert_eq!(unknown.status.code(), Some(1));
    assert!(stderr(&unknown).contains("plan failed"));
}

#[test]
fn extract_selected_all_and_refuses_to_overwrite_existing_output() {
    let temp = TestDir::new("extract");
    let work = temp.path().join("work");
    let selected_out = temp.path().join("selected-out");
    let selected = Command::new(binary())
        .arg("extract")
        .arg(sample_path())
        .args(["--entry", "4", "--output"])
        .arg(&selected_out)
        .arg("--work-dir")
        .arg(&work)
        .output()
        .unwrap();
    assert!(selected.status.success(), "{}", stderr(&selected));
    assert!(stdout(&selected).contains("exported 1/1 files"));
    let overlap = selected_out.join("archive-design-examples/overlap.zip");
    assert_eq!(fs::read(&overlap).unwrap().len(), 113);
    assert!(!selected_out
        .join("archive-design-examples/README.md")
        .exists());
    assert!(
        fs::read_dir(&work).unwrap().next().is_none(),
        "workspace must be released"
    );

    let all_out = temp.path().join("all-out");
    let all = Command::new(binary())
        .arg("extract")
        .arg(sample_path())
        .arg("--output")
        .arg(&all_out)
        .arg("--work-dir")
        .arg(&work)
        .output()
        .unwrap();
    assert!(all.status.success(), "{}", stderr(&all));
    assert!(stdout(&all).contains("exported 5/5 files"));
    let readme = all_out.join("archive-design-examples/README.md");
    assert!(fs::read_to_string(&readme)
        .unwrap()
        .starts_with("# 解凍ライブラリ設計の検証例"));
    assert!(fs::read_dir(&work).unwrap().next().is_none());

    let conflict_out = temp.path().join("conflict-out");
    let existing_dir = conflict_out.join("archive-design-examples");
    fs::create_dir_all(&existing_dir).unwrap();
    fs::write(existing_dir.join("README.md"), b"keep me").unwrap();
    let conflict = Command::new(binary())
        .arg("extract")
        .arg(sample_path())
        .arg("--output")
        .arg(&conflict_out)
        .arg("--work-dir")
        .arg(&work)
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(1));
    assert!(stderr(&conflict).contains("[not saved] #0"));
    assert!(stderr(&conflict).contains("workspace retained at"));
    assert!(stderr(&conflict).contains("retry: arcty export --workspace"));
    assert_eq!(
        fs::read(existing_dir.join("README.md")).unwrap(),
        b"keep me"
    );
    assert!(existing_dir.join("overlap.zip").is_file());
    let retained: Vec<PathBuf> = fs::read_dir(&work)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(
        retained.len(),
        1,
        "incomplete export must retain its workspace"
    );
    let retained_workspace = &retained[0];
    assert!(retained_workspace.is_dir());

    // Resolve the conflict in a new process and resume export without
    // re-extracting. Already-exported identical files are adopted read-only.
    fs::remove_file(existing_dir.join("README.md")).unwrap();
    let resumed = Command::new(binary())
        .arg("export")
        .arg("--workspace")
        .arg(retained_workspace)
        .arg("--output")
        .arg(&conflict_out)
        .output()
        .unwrap();
    assert!(resumed.status.success(), "{}", stderr(&resumed));
    assert!(stdout(&resumed).contains("exported 5/5 files"));
    assert!(
        !retained_workspace.exists(),
        "successful resume must release workspace"
    );
    assert!(fs::read_to_string(existing_dir.join("README.md"))
        .unwrap()
        .starts_with("# 解凍ライブラリ設計の検証例"));
    assert!(existing_dir.join("overlap.zip").is_file());
}

const CP932_NAME: &[u8] = &[0x97, 0x5C, 0x92, 0xE8, 0x95, 0x5C, b'.', b'c', b's', b'v'];

#[test]
fn legacy_cp932_names_require_explicit_cli_opt_in_and_extract_after_decoding() {
    let temp = TestDir::new("legacy");
    let zip_path = temp.path().join("legacy.zip");
    fs::write(&zip_path, build_store_zip(CP932_NAME, b"hello")).unwrap();
    let listed_plain = Command::new(binary())
        .arg("list")
        .arg(&zip_path)
        .output()
        .unwrap();
    assert!(listed_plain.status.success(), "{}", stderr(&listed_plain));
    assert!(stdout(&listed_plain).contains(r"\x97\x5C\x92\xE8\x95\x5C.csv"));
    assert!(!stdout(&listed_plain).contains("予定表.csv"));

    let listed_legacy = Command::new(binary())
        .arg("list")
        .arg(&zip_path)
        .args(["--legacy", "windows-31j"])
        .output()
        .unwrap();
    assert!(listed_legacy.status.success(), "{}", stderr(&listed_legacy));
    assert!(stdout(&listed_legacy).contains("予定表.csv"));

    let denied = Command::new(binary())
        .arg("verify")
        .arg(&zip_path)
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(1));
    assert!(stderr(&denied).contains("plan failed"));

    let verified = Command::new(binary())
        .arg("verify")
        .arg(&zip_path)
        .args(["--legacy", "windows-31j"])
        .output()
        .unwrap();
    assert!(verified.status.success(), "{}", stderr(&verified));
    assert!(stdout(&verified).contains("予定表.csv"));
    assert!(stdout(&verified).contains("verified 1/1 entries"));

    let out = temp.path().join("out");
    let extracted = Command::new(binary())
        .arg("extract")
        .arg(&zip_path)
        .args(["--legacy", "windows-31j", "--output"])
        .arg(&out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extracted.status.success(), "{}", stderr(&extracted));
    assert_eq!(fs::read(out.join("予定表.csv")).unwrap(), b"hello");

    let unsupported = Command::new(binary())
        .arg("verify")
        .arg(&zip_path)
        .args(["--legacy", "ebcdic"])
        .output()
        .unwrap();
    assert_eq!(unsupported.status.code(), Some(2));
    assert!(stderr(&unsupported).contains("unsupported legacy encoding"));
}

#[test]
fn recognizes_and_extracts_jar_and_apk_zip_containers() {
    let temp = TestDir::new("jar-apk");
    let jar = temp.path().join("sample.jar");
    fs::write(
        &jar,
        build_multi_store_zip(&[
            (b"META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"),
            (b"com/example/App.class", b"CAFEBABE"),
        ]),
    )
    .unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&jar)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: jar"));
    assert!(stdout(&probe).contains("entries: 2"));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&jar)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 2/2 entries"));
    let jar_out = temp.path().join("jar-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&jar)
        .arg("--output")
        .arg(&jar_out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(jar_out.join("com/example/App.class")).unwrap(),
        b"CAFEBABE"
    );
    assert!(jar_out.join("META-INF/MANIFEST.MF").is_file());

    let apk = temp.path().join("sample.apk");
    fs::write(
        &apk,
        build_multi_store_zip(&[
            (b"AndroidManifest.xml", b"binary-android-manifest"),
            (b"classes.dex", b"dex\n035\0"),
            (b"resources.arsc", b"arsc-table"),
            (b"lib/arm64-v8a/libdemo.so", b"\x7fELFdemo"),
        ]),
    )
    .unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&apk)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: apk"));
    assert!(stdout(&probe).contains("entries: 4"));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&apk)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 4/4 entries"));
    let apk_out = temp.path().join("apk-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&apk)
        .arg("--output")
        .arg(&apk_out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(apk_out.join("lib/arm64-v8a/libdemo.so")).unwrap(),
        b"\x7fELFdemo"
    );
    assert_eq!(
        fs::read(apk_out.join("classes.dex")).unwrap(),
        b"dex\n035\0"
    );
}

#[test]
fn supports_tar_gzip_and_tar_gz_through_the_cli() {
    let temp = TestDir::new("tar-gzip");
    let tar = build_tar(&[("dir/a.txt", b"alpha"), ("b.txt", b"beta")]);
    let tar_path = temp.path().join("sample.tar");
    fs::write(&tar_path, &tar).unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&tar_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: tar"));
    assert!(stdout(&probe).contains("entries: 2"));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&tar_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("[no integrity info]"));
    assert!(stdout(&verify).contains("no integrity information for 2/2 entries"));
    let tar_out = temp.path().join("tar-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&tar_path)
        .arg("--output")
        .arg(&tar_out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(tar_out.join("dir/a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(tar_out.join("b.txt")).unwrap(), b"beta");

    let tar_gz_path = temp.path().join("sample.tar.gz");
    fs::write(&tar_gz_path, build_gzip(&tar, None)).unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&tar_gz_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: tar.gz"));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&tar_gz_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("no integrity information for 2/2 entries"));
    let tgz_out = temp.path().join("tgz-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&tar_gz_path)
        .arg("--output")
        .arg(&tgz_out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(tgz_out.join("dir/a.txt")).unwrap(), b"alpha");

    let gz_path = temp.path().join("notes.txt.gz");
    fs::write(&gz_path, build_gzip(b"hello gzip\n", Some("notes.txt"))).unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&gz_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: gzip"));
    assert!(stdout(&probe).contains("entries: 1"));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&gz_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 1/1 entries"));
    let gz_out = temp.path().join("gz-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&gz_path)
        .arg("--output")
        .arg(&gz_out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(gz_out.join("notes.txt")).unwrap(), b"hello gzip\n");
}

#[test]
fn supports_7z_and_rar5_store_through_the_cli() {
    let temp = TestDir::new("7z-rar");
    let sevenz_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus/sevenz/copy_unencoded.7z");
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&sevenz_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: 7z"));
    assert!(stdout(&probe).contains("entries: 9"));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&sevenz_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 6/7 entries"));
    assert!(stdout(&verify).contains("no integrity information for 1/7 entries"));
    let sevenz_out = temp.path().join("7z-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&sevenz_path)
        .args(["--entry", "3", "--output"])
        .arg(&sevenz_out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(sevenz_out.join("alpha.txt")).unwrap(),
        b"hello, 7z! Copy method stores these bytes verbatim.\n"
    );

    let rar_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/rar/rar5_store.rar");
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&rar_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: rar5"));
    assert!(stdout(&probe).contains("entries: 5"));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&rar_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 4/4 entries"));
    let rar_out = temp.path().join("rar-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&rar_path)
        .args(["--entry", "0", "--output"])
        .arg(&rar_out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(rar_out.join("hello.txt")).unwrap(),
        b"hello rar5\n"
    );

    let compressed_rar =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/rar/rar5_method1.rar");
    let verified = Command::new(binary())
        .arg("verify")
        .arg(&compressed_rar)
        .output()
        .unwrap();
    assert!(verified.status.success(), "{}", stderr(&verified));
    assert!(stdout(&verified).contains("verified 1/1 entries"));
    let compressed_out = temp.path().join("rar-compressed-out");
    let extract_compressed = Command::new(binary())
        .args(["extract", "-o"])
        .arg(&compressed_out)
        .arg(&compressed_rar)
        .output()
        .unwrap();
    assert!(
        extract_compressed.status.success(),
        "{}",
        stderr(&extract_compressed)
    );
    assert_eq!(
        fs::read(compressed_out.join("repeat.txt")).unwrap(),
        b"arcty rar5 compression fixture line\n".repeat(200)
    );
    let rar4_compressed =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/rar/rar4_method3.rar");
    let verified = Command::new(binary())
        .arg("verify")
        .arg(&rar4_compressed)
        .output()
        .unwrap();
    assert!(verified.status.success(), "{}", stderr(&verified));
    let denied = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus/rar/rar5_encrypted_entry.rar");
    let denied = Command::new(binary())
        .arg("verify")
        .arg(denied)
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(1));
    assert!(stderr(&denied).contains("plan failed"));
}

#[test]
fn supports_lha_levels_and_lh7_through_the_cli() {
    let temp = TestDir::new("lha");
    let lha_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/formats/tests/fixtures/lha/level2_lh7.lzh");
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&lha_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: lha"));
    assert!(stdout(&probe).contains("entries: 4"));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&lha_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 4/4 entries"));
    let out = temp.path().join("lha-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&lha_path)
        .args(["--entry", "1", "--output"])
        .arg(&out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(out.join("hello.txt")).unwrap(),
        b"Hello, LHA world!\n"
    );

    let legacy_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/formats/tests/fixtures/lha/level0_lh5.lzh");
    let listed = Command::new(binary())
        .arg("list")
        .arg(&legacy_path)
        .output()
        .unwrap();
    assert!(listed.status.success(), "{}", stderr(&listed));
    assert!(stdout(&listed).contains("sub/random.bin"));
}

#[test]
fn cli_limit_options_allow_large_indexes_and_reject_excess_output() {
    let temp = TestDir::new("limits");
    let archive = temp.path().join("two.zip");
    fs::write(
        &archive,
        build_multi_store_zip(&[(b"a.txt", b"alpha"), (b"b.txt", b"beta")]),
    )
    .unwrap();
    let rejected = Command::new(binary())
        .args(["probe", "--max-entries", "1"])
        .arg(&archive)
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(1));
    assert!(stderr(&rejected).contains("entries"));
    let accepted = Command::new(binary())
        .args(["probe", "--max-entries", "2"])
        .arg(&archive)
        .output()
        .unwrap();
    assert!(accepted.status.success(), "{}", stderr(&accepted));
    let too_small = Command::new(binary())
        .args(["verify", "--max-total-output", "4"])
        .arg(&archive)
        .output()
        .unwrap();
    assert_eq!(too_small.status.code(), Some(1));
    assert!(stderr(&too_small).contains("plan failed"));
    let enough = Command::new(binary())
        .args(["verify", "--max-total-output", "10"])
        .arg(&archive)
        .output()
        .unwrap();
    assert!(enough.status.success(), "{}", stderr(&enough));
}

#[test]
fn batch_extracts_multiple_archives_and_directory_inputs_into_unique_subdirs() {
    let temp = TestDir::new("batch");
    let first = temp.path().join("first.zip");
    let second = temp.path().join("second.zip");
    fs::write(
        &first,
        build_multi_store_zip(&[(b"hello.txt", b"first archive")]),
    )
    .unwrap();
    fs::write(
        &second,
        build_multi_store_zip(&[(b"hello.txt", b"second archive")]),
    )
    .unwrap();
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--jobs", "2", "--work-dir"])
        .arg(temp.path().join("work"))
        .arg("-o")
        .arg(&out)
        .arg(&first)
        .arg(&second)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert!(stdout(&extract).contains("batch summary: 2 succeeded, 0 failed"));
    assert_eq!(
        fs::read(out.join("first/hello.txt")).unwrap(),
        b"first archive"
    );
    assert_eq!(
        fs::read(out.join("second/hello.txt")).unwrap(),
        b"second archive"
    );
    assert!(stdout(&extract).contains("destination:"));

    // A directory input is scanned recursively, sorted, and skips the output
    // and work directories even when they are nested under the input root.
    let input = temp.path().join("inputs");
    fs::create_dir_all(input.join("nested")).unwrap();
    fs::write(
        input.join("nested/one.zip"),
        build_multi_store_zip(&[(b"a.txt", b"one")]),
    )
    .unwrap();
    fs::write(
        input.join("two.zip"),
        build_multi_store_zip(&[(b"b.txt", b"two")]),
    )
    .unwrap();
    let dir_out = input.join("out");
    let dir_work = input.join("work");
    let extract = Command::new(binary())
        .arg("extract")
        .arg("--jobs")
        .arg("2")
        .arg("--work-dir")
        .arg(&dir_work)
        .arg("-o")
        .arg(&dir_out)
        .arg(&input)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert!(stdout(&extract).contains("batch summary: 2 succeeded, 0 failed"));
    assert_eq!(fs::read(dir_out.join("nested/one/a.txt")).unwrap(), b"one");
    assert_eq!(fs::read(dir_out.join("two/b.txt")).unwrap(), b"two");
    assert!(!dir_out.join("out").exists());

    let verify = Command::new(binary())
        .args(["verify", "--jobs", "2"])
        .arg(&first)
        .arg(&second)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("batch summary: 2 succeeded, 0 failed"));
    assert!(stdout(&verify).contains("verified 1/1 entries"));

    let bad = temp.path().join("bad.zip");
    fs::write(&bad, b"not an archive").unwrap();
    let partial = Command::new(binary())
        .args(["verify", "--jobs", "2"])
        .arg(&first)
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(partial.status.code(), Some(1));
    assert!(stdout(&partial).contains("batch summary: 1 succeeded, 1 failed"));
    assert!(stdout(&partial).contains("open failed"));
}

fn build_store_zip(name: &[u8], data: &[u8]) -> Vec<u8> {
    build_multi_store_zip(&[(name, data)])
}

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

fn build_multi_store_zip(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let crc = crc32(data);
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
    gz.push(0x01);
    let len = u16::try_from(data.len()).expect("test gzip payload fits a stored block");
    gz.extend_from_slice(&len.to_le_bytes());
    gz.extend_from_slice(&(!len).to_le_bytes());
    gz.extend_from_slice(data);
    gz.extend_from_slice(&crc32(data).to_le_bytes());
    gz.extend_from_slice(&(data.len() as u32).to_le_bytes());
    gz
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut state = 0xFFFF_FFFFu32;
    for &byte in bytes {
        state ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(state & 1);
            state = (state >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !state
}

#[test]
fn supports_niche_ar_deb_cpio_and_lz4_through_the_cli() {
    let temp = TestDir::new("niche");
    let ar_path = temp.path().join("sample.ar");
    fs::write(&ar_path, build_cli_ar(&[("hello.txt", b"hello ar")])).unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&ar_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: ar"));
    let out = temp.path().join("ar-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&ar_path)
        .arg("--output")
        .arg(&out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(out.join("hello.txt")).unwrap(), b"hello ar");

    let deb_path = temp.path().join("sample.deb");
    fs::write(
        &deb_path,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.gz", b"payload"),
        ]),
    )
    .unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: deb"));
    assert!(stdout(&probe).contains("entries: 3"));

    let cpio_path = temp.path().join("sample.cpio");
    fs::write(&cpio_path, build_cli_cpio()).unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&cpio_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: cpio"));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&cpio_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("[no integrity info]"));

    let lz4_path = temp.path().join("notes.txt.lz4");
    fs::write(&lz4_path, build_cli_lz4_stored(b"hello lz4\n")).unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&lz4_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: lz4"));
    let lz4_out = temp.path().join("lz4-out");
    let extract = Command::new(binary())
        .arg("extract")
        .arg(&lz4_path)
        .arg("--output")
        .arg(&lz4_out)
        .arg("--work-dir")
        .arg(temp.path().join("work"))
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(lz4_out.join("notes.txt")).unwrap(), b"hello lz4\n");

    let tar_lz4 = temp.path().join("sample.tar.lz4");
    let tar = build_tar(&[("dir/a.txt", b"alpha"), ("b.txt", b"beta")]);
    fs::write(&tar_lz4, build_cli_lz4_stored(&tar)).unwrap();
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&tar_lz4)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: tar.lz4"));
    assert!(stdout(&probe).contains("entries: 2"));
}

fn build_cli_ar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in entries {
        let mut header = vec![b' '; 60];
        let name_bytes = format!("{name}/").into_bytes();
        header[..name_bytes.len()].copy_from_slice(&name_bytes);
        header[16..28].copy_from_slice(format!("{:<12}", 1).as_bytes());
        header[28..34].copy_from_slice(format!("{:<6}", 0).as_bytes());
        header[34..40].copy_from_slice(format!("{:<6}", 0).as_bytes());
        header[40..48].copy_from_slice(format!("{:<8o}", 0o100_644).as_bytes());
        header[48..58].copy_from_slice(format!("{:<10}", data.len()).as_bytes());
        header[58..60].copy_from_slice(b"`\n");
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn build_cli_cpio() -> Vec<u8> {
    let mut out = Vec::new();
    for (name, mode, data) in [
        ("hello.txt", 0o100_644u32, b"hello cpio".as_slice()),
        ("dir/", 0o040_755, b"".as_slice()),
    ] {
        let mut header = String::from("070701");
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
            (name.len() + 1) as u32,
            0,
        ] {
            header.push_str(&format!("{value:08x}"));
        }
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(name.as_bytes());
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
    let mut header = String::from("070701");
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

fn build_cli_lz4_stored(data: &[u8]) -> Vec<u8> {
    let mut out = 0x184D_2204u32.to_le_bytes().to_vec();
    out.extend_from_slice(&[0x60, 0x40, 0x82]);
    if !data.is_empty() {
        out.extend_from_slice(&((data.len() as u32) | 0x8000_0000).to_le_bytes());
        out.extend_from_slice(data);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

#[test]
fn batch_extract_rejects_concurrent_process_lock_and_releases_it() {
    let temp = TestDir::new("batch-lock");
    let first = temp.path().join("first.zip");
    let second = temp.path().join("second.zip");
    fs::write(&first, build_multi_store_zip(&[(b"hello.txt", b"first")])).unwrap();
    fs::write(&second, build_multi_store_zip(&[(b"hello.txt", b"second")])).unwrap();
    let out = temp.path().join("out");
    fs::create_dir_all(&out).unwrap();
    let lock = out.join(".arcty-batch.lock");
    fs::write(&lock, format!("pid={}\n", std::process::id())).unwrap();
    let blocked = Command::new(binary())
        .args(["extract", "--jobs", "2", "--work-dir"])
        .arg(temp.path().join("work"))
        .arg("-o")
        .arg(&out)
        .arg(&first)
        .arg(&second)
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(1));
    assert!(stderr(&blocked).contains("already locked by another batch process"));
    assert!(!out.join("first").exists());
    assert!(!out.join("second").exists());

    fs::remove_file(&lock).unwrap();
    let ok = Command::new(binary())
        .args(["extract", "--jobs", "2", "--work-dir"])
        .arg(temp.path().join("work"))
        .arg("-o")
        .arg(&out)
        .arg(&first)
        .arg(&second)
        .output()
        .unwrap();
    assert!(ok.status.success(), "{}", stderr(&ok));
    assert!(stdout(&ok).contains("batch summary: 2 succeeded, 0 failed"));
    assert_eq!(fs::read(out.join("first/hello.txt")).unwrap(), b"first");
    assert_eq!(fs::read(out.join("second/hello.txt")).unwrap(), b"second");
    assert!(
        !lock.exists(),
        "lock file must be released after batch extraction"
    );

    // A lock left by a process that no longer exists is reclaimed.
    fs::write(&lock, "pid=999999\n").unwrap();
    let stale = Command::new(binary())
        .args(["extract", "--jobs", "2", "--work-dir"])
        .arg(temp.path().join("work"))
        .arg("-o")
        .arg(&out)
        .arg(&first)
        .arg(&second)
        .output()
        .unwrap();
    assert!(stale.status.success(), "{}", stderr(&stale));
    assert!(
        !lock.exists(),
        "stale lock must be removed after reclamation"
    );
}

#[test]
fn extract_deb_data_option_expands_nested_tar() {
    let temp = TestDir::new("deb-data");
    let deb_path = temp.path().join("sample.deb");
    let data_tar = build_tar(&[("usr/bin/hello", b"hello deb data\n")]);
    let data_gz = build_gzip(&data_tar, Some("data.tar"));
    fs::write(
        &deb_path,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.gz", &data_gz),
        ]),
    )
    .unwrap();
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--deb-data", "-o"])
        .arg(&out)
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(out.join("usr/bin/hello")).unwrap(),
        b"hello deb data\n"
    );
}

#[test]
fn batch_extract_deb_data_expands_multiple_debs_in_parallel() {
    let temp = TestDir::new("batch-deb-data");
    let first = temp.path().join("first.deb");
    let second = temp.path().join("second.deb");
    let first_data = build_gzip(
        &build_tar(&[("usr/bin/first", b"first deb\n")]),
        Some("data.tar"),
    );
    let second_data = build_gzip(
        &build_tar(&[("usr/bin/second", b"second deb\n")]),
        Some("data.tar"),
    );
    fs::write(
        &first,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.gz", &first_data),
        ]),
    )
    .unwrap();
    fs::write(
        &second,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.gz", &second_data),
        ]),
    )
    .unwrap();
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--deb-data", "--jobs", "2", "--work-dir"])
        .arg(temp.path().join("work"))
        .arg("-o")
        .arg(&out)
        .arg(&first)
        .arg(&second)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert!(stdout(&extract).contains("batch summary: 2 succeeded, 0 failed"));
    assert_eq!(
        fs::read(out.join("first/usr/bin/first")).unwrap(),
        b"first deb\n"
    );
    assert_eq!(
        fs::read(out.join("second/usr/bin/second")).unwrap(),
        b"second deb\n"
    );
}

#[test]
fn probe_deb_data_and_extract_deb_control() {
    let temp = TestDir::new("deb-control");
    let deb_path = temp.path().join("sample.deb");
    let data_gz = build_gzip(
        &build_tar(&[("usr/bin/hello", b"hello\n")]),
        Some("data.tar"),
    );
    let control_gz = build_gzip(
        &build_tar(&[("control", b"Package: hello\n")]),
        Some("control.tar"),
    );
    fs::write(
        &deb_path,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &control_gz),
            ("data.tar.gz", &data_gz),
        ]),
    )
    .unwrap();
    let probe = Command::new(binary())
        .args(["probe", "--deb-data", "--max-normalized-bytes", "128"])
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: deb-data"));
    assert!(stdout(&probe).contains("entries: 1"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--deb-control", "-o"])
        .arg(&out)
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(out.join("control")).unwrap(), b"Package: hello\n");
}

#[test]
fn extract_deb_data_zst_member() {
    let temp = TestDir::new("deb-data-zst");
    let deb_path = temp.path().join("sample.deb");
    let data_zst: Vec<u8> = "28 b5 2f fd 04 58 95 02 00 74 03 7a 2e 74 78 74 00 30 30 30 30 36 34 34 30 30 30 30 30 31 37 00 00 30 30 36 37 35 35 00 20 30 00 75 73 74 61 72 00 30 68 65 6c 6c 6f 20 7a 73 74 64 20 74 61 72 0a 00 09 00 da 0b e0 17 02 14 10 6f 48 0d 00 c9 01 06 d0 6a 80 63 e5 32 3b 81 22 09 25 da 26".split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect();
    fs::write(
        &deb_path,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.zst", &data_zst),
        ]),
    )
    .unwrap();
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args([
            "extract",
            "--deb-data",
            "--max-normalized-bytes",
            "128",
            "-o",
        ])
        .arg(&out)
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(out.join("z.txt")).unwrap(), b"hello zstd tar\n");
}

#[test]
fn extract_and_probe_zstd_with_dictionary_option() {
    let temp = TestDir::new("zstd-dict");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let dict = temp.path().join("dict");
    let archive = temp.path().join("dict_payload.zst");
    fs::copy(base.join("dict"), &dict).unwrap();
    fs::copy(base.join("dict_payload.zst"), &archive).unwrap();
    let probe = Command::new(binary())
        .args(["probe", "--zstd-dict"])
        .arg(&dict)
        .arg(&archive)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: zst"));
    assert!(stdout(&probe).contains("entries: 1"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--zstd-dict"])
        .arg(&dict)
        .arg("-o")
        .arg(&out)
        .arg(&archive)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(out.join("dict_payload")).unwrap(),
        b"dictionary payload from zstd with dictionary\n".repeat(20)
    );
    let zip = temp.path().join("dict_payload.zip");
    fs::copy(base.join("dict_payload.zip"), &zip).unwrap();
    let zip_out = temp.path().join("zip-out");
    let zip_extract = Command::new(binary())
        .args(["extract", "--zstd-dict"])
        .arg(&dict)
        .arg("-o")
        .arg(&zip_out)
        .arg(&zip)
        .output()
        .unwrap();
    assert!(zip_extract.status.success(), "{}", stderr(&zip_extract));
    assert_eq!(
        fs::read(zip_out.join("a.txt")).unwrap(),
        b"dictionary payload from zstd with dictionary\n".repeat(20)
    );
    let sevenz = temp.path().join("zstd_dict.7z");
    fs::copy(base.join("../sevenz/zstd_dict.7z"), &sevenz).unwrap();
    let sevenz_out = temp.path().join("sevenz-out");
    let sevenz_extract = Command::new(binary())
        .args(["extract", "--zstd-dict"])
        .arg(&dict)
        .arg("-o")
        .arg(&sevenz_out)
        .arg(&sevenz)
        .output()
        .unwrap();
    assert!(
        sevenz_extract.status.success(),
        "{}",
        stderr(&sevenz_extract)
    );
    assert_eq!(
        fs::read(sevenz_out.join("a.bin")).unwrap(),
        b"dictionary payload from zstd with dictionary\n".repeat(20)
    );
}

#[test]
fn extract_deb_data_zst_member_with_dictionary() {
    let temp = TestDir::new("deb-data-zst-dict");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let dict = base.join("dict");
    let data_zst = fs::read(base.join("deb_data.tar.zst")).unwrap();
    let deb_path = temp.path().join("sample.deb");
    fs::write(
        &deb_path,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.zst", &data_zst),
        ]),
    )
    .unwrap();
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--deb-data", "--zstd-dict"])
        .arg(&dict)
        .arg("-o")
        .arg(&out)
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(out.join("z.txt")).unwrap(),
        b"hello dict zstd deb tar\n"
    );
    let tar_zst = temp.path().join("data.tar.zst");
    fs::write(&tar_zst, &data_zst).unwrap();
    let tar_out = temp.path().join("tar-out");
    let tar_extract = Command::new(binary())
        .args(["extract", "--zstd-dict"])
        .arg(&dict)
        .arg("-o")
        .arg(&tar_out)
        .arg(&tar_zst)
        .output()
        .unwrap();
    assert!(tar_extract.status.success(), "{}", stderr(&tar_extract));
    assert_eq!(
        fs::read(tar_out.join("z.txt")).unwrap(),
        b"hello dict zstd deb tar\n"
    );
}

#[test]
fn extract_deb_data_lz4_member() {
    let temp = TestDir::new("deb-data-lz4");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/lz4");
    let data_lz4 = fs::read(base.join("deb_data.tar.lz4")).unwrap();
    let deb_path = temp.path().join("sample.deb");
    fs::write(
        &deb_path,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.lz4", &data_lz4),
        ]),
    )
    .unwrap();
    let probe = Command::new(binary())
        .args(["probe", "--deb-data"])
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("deb-data"));
    assert!(stdout(&probe).contains("entries: 1"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--deb-data", "-o"])
        .arg(&out)
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(out.join("z.txt")).unwrap(), b"hello lz4 deb tar\n");
}

#[test]
fn extract_deb_data_unix_compress_member() {
    let temp = TestDir::new("deb-data-Z");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/compress");
    let data_z = fs::read(base.join("deb_data.tar.Z")).unwrap();
    let deb_path = temp.path().join("sample.deb");
    fs::write(
        &deb_path,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.Z", &data_z),
        ]),
    )
    .unwrap();
    let probe = Command::new(binary())
        .args(["probe", "--deb-data"])
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("deb-data"));
    assert!(stdout(&probe).contains("entries: 1"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--deb-data", "-o"])
        .arg(&out)
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(out.join("z.txt")).unwrap(), b"hello Z deb tar\n");
}

#[test]
fn extract_and_verify_zip_deflate64_entry_through_cli() {
    let temp = TestDir::new("zip-deflate64");
    let path = temp.path().join("method9.zip");
    let data = vec![b'A'; 100];
    let compressed = [115u8, 28, 5, 3, 0, 0];
    fs::write(
        &path,
        build_single_method_zip(b"a100.txt", 9, &data, &compressed),
    )
    .unwrap();
    let list = Command::new(binary())
        .arg("list")
        .arg(&path)
        .output()
        .unwrap();
    assert!(list.status.success(), "{}", stderr(&list));
    assert!(stdout(&list).contains("deflate64"), "{}", stdout(&list));
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 1/1 entries"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "-o"])
        .arg(&out)
        .arg(&path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(out.join("a100.txt")).unwrap(), data);
}

#[test]
fn extract_lha_lh1_fixture_through_cli() {
    let temp = TestDir::new("lha-lh1");
    let base =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/formats/tests/fixtures/lha");
    let archive_path = base.join("level2_lh1.lzh");
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&archive_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "-o"])
        .arg(&out)
        .arg(&archive_path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(out.join("hello.txt")).unwrap(),
        fs::read(base.join("payload/hello.txt")).unwrap()
    );
    assert_eq!(
        fs::read(out.join("repeat.txt")).unwrap(),
        fs::read(base.join("payload/repeat.txt")).unwrap()
    );
    assert!(fs::read(out.join("empty.txt")).unwrap().is_empty());
}

#[test]
fn extracts_7z_bcj2_fixture_through_cli() {
    let temp = TestDir::new("7z-bcj2");
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/sevenz/bcj2.7z");
    let verify = Command::new(binary())
        .arg("verify")
        .arg(&path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 1/1 entries"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "-o"])
        .arg(&out)
        .arg(&path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    let mut expected = Vec::new();
    let mut target = 0u32;
    for i in 0..300u32 {
        expected.push(0x90);
        let rel = i.wrapping_mul(37).wrapping_sub(target);
        expected.push(0xe8);
        expected.extend_from_slice(&rel.to_le_bytes());
        for j in 0..17u32 {
            expected.push(((i * 13 + j * 7) % 251) as u8);
        }
        expected.push(0xe9);
        let rel2 = (i.wrapping_mul(53) + 7).wrapping_sub(target);
        expected.extend_from_slice(&rel2.to_le_bytes());
        for _ in 0..3 {
            expected.extend_from_slice(b"The quick brown fox jumps over the lazy dog.\n");
        }
        target = expected.len() as u32;
    }
    assert_eq!(fs::read(out.join("code.bin")).unwrap(), expected);
}

#[test]
fn extract_zstd_with_raw_content_dictionary_option() {
    let temp = TestDir::new("zstd-raw-dict");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let dict = temp.path().join("raw_dict");
    let archive = temp.path().join("raw_dict_payload.zst");
    fs::copy(base.join("raw_dict"), &dict).unwrap();
    fs::copy(base.join("raw_dict_payload.zst"), &archive).unwrap();
    let denied = Command::new(binary())
        .arg("verify")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let probe = Command::new(binary())
        .args(["probe", "--zstd-dict"])
        .arg(&dict)
        .arg(&archive)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: zst"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--zstd-dict"])
        .arg(&dict)
        .arg("-o")
        .arg(&out)
        .arg(&archive)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    let dictionary =
        b"raw content dictionary phrase: Arcty zstandard history window. 0123456789\n".repeat(70);
    let mut expected = Vec::new();
    for (index, chunk) in dictionary.chunks(128).enumerate() {
        expected.extend_from_slice(chunk);
        expected.extend_from_slice(format!("payload marker {:03}\n", index * 128).as_bytes());
    }
    expected.extend_from_slice(&dictionary[..1000]);
    expected.extend_from_slice(b"end of raw dictionary payload\n");
    assert_eq!(fs::read(out.join("raw_dict_payload")).unwrap(), expected);
}

#[test]
fn extract_deb_data_legacy_lzma_member_streams_to_tar() {
    let temp = TestDir::new("deb-data-lzma");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/lzma");
    let data_lzma = fs::read(base.join("deb_data.tar.lzma")).unwrap();
    let deb_path = temp.path().join("sample.deb");
    fs::write(
        &deb_path,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.lzma", &data_lzma),
        ]),
    )
    .unwrap();
    let probe = Command::new(binary())
        .args(["probe", "--deb-data", "--max-normalized-bytes", "128"])
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("deb-data"));
    assert!(stdout(&probe).contains("entries: 1"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args([
            "extract",
            "--deb-data",
            "--max-normalized-bytes",
            "128",
            "-o",
        ])
        .arg(&out)
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(out.join("z.txt")).unwrap(),
        b"hello lzma deb tar\n"
    );
}

#[test]
fn extract_multi_cabinet_set_with_cab_part_option() {
    let temp = TestDir::new("cab-multi");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab");
    let p1 = base.join("multi_volume.p1.cab");
    let p2 = base.join("multi_volume.p2.cab");
    let verify = Command::new(binary())
        .args(["verify", "--cab-part"])
        .arg(&p2)
        .arg(&p1)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 1/1 entries"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--cab-part"])
        .arg(&p2)
        .args(["-o"])
        .arg(&out)
        .arg(&p1)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(out.join("ones")).unwrap(), vec![1u8; 512]);
    let reversed = Command::new(binary())
        .args(["verify", "--cab-part"])
        .arg(&p1)
        .arg(&p2)
        .output()
        .unwrap();
    assert_eq!(reversed.status.code(), Some(1));
}

#[test]
fn cab_part_option_lists_set_and_rejects_invalid_combinations() {
    let temp = TestDir::new("cab-multi-cli");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab");
    let p1 = base.join("multi_volume.p1.cab");
    let p2 = base.join("multi_volume.p2.cab");
    let list = Command::new(binary())
        .args(["list", "--cab-part"])
        .arg(&p2)
        .arg(&p1)
        .output()
        .unwrap();
    assert!(list.status.success(), "{}", stderr(&list));
    assert!(stdout(&list).contains("ones"), "{}", stdout(&list));
    for args in [
        vec![
            "probe".to_owned(),
            "--cab-part".to_owned(),
            p2.display().to_string(),
            "--deb-data".to_owned(),
            p1.display().to_string(),
        ],
        vec![
            "probe".to_owned(),
            "--cab-part".to_owned(),
            p2.display().to_string(),
            p1.display().to_string(),
            p2.display().to_string(),
        ],
        vec![
            "export".to_owned(),
            "--workspace".to_owned(),
            temp.path().join("work").display().to_string(),
            "--output".to_owned(),
            temp.path().join("out").display().to_string(),
            "--cab-part".to_owned(),
            p2.display().to_string(),
        ],
    ] {
        let output = Command::new(binary()).args(&args).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn extract_deb_data_gzip_member_streams_beyond_normalized_limit() {
    let temp = TestDir::new("deb-data-gzip-stream");
    let payload = b"deb streaming gzip payload\n".repeat(1200);
    let tar = build_tar(&[("big.txt", &payload)]);
    assert!(tar.len() < u16::MAX as usize);
    let gz = build_gzip(&tar, None);
    let deb_path = temp.path().join("sample.deb");
    fs::write(
        &deb_path,
        build_cli_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b"control"),
            ("data.tar.gz", &gz),
        ]),
    )
    .unwrap();
    let probe = Command::new(binary())
        .args(["probe", "--deb-data", "--max-normalized-bytes", "128"])
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("entries: 1"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args([
            "extract",
            "--deb-data",
            "--max-normalized-bytes",
            "128",
            "-o",
        ])
        .arg(&out)
        .arg(&deb_path)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(out.join("big.txt")).unwrap(), payload);
}

#[test]
fn extract_7z_ppmd_member() {
    let temp = TestDir::new("sevenz-ppmd");
    let archive =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/sevenz/ppmd.7z");
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: 7z"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "-o"])
        .arg(&out)
        .arg(&archive)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    let expected_binary: Vec<u8> = (0..2000usize)
        .map(|i| ((i * 37 + 11) & 255) as u8)
        .collect();
    assert_eq!(fs::read(out.join("binary.bin")).unwrap(), expected_binary);
    assert_eq!(
        fs::read(out.join("repeat.txt")).unwrap(),
        b"arcty 7z ppmd fixture line\n".repeat(300)
    );
}

#[test]
fn extract_multi_volume_rar_with_rar_part_option() {
    let temp = TestDir::new("rar-multi");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/rar");
    let p1 = base.join("rar5_multi.part1.rar");
    let p2 = base.join("rar5_multi.part2.rar");
    let verify = Command::new(binary())
        .args(["verify", "--rar-part"])
        .arg(&p2)
        .arg(&p1)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("verified 1/1 entries"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--rar-part"])
        .arg(&p2)
        .args(["-o"])
        .arg(&out)
        .arg(&p1)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    let expected: Vec<u8> = (0..3000usize)
        .map(|i| ((i * 37 + 11) & 255) as u8)
        .collect();
    assert_eq!(fs::read(out.join("big.bin")).unwrap(), expected);
    let reversed = Command::new(binary())
        .args(["verify", "--rar-part"])
        .arg(&p1)
        .arg(&p2)
        .output()
        .unwrap();
    assert_eq!(reversed.status.code(), Some(1));
    let combined = Command::new(binary())
        .args(["verify", "--cab-part"])
        .arg(&p2)
        .arg("--rar-part")
        .arg(&p2)
        .arg(&p1)
        .output()
        .unwrap();
    assert_eq!(combined.status.code(), Some(2));
}

#[test]
fn extract_lha_level3_member() {
    let temp = TestDir::new("lha-level3");
    let base =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/formats/tests/fixtures/lha");
    let archive = base.join("level3_lh5.lzh");
    let probe = Command::new(binary())
        .arg("probe")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(probe.status.success(), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("format: lha"));
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "-o"])
        .arg(&out)
        .arg(&archive)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(out.join("dir/repeat.txt")).unwrap(),
        fs::read(base.join("payload/repeat.txt")).unwrap()
    );
}

#[test]
fn extract_7z_aes_data_and_header_with_password() {
    let temp = TestDir::new("sevenz-aes");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/sevenz");
    for name in ["encrypted_data.7z", "encrypted_header.7z"] {
        let archive = base.join(name);
        let out = temp.path().join(name.trim_end_matches(".7z"));
        let extract = Command::new(binary())
            .args(["extract", "--password", "secret", "-o"])
            .arg(&out)
            .arg(&archive)
            .output()
            .unwrap();
        assert!(extract.status.success(), "{name}: {}", stderr(&extract));
        assert_eq!(
            fs::read(out.join("alpha.txt")).unwrap(),
            b"hello, 7z! Copy method stores these bytes verbatim.\n"
        );
        assert_eq!(fs::read(out.join("beta.txt")).unwrap().len(), 123);
        let wrong = Command::new(binary())
            .args(["verify", "--password", "wrong"])
            .arg(&archive)
            .output()
            .unwrap();
        assert_eq!(wrong.status.code(), Some(1), "{name}: {}", stderr(&wrong));
    }
}

#[test]
fn extract_split_mszip_cabinet_parts_with_repeated_cab_part() {
    let temp = TestDir::new("cab-split-mszip");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/cab");
    let mut command = Command::new(binary());
    command.args(["extract", "-o"]);
    command.arg(temp.path().join("out"));
    command.arg(base.join("split_mszip.part1.cab"));
    for index in 2..=5 {
        command.arg("--cab-part");
        command.arg(base.join(format!("split_mszip.part{index}.cab")));
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let out = temp.path().join("out");
    let expected = [
        ("small1.bin", 2000usize, 0x12d6_7cbd),
        ("small2.bin", 8000, 0x7ae7_cac3),
        ("medium1.bin", 40000, 0x6194_fa6f),
        ("medium2.bin", 50000, 0xc761_e509),
        ("small3.bin", 128, 0xb224_feb2),
        ("medium3.bin", 40000, 0x1884_4346),
    ];
    for (name, length, crc) in expected {
        let data = fs::read(out.join(name)).unwrap();
        assert_eq!(data.len(), length, "{name}");
        let computed = {
            let mut crc = 0xFFFF_FFFFu32;
            for &byte in &data {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0xEDB8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            !crc
        };
        assert_eq!(computed, crc, "{name}");
    }
}

#[test]
fn extract_lha_lh2_member() {
    let temp = TestDir::new("lha-lh2");
    let base =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/formats/tests/fixtures/lha");
    let archive = base.join("level2_lh2.lzh");
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "-o"])
        .arg(&out)
        .arg(&archive)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(
        fs::read(out.join("repeat.txt")).unwrap(),
        fs::read(base.join("payload/repeat.txt")).unwrap()
    );
}

#[test]
fn extract_compressed_multi_volume_rar_with_rar_part() {
    let temp = TestDir::new("rar-multi-compressed");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/rar");
    let p1 = base.join("multi_compressed.part1.rar");
    let p2 = base.join("multi_compressed.part2.rar");
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "--rar-part"])
        .arg(&p2)
        .args(["-o"])
        .arg(&out)
        .arg(&p1)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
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
    assert_eq!(fs::read(out.join("payload.bin")).unwrap(), expected);
}

#[test]
fn extract_lha_lh3_member() {
    let temp = TestDir::new("lha-lh3");
    let base =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/formats/tests/fixtures/lha");
    let archive = base.join("level2_lh3.lzh");
    let out = temp.path().join("out");
    let extract = Command::new(binary())
        .args(["extract", "-o"])
        .arg(&out)
        .arg(&archive)
        .output()
        .unwrap();
    assert!(extract.status.success(), "{}", stderr(&extract));
    assert_eq!(fs::read(out.join("match.txt")).unwrap(), b"AAAABBBB");
}
