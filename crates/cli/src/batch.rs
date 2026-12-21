//! Multi-input and directory batch execution for the CLI.
//!
//! Input files are expanded deterministically. In batch mode (more than one
//! input, or a directory input), archives run on a bounded worker pool and each
//! archive receives a unique output subdirectory under `-o/--output`.
//! Per-archive extraction remains sequential to avoid nested oversubscription.

use std::collections::HashSet;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use arcty_archive::{
    Archive, CancelToken, ExtractionControl, LegacyNameEncoding, VerificationOutcome,
};

use crate::args::{Command, Options};
use crate::commands::{effective_jobs, index_limits, plan_options, selection};

#[derive(Debug, Clone)]
pub(crate) struct BatchItem {
    pub(crate) path: PathBuf,
    pub(crate) label: String,
    pub(crate) output_subdir: PathBuf,
}

#[derive(Debug)]
struct BatchOutcome {
    output: String,
    failed: bool,
}

pub(crate) fn is_batch(options: &Options) -> bool {
    options.inputs.len() > 1 || options.inputs.iter().any(|path| path.is_dir())
}

fn absolute_lexical(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn excluded(path: &Path, excluded_roots: &[PathBuf]) -> bool {
    let absolute = absolute_lexical(path);
    excluded_roots.iter().any(|root| absolute.starts_with(root))
}

fn walk_directory(
    directory: &Path,
    root: &Path,
    excluded_roots: &[PathBuf],
    out: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("could not read directory {}: {error}", directory.display()))?;
    let mut paths = Vec::new();
    for entry in entries {
        paths.push(
            entry
                .map_err(|error| format!("could not read directory entry: {error}"))?
                .path(),
        );
    }
    paths.sort();
    for path in paths {
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("could not inspect {}: {error}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            walk_directory(&path, root, excluded_roots, out)?;
        } else if metadata.is_file() && !excluded(&path, excluded_roots) {
            let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.push((path, relative));
        }
    }
    Ok(())
}

fn strip_archive_suffix(relative: &Path) -> PathBuf {
    let mut path = relative.to_path_buf();
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut stem = name.as_str();
    for suffix in [
        ".tar.gz", ".tar.lz4", ".tar.bz2", ".tar.xz", ".tar.zst", ".cpio.gz", ".tlz4", ".taz",
        ".tgz", ".zip", ".jar", ".apk", ".tar", ".gz", ".lz4", ".lha", ".lzh", ".7z", ".rar",
        ".ar", ".deb", ".a", ".cpio", ".newc",
    ] {
        if let Some(trimmed) = stem.strip_suffix(suffix) {
            stem = trimmed;
            break;
        }
    }
    if stem.is_empty() || stem == "." || stem == ".." {
        stem = "archive";
    }
    path.set_file_name(stem);
    path
}

fn unique_output_subdir(base: PathBuf, used: &mut HashSet<PathBuf>) -> PathBuf {
    if used.insert(base.clone()) {
        return base;
    }
    let parent = base.parent().map(Path::to_path_buf).unwrap_or_default();
    let name = base
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_owned());
    for suffix in 2u64.. {
        let candidate = parent.join(format!("{name}-{suffix}"));
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!("unbounded suffix loop")
}

pub(crate) fn expand_inputs(options: &Options) -> Result<Vec<BatchItem>, String> {
    let mut excluded_roots = Vec::new();
    if let Some(output) = &options.output {
        excluded_roots.push(absolute_lexical(output));
    }
    if let Some(work) = &options.work_dir {
        excluded_roots.push(absolute_lexical(work));
    }
    let mut discovered: Vec<(PathBuf, PathBuf)> = Vec::new();
    for input in &options.inputs {
        let metadata = fs::symlink_metadata(input)
            .map_err(|error| format!("could not inspect input {}: {error}", input.display()))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("input is a symbolic link: {}", input.display()));
        }
        if metadata.is_dir() {
            let mut found = Vec::new();
            walk_directory(input, input, &excluded_roots, &mut found)?;
            if found.is_empty() {
                return Err(format!("no regular files found under {}", input.display()));
            }
            discovered.extend(found);
        } else if metadata.is_file() {
            discovered.push((
                input.clone(),
                input
                    .file_name()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| input.clone()),
            ));
        } else {
            return Err(format!(
                "input is not a regular file or directory: {}",
                input.display()
            ));
        }
    }
    let mut used = HashSet::new();
    let mut items = Vec::with_capacity(discovered.len());
    for (path, relative) in discovered {
        let base = strip_archive_suffix(&relative);
        let output_subdir = unique_output_subdir(base, &mut used);
        items.push(BatchItem {
            label: path.display().to_string(),
            path,
            output_subdir,
        });
    }
    Ok(items)
}

fn format_list(archive: &Archive, options: &Options) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<5} {:<10} {:>12} {:<10} NAME\n",
        "ID", "METHOD", "SIZE", "CRC32"
    ));
    let page_size = options.page_size;
    let legacy = options.legacy.then_some(LegacyNameEncoding::Windows31J);
    let mut offset = 0usize;
    loop {
        let page = archive.list_with_legacy(offset, page_size, legacy);
        if page.entries.is_empty() && page.offset == 0 {
            out.push_str("(no entries)\n");
        }
        for entry in &page.entries {
            let size = entry
                .uncompressed_size
                .map_or_else(|| "-".to_owned(), |size| size.to_string());
            let crc = entry
                .crc32
                .map_or_else(|| "-".to_owned(), |crc| format!("{crc:08X}"));
            let mut markers = String::new();
            if entry.kind == arcty_archive::EntryKind::Directory {
                markers.push_str(" [dir]");
            }
            if entry.encrypted {
                markers.push_str(" [encrypted]");
            }
            if entry.unicode_path.is_some() && entry.name != entry.raw_name {
                markers.push_str(" [unicode-path]");
            }
            if !matches!(
                entry.kind,
                arcty_archive::EntryKind::File | arcty_archive::EntryKind::Directory
            ) {
                markers.push_str(" [not-a-regular-file]");
            }
            out.push_str(&format!(
                "{:<5} {:<10} {:>12} {:<10} {}{}\n",
                entry.id.0, entry.method, size, crc, entry.name, markers
            ));
        }
        match page.next_offset {
            Some(next) => offset = next,
            None => break,
        }
    }
    out
}

fn format_verify(report: &arcty_archive::VerificationReport) -> (String, bool) {
    let mut out = String::new();
    let mut verified = 0usize;
    let mut no_integrity = 0usize;
    let mut failed = false;
    for entry in &report.entries {
        match &entry.outcome {
            VerificationOutcome::Verified { bytes } => {
                verified += 1;
                out.push_str(&format!(
                    "[verified] #{} {} ({bytes} bytes)\n",
                    entry.id.0, entry.path
                ));
            }
            VerificationOutcome::Mismatch { failure } => {
                failed = true;
                out.push_str(&format!(
                    "[mismatch] #{} {}: {failure}\n",
                    entry.id.0, entry.path
                ));
            }
            VerificationOutcome::NoIntegrityInformation => {
                no_integrity += 1;
                out.push_str(&format!(
                    "[no integrity info] #{} {}\n",
                    entry.id.0, entry.path
                ));
            }
            VerificationOutcome::NotChecked { reason } => {
                failed = true;
                out.push_str(&format!(
                    "[not checked] #{} {}: {reason}\n",
                    entry.id.0, entry.path
                ));
            }
        }
    }
    out.push_str(&format!(
        "verified {verified}/{} entries\n",
        report.entries.len()
    ));
    if no_integrity > 0 {
        out.push_str(&format!(
            "no integrity information for {no_integrity}/{} entries (structure and sizes checked)\n",
            report.entries.len()
        ));
    }
    (out, failed)
}

fn run_one(command: Command, item: &BatchItem, options: &Options) -> BatchOutcome {
    let limits = index_limits(options);
    match command {
        Command::Probe
            if options.deb_data || options.deb_control || options.zstd_dict.is_some() =>
        {
            match crate::commands::open_archive(&item.path, options) {
                Ok(archive) => {
                    let mut out = format!(
                        "format: {}\nentries: {}\n",
                        archive.format(),
                        archive.entry_count()
                    );
                    for warning in archive.warnings() {
                        out.push_str(&format!("warning: {warning}\n"));
                    }
                    BatchOutcome {
                        output: out,
                        failed: false,
                    }
                }
                Err(error) => BatchOutcome {
                    output: format!("probe failed: {error}\n"),
                    failed: true,
                },
            }
        }
        Command::Probe => match Archive::probe_file_with_index_limits(&item.path, &limits) {
            Ok(report) => {
                let mut out = format!(
                    "format: {}\nentries: {}\n",
                    report.format, report.entry_count
                );
                for warning in report.warnings {
                    out.push_str(&format!("warning: {warning}\n"));
                }
                BatchOutcome {
                    output: out,
                    failed: false,
                }
            }
            Err(error) => BatchOutcome {
                output: format!("probe failed: {error}\n"),
                failed: true,
            },
        },
        Command::List => match crate::commands::open_archive(&item.path, options) {
            Ok(archive) => BatchOutcome {
                output: format_list(&archive, options),
                failed: false,
            },
            Err(error) => BatchOutcome {
                output: format!("open failed: {error}\n"),
                failed: true,
            },
        },
        Command::Verify => {
            let archive = match crate::commands::open_archive(&item.path, options) {
                Ok(archive) => archive,
                Err(error) => {
                    return BatchOutcome {
                        output: format!("open failed: {error}\n"),
                        failed: true,
                    }
                }
            };
            let plan = match archive.plan(selection(options), &plan_options(options)) {
                Ok(plan) => plan,
                Err(error) => {
                    return BatchOutcome {
                        output: format!("plan failed: {error}\n"),
                        failed: true,
                    }
                }
            };
            let token = CancelToken::new();
            match archive.verify_with_cancel(&plan, &token) {
                Ok(report) => {
                    let (output, failed) = format_verify(&report);
                    BatchOutcome { output, failed }
                }
                Err(error) => BatchOutcome {
                    output: format!("verify failed: {error}\n"),
                    failed: true,
                },
            }
        }
        Command::Extract => {
            let Some(output_root) = &options.output else {
                return BatchOutcome {
                    output: "extract requires --output <DIR>\n".to_owned(),
                    failed: true,
                };
            };
            let archive = match crate::commands::open_archive(&item.path, options) {
                Ok(archive) => archive,
                Err(error) => {
                    return BatchOutcome {
                        output: format!("open failed: {error}\n"),
                        failed: true,
                    }
                }
            };
            let plan = match archive.plan(selection(options), &plan_options(options)) {
                Ok(plan) => plan,
                Err(error) => {
                    return BatchOutcome {
                        output: format!("plan failed: {error}\n"),
                        failed: true,
                    }
                }
            };
            let control = ExtractionControl::for_plan(&plan);
            let workspace_base = options.work_dir.clone().unwrap_or_else(std::env::temp_dir);
            let result = match archive.extract_with_control(&plan, &workspace_base, &control) {
                Ok(result) => result,
                Err(error) => {
                    return BatchOutcome {
                        output: format!("extract failed: {error}\n"),
                        failed: true,
                    }
                }
            };
            let destination = output_root.join(&item.output_subdir);
            let report = result.export_to(&destination);
            let mut out = format!("destination: {}\n", destination.display());
            for export_item in &report.items {
                match &export_item.status {
                    arcty_archive::ExportStatus::Saved => {
                        out.push_str(&format!(
                            "[saved] #{} {}\n",
                            export_item.id.0, export_item.path
                        ));
                    }
                    arcty_archive::ExportStatus::NotSaved { reason } => {
                        out.push_str(&format!(
                            "[not saved] #{} {}: {reason}\n",
                            export_item.id.0, export_item.path
                        ));
                    }
                    arcty_archive::ExportStatus::Unknown { reason } => {
                        out.push_str(&format!(
                            "[unknown] #{} {}: {reason}\n",
                            export_item.id.0, export_item.path
                        ));
                    }
                    arcty_archive::ExportStatus::Cancelled => {
                        out.push_str(&format!(
                            "[cancelled] #{} {}\n",
                            export_item.id.0, export_item.path
                        ));
                    }
                }
            }
            let complete = report.is_complete();
            out.push_str(&format!(
                "exported {}/{} files\n",
                report.saved_count(),
                report.items.len()
            ));
            BatchOutcome {
                output: out,
                failed: !complete,
            }
        }
        Command::Export => BatchOutcome {
            output: "internal error: export in batch mode\n".to_owned(),
            failed: true,
        },
    }
}

/// Cross-process lock for a batch extraction output root. The lock file is
/// created atomically with `create_new`; it is removed on drop. A process that
/// is killed cannot run Drop, so a stale lock must be removed manually.
struct BatchOutputLock {
    path: PathBuf,
    _file: fs::File,
}

impl Drop for BatchOutputLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn lock_pid(path: &Path) -> Option<u32> {
    let text = fs::read_to_string(path).ok()?;
    text.lines()
        .find_map(|line| line.trim().strip_prefix("pid=")?.trim().parse::<u32>().ok())
}

fn process_is_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        use std::process::{Command, Stdio};
        match Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(output) if output.status.success() => true,
            Ok(output) => {
                let message = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
                // Only reclaim when the OS explicitly says the PID does not
                // exist. Permission errors and unknown failures stay locked.
                !message.contains("no such process")
            }
            Err(_) => true,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

fn try_create_lock(path: &Path) -> Result<fs::File, std::io::Error> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn acquire_output_lock(output: &Path) -> Result<BatchOutputLock, String> {
    fs::create_dir_all(output).map_err(|error| {
        format!(
            "could not create output directory {}: {error}",
            output.display()
        )
    })?;
    let path = output.join(".arcty-batch.lock");
    let mut file = match try_create_lock(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let stale = lock_pid(&path).is_some_and(|pid| !process_is_alive(pid));
            if stale {
                let _ = fs::remove_file(&path);
                match try_create_lock(&path) {
                    Ok(file) => file,
                    Err(retry_error) if retry_error.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(format!(
                            "output directory {} is already locked by another batch process ({})",
                            output.display(),
                            path.display()
                        ));
                    }
                    Err(retry_error) => {
                        return Err(format!(
                            "could not create batch lock {}: {retry_error}",
                            path.display()
                        ));
                    }
                }
            } else {
                return Err(format!(
                    "output directory {} is already locked by another batch process (remove {} if the previous process crashed)",
                    output.display(),
                    path.display()
                ));
            }
        }
        Err(error) => {
            return Err(format!(
                "could not create batch lock {}: {error}",
                path.display()
            ));
        }
    };
    let _ = writeln!(file, "pid={}", std::process::id());
    Ok(BatchOutputLock { path, _file: file })
}

pub(crate) fn run(command: Command, options: &Options) -> u8 {
    let items = match expand_inputs(options) {
        Ok(items) => items,
        Err(error) => {
            eprintln!("batch input error: {error}");
            return 1;
        }
    };
    let _output_lock = if command == Command::Extract {
        let Some(output) = options.output.as_deref() else {
            eprintln!("batch extract requires --output <DIR>");
            return 1;
        };
        match acquire_output_lock(output) {
            Ok(lock) => Some(lock),
            Err(error) => {
                eprintln!("batch output lock error: {error}");
                return 1;
            }
        }
    } else {
        None
    };
    let jobs = effective_jobs(options).min(items.len().max(1));
    let results: Vec<Mutex<Option<BatchOutcome>>> =
        items.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::SeqCst);
                let Some(item) = items.get(index) else {
                    break;
                };
                let outcome = run_one(command, item, options);
                *results[index].lock().unwrap() = Some(outcome);
            });
        }
    });
    let mut failed = 0usize;
    for (index, item) in items.iter().enumerate() {
        println!("== [{}/{}] {} ==", index + 1, items.len(), item.label);
        let outcome = results[index]
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| BatchOutcome {
                output: "worker produced no result\n".to_owned(),
                failed: true,
            });
        print!("{}", outcome.output);
        if outcome.failed {
            failed += 1;
        }
    }
    println!(
        "batch summary: {} succeeded, {} failed",
        items.len() - failed,
        failed
    );
    if failed == 0 {
        0
    } else {
        1
    }
}
