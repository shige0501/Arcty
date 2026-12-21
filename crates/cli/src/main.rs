use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use arcty_archive::{
    Archive, ArchiveError, CancelToken, CompletedFile, EntryId, ErrorKind, ExportReport,
    ExportStatus, ExtractionControl, ExtractionResult, LegacyNameEncoding, PlanOptions,
    SafeRelativePath, Selection, VerificationOutcome,
};

const HELP: &str = "\
Arcty - portable archive extraction library CLI

USAGE:
  arcty probe  <archive>
  arcty list   <archive> [--page-size <1..=500>] [--legacy windows-31j]
  arcty verify <archive> [--entry <ID>]... [--legacy windows-31j]
  arcty extract <archive> --output <DIR> [--entry <ID>]... [--legacy windows-31j] [--work-dir <DIR>]
  arcty export --workspace <DIR> --output <DIR>
  arcty --help

COMMANDS:
  probe    Validate the complete archive structure and report its format.
  list     List entries with session-local IDs, method, declared size and CRC-32.
  verify   Decode selected entries without writing files and report integrity per entry.
  extract  Extract selected entries into a private workspace, then export them without overwriting.
  export   Resume an incomplete export from a retained workspace without re-extracting.

OPTIONS:
  --entry <ID>       Select an entry ID from `list`; may be repeated or comma-separated. Default: all files.
  --legacy <ENC>     Explicitly decode unflagged non-ASCII names. Supported: windows-31j.
  --output <DIR>     External destination for `extract` or `export`. Existing files are never overwritten.
  --work-dir <DIR>   Base for the private extraction workspace (default: system temporary directory).
  --workspace <DIR>  Retained workspace path printed by an incomplete `extract` (for `export`).
  --page-size <N>    Entries per list page (default: 100, maximum: 500).
  -h, --help         Show this help.

FORMATS:
  .zip .jar .apk     ZIP32 Store/Deflate (JAR/APK are classified ZIP containers)
  .tar               ustar, GNU longname/longlink, pax path/size
  .gz .tar.gz .tgz   GZIP members; tar.gz/tgz are decoded as TAR inside GZIP
  .lzh .lha          LHA header levels 0-2, methods -lh0-, -lh5-, -lh6-, -lh7-
  .7z                Copy, LZMA and LZMA2, plain/encoded headers, solid folders
  .rar .partNN.rar   RAR5 plaintext headers and Store entries only; compressed,
                     encrypted, solid or split extraction is refused explicitly
  .rar (RAR4)        identified and refused explicitly

EXIT STATUS:
  0  success (all selected entries verified/exported)
  1  operational error, verification mismatch, or incomplete export (workspace retained)
  2  invalid command line
  130  interrupted by Ctrl-C during verification, extraction, or export
";

fn main() -> ExitCode {
    ExitCode::from(run())
}

fn run() -> u8 {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.is_empty() || args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print!("{HELP}");
        return if args.is_empty() { 2 } else { 0 };
    }
    let command = match Command::parse(&args[0]) {
        Ok(command) => command,
        Err(message) => return usage_error(&message),
    };
    let options = match parse_options(args.into_iter().skip(1)) {
        Ok(options) => options,
        Err(message) => return usage_error(&message),
    };
    if command == Command::Export {
        let Some(workspace) = options.workspace.clone() else {
            return usage_error("export requires --workspace <DIR>");
        };
        let Some(output) = options.output.clone() else {
            return usage_error("export requires --output <DIR>");
        };
        if options.archive.is_some()
            || options.work_dir.is_some()
            || !options.entries.is_empty()
            || options.legacy
        {
            return usage_error("export accepts only --workspace and --output");
        }
        return cmd_resume_export(&workspace, &output);
    }
    let Some(archive_path) = options.archive.clone() else {
        return usage_error("an archive path is required");
    };
    match command {
        Command::Probe => {
            if options.output.is_some()
                || options.work_dir.is_some()
                || options.workspace.is_some()
                || !options.entries.is_empty()
                || options.legacy
            {
                return usage_error("probe accepts only an archive path");
            }
            cmd_probe(&archive_path)
        }
        Command::List => {
            if options.output.is_some()
                || options.work_dir.is_some()
                || options.workspace.is_some()
                || !options.entries.is_empty()
            {
                return usage_error(
                    "list accepts only --page-size and --legacy (and an archive path)",
                );
            }
            cmd_list(
                &archive_path,
                options.page_size,
                options.legacy.then_some(LegacyNameEncoding::Windows31J),
            )
        }
        Command::Verify => {
            if options.output.is_some() || options.work_dir.is_some() || options.workspace.is_some()
            {
                return usage_error("verify does not accept --output, --work-dir or --workspace");
            }
            cmd_verify(&archive_path, &options)
        }
        Command::Extract => {
            let Some(output) = options.output.clone() else {
                return usage_error("extract requires --output <DIR>");
            };
            if options.workspace.is_some() {
                return usage_error("extract does not accept --workspace; use `export` to resume");
            }
            cmd_extract(&archive_path, &output, &options)
        }
        Command::Export => usage_error("internal error: export command was not dispatched"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Probe,
    List,
    Verify,
    Extract,
    Export,
}

impl Command {
    fn parse(value: &OsString) -> Result<Self, String> {
        match value.to_str() {
            Some("probe") => Ok(Self::Probe),
            Some("list") => Ok(Self::List),
            Some("verify") => Ok(Self::Verify),
            Some("extract") => Ok(Self::Extract),
            Some("export") => Ok(Self::Export),
            Some(other) => Err(format!("unknown command: {other}")),
            None => Err("command is not valid UTF-8".to_owned()),
        }
    }
}

#[derive(Debug, Clone)]
struct Options {
    archive: Option<PathBuf>,
    output: Option<PathBuf>,
    work_dir: Option<PathBuf>,
    workspace: Option<PathBuf>,
    entries: Vec<EntryId>,
    legacy: bool,
    page_size: usize,
}

fn parse_options(args: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut options = Options {
        archive: None,
        output: None,
        work_dir: None,
        workspace: None,
        entries: Vec::new(),
        legacy: false,
        page_size: 100,
    };
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--output") => {
                let value = args.next().ok_or("--output requires a directory")?;
                options.output = Some(PathBuf::from(value));
            }
            Some("--work-dir") => {
                let value = args.next().ok_or("--work-dir requires a directory")?;
                options.work_dir = Some(PathBuf::from(value));
            }
            Some("--workspace") => {
                let value = args.next().ok_or("--workspace requires a directory")?;
                options.workspace = Some(PathBuf::from(value));
            }
            Some("--entry") => {
                let value = args.next().ok_or("--entry requires an ID")?;
                let value = value.to_str().ok_or("--entry ID is not valid UTF-8")?;
                for part in value.split(',') {
                    let id: u32 = part
                        .trim()
                        .parse()
                        .map_err(|_| format!("invalid entry ID: {part:?}"))?;
                    options.entries.push(EntryId(id));
                }
            }
            Some("--legacy") => {
                let value = args.next().ok_or("--legacy requires an encoding name")?;
                let value = value
                    .to_str()
                    .ok_or("--legacy encoding is not valid UTF-8")?;
                if value.eq_ignore_ascii_case("windows-31j") || value.eq_ignore_ascii_case("cp932")
                {
                    options.legacy = true;
                } else {
                    return Err(format!("unsupported legacy encoding: {value}"));
                }
            }
            Some("--page-size") => {
                let value = args.next().ok_or("--page-size requires a number")?;
                let value = value.to_str().ok_or("--page-size is not valid UTF-8")?;
                let size: usize = value
                    .parse()
                    .map_err(|_| format!("invalid page size: {value:?}"))?;
                if !(1..=500).contains(&size) {
                    return Err("--page-size must be between 1 and 500".to_owned());
                }
                options.page_size = size;
            }
            Some(value) if value.starts_with('-') => {
                return Err(format!("unknown option: {value}"));
            }
            _ => {
                if options.archive.is_some() {
                    return Err("unexpected extra positional argument".to_owned());
                }
                options.archive = Some(PathBuf::from(arg));
            }
        }
    }
    Ok(options)
}

fn usage_error(message: &str) -> u8 {
    eprintln!("error: {message}");
    eprintln!("run `arcty --help` for usage");
    2
}

fn cmd_probe(archive_path: &std::path::Path) -> u8 {
    match Archive::probe_file(archive_path) {
        Ok(report) => {
            println!("format: {}", report.format);
            println!("entries: {}", report.entry_count);
            for warning in report.warnings {
                println!("warning: {warning}");
            }
            0
        }
        Err(error) => {
            eprintln!("probe failed: {error}");
            1
        }
    }
}

fn cmd_list(
    archive_path: &std::path::Path,
    page_size: usize,
    legacy: Option<LegacyNameEncoding>,
) -> u8 {
    let archive = match Archive::open_file(archive_path) {
        Ok(archive) => archive,
        Err(error) => {
            eprintln!("open failed: {error}");
            return 1;
        }
    };
    println!(
        "{:<5} {:<10} {:>12} {:<10} NAME",
        "ID", "METHOD", "SIZE", "CRC32"
    );
    let mut offset = 0usize;
    loop {
        let page = archive.list_with_legacy(offset, page_size, legacy);
        if page.entries.is_empty() && page.offset == 0 {
            println!("(no entries)");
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
            println!(
                "{:<5} {:<10} {:>12} {:<10} {}{}",
                entry.id.0, entry.method, size, crc, entry.name, markers
            );
        }
        match page.next_offset {
            Some(next) => offset = next,
            None => break,
        }
    }
    0
}

fn plan_options(options: &Options) -> PlanOptions {
    PlanOptions {
        legacy_name_encoding: options.legacy.then_some(LegacyNameEncoding::Windows31J),
        ..PlanOptions::default()
    }
}

fn selection(options: &Options) -> Selection {
    if options.entries.is_empty() {
        Selection::All
    } else {
        Selection::Ids(options.entries.clone())
    }
}

fn install_cancel_handler(callback: impl Fn() + Send + 'static) {
    if let Err(error) = ctrlc::set_handler(callback) {
        eprintln!("warning: could not install Ctrl-C handler: {error}");
    }
}

fn cmd_verify(archive_path: &std::path::Path, options: &Options) -> u8 {
    let archive = match Archive::open_file(archive_path) {
        Ok(archive) => archive,
        Err(error) => {
            eprintln!("open failed: {error}");
            return 1;
        }
    };
    let plan = match archive.plan(selection(options), &plan_options(options)) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("plan failed: {error}");
            return 1;
        }
    };
    let token = CancelToken::new();
    let handler_token = token.clone();
    install_cancel_handler(move || handler_token.cancel());
    let report = match archive.verify_with_cancel(&plan, &token) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("verify failed: {error}");
            return if is_cancelled(&error) { 130 } else { 1 };
        }
    };
    let mut verified = 0usize;
    let mut no_integrity = 0usize;
    let mut failed = false;
    for entry in &report.entries {
        match &entry.outcome {
            VerificationOutcome::Verified { bytes } => {
                verified += 1;
                println!("[verified] #{} {} ({bytes} bytes)", entry.id.0, entry.path);
            }
            VerificationOutcome::Mismatch { failure } => {
                failed = true;
                println!("[mismatch] #{} {}: {failure}", entry.id.0, entry.path);
            }
            VerificationOutcome::NoIntegrityInformation => {
                no_integrity += 1;
                println!("[no integrity info] #{} {}", entry.id.0, entry.path);
            }
            VerificationOutcome::NotChecked { reason } => {
                failed = true;
                println!("[not checked] #{} {}: {reason}", entry.id.0, entry.path);
            }
        }
    }
    println!("verified {verified}/{} entries", report.entries.len());
    if no_integrity > 0 {
        println!(
            "no integrity information for {no_integrity}/{} entries (structure and sizes checked)",
            report.entries.len()
        );
    }
    if failed {
        1
    } else {
        0
    }
}

fn cmd_extract(archive_path: &std::path::Path, output: &std::path::Path, options: &Options) -> u8 {
    let archive = match Archive::open_file(archive_path) {
        Ok(archive) => archive,
        Err(error) => {
            eprintln!("open failed: {error}");
            return 1;
        }
    };
    let plan = match archive.plan(selection(options), &plan_options(options)) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("plan failed: {error}");
            return 1;
        }
    };
    let control = ExtractionControl::for_plan(&plan);
    let export_token = CancelToken::new();
    let handler_control = control.clone();
    let handler_export = export_token.clone();
    install_cancel_handler(move || {
        let _ = handler_control.cancel();
        handler_export.cancel();
    });
    let workspace_base = options.work_dir.clone().unwrap_or_else(std::env::temp_dir);
    let result = match archive.extract_with_control(&plan, &workspace_base, &control) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("extract failed: {error}");
            return if is_cancelled(&error) { 130 } else { 1 };
        }
    };
    let report = result.export_to_with_cancel(output, &export_token);
    finish_extract_export(result, report, output, &export_token)
}

fn emit_export_items(report: &ExportReport) {
    for item in &report.items {
        match &item.status {
            ExportStatus::Saved => println!("[saved] #{} {}", item.id.0, item.path),
            ExportStatus::NotSaved { reason } => {
                eprintln!("[not saved] #{} {}: {reason}", item.id.0, item.path);
            }
            ExportStatus::Unknown { reason } => {
                eprintln!("[unknown] #{} {}: {reason}", item.id.0, item.path);
            }
            ExportStatus::Cancelled => {
                eprintln!("[cancelled] #{} {}", item.id.0, item.path);
            }
        }
    }
}

fn finish_extract_export(
    result: ExtractionResult,
    report: ExportReport,
    output: &std::path::Path,
    export_token: &CancelToken,
) -> u8 {
    emit_export_items(&report);
    if report.is_complete() {
        println!(
            "exported {}/{} files",
            report.items.len(),
            report.items.len()
        );
        return 0;
    }
    let cancelled = report.cancelled_count() > 0 || export_token.is_cancelled();
    let workspace_path = result.workspace().path().to_path_buf();
    if let Err(error) = write_manifest(&workspace_path, result.files()) {
        eprintln!(
            "export {}: {}/{} files saved; could not retain workspace for retry: {error}",
            if cancelled { "cancelled" } else { "incomplete" },
            report.saved_count(),
            report.items.len()
        );
        return if cancelled { 130 } else { 1 };
    }
    let (kept, _) = result.preserve();
    report_retained_workspace(&kept, output, &report, cancelled);
    if cancelled {
        130
    } else {
        1
    }
}

fn report_retained_workspace(
    workspace: &std::path::Path,
    output: &std::path::Path,
    report: &ExportReport,
    cancelled: bool,
) {
    if cancelled {
        eprintln!(
            "export cancelled: {}/{} files saved",
            report.saved_count(),
            report.items.len()
        );
    } else {
        eprintln!(
            "export incomplete: {}/{} files saved; existing files were not overwritten",
            report.saved_count(),
            report.items.len()
        );
    }
    eprintln!("workspace retained at {}", workspace.display());
    eprintln!(
        "retry: arcty export --workspace \"{}\" --output \"{}\"",
        workspace.display(),
        output.display()
    );
}

fn cmd_resume_export(workspace: &std::path::Path, output: &std::path::Path) -> u8 {
    let files = match read_manifest(workspace) {
        Ok(files) => files,
        Err(error) => {
            eprintln!("export resume failed: {error}");
            return 1;
        }
    };
    let result = match ExtractionResult::from_existing_workspace(workspace.to_path_buf(), files) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("export resume failed: {error}");
            return 1;
        }
    };
    let export_token = CancelToken::new();
    let handler_token = export_token.clone();
    install_cancel_handler(move || handler_token.cancel());
    let report = result.export_to_with_cancel(output, &export_token);
    emit_export_items(&report);
    if report.is_complete() {
        println!(
            "exported {}/{} files",
            report.items.len(),
            report.items.len()
        );
        return 0;
    }
    let cancelled = report.cancelled_count() > 0 || export_token.is_cancelled();
    let (kept, _) = result.preserve();
    report_retained_workspace(&kept, output, &report, cancelled);
    if cancelled {
        130
    } else {
        1
    }
}

const MANIFEST_DIR_PREFIX: &str = ".arcty-export-manifest-";
const MANIFEST_FILE: &str = "manifest.tsv";

fn write_manifest(root: &std::path::Path, files: &[CompletedFile]) -> std::io::Result<()> {
    let top_level: std::collections::BTreeSet<&str> = files
        .iter()
        .filter_map(|file| file.path.components().first().map(String::as_str))
        .collect();
    let mut suffix = 0usize;
    let directory = loop {
        let candidate = root.join(format!("{MANIFEST_DIR_PREFIX}{suffix}"));
        let name = format!("{MANIFEST_DIR_PREFIX}{suffix}");
        if !top_level.contains(name.as_str()) {
            break candidate;
        }
        suffix += 1;
    };
    fs::create_dir(&directory)?;
    let mut manifest = String::from("arcty-export-manifest-v1\n");
    for file in files {
        manifest.push_str(&format!(
            "{}\t{}\t{:08x}\t{}\n",
            file.id.0,
            file.bytes,
            file.crc32,
            file.path.as_str()
        ));
    }
    fs::write(directory.join(MANIFEST_FILE), manifest)
}

fn read_manifest(root: &std::path::Path) -> Result<Vec<CompletedFile>, String> {
    let mut found = None;
    let entries = fs::read_dir(root)
        .map_err(|error| format!("cannot read workspace {}: {error}", root.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read workspace entry: {error}"))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(MANIFEST_DIR_PREFIX)
            && entry
                .file_type()
                .map_err(|error| format!("cannot inspect workspace entry: {error}"))?
                .is_dir()
        {
            let candidate = entry.path().join(MANIFEST_FILE);
            if candidate.is_file() {
                if found.is_some() {
                    return Err("multiple retained export manifests found in workspace".to_owned());
                }
                found = Some(candidate);
            }
        }
    }
    let manifest_path =
        found.ok_or_else(|| "no retained export manifest found in workspace".to_owned())?;
    let text = fs::read_to_string(&manifest_path)
        .map_err(|error| format!("cannot read manifest {}: {error}", manifest_path.display()))?;
    let mut lines = text.lines();
    if lines.next() != Some("arcty-export-manifest-v1") {
        return Err("unsupported or corrupt export manifest header".to_owned());
    }
    let mut files = Vec::new();
    for (line_number, line) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(4, '\t');
        let parse_error = || format!("corrupt manifest line {}", line_number + 2);
        let id: u32 = parts
            .next()
            .ok_or_else(parse_error)?
            .parse()
            .map_err(|_| parse_error())?;
        let bytes: u64 = parts
            .next()
            .ok_or_else(parse_error)?
            .parse()
            .map_err(|_| parse_error())?;
        let crc32 = u32::from_str_radix(parts.next().ok_or_else(parse_error)?, 16)
            .map_err(|_| parse_error())?;
        let path_text = parts.next().ok_or_else(parse_error)?;
        let path = SafeRelativePath::parse(path_text, &Default::default()).map_err(|error| {
            format!("corrupt manifest path on line {}: {error}", line_number + 2)
        })?;
        files.push(CompletedFile {
            id: EntryId(id),
            path,
            bytes,
            crc32,
        });
    }
    Ok(files)
}

fn is_cancelled(error: &ArchiveError) -> bool {
    matches!(
        &error.kind,
        ErrorKind::Extract(arcty_archive::ExtractError::Cancelled { .. })
    )
}
