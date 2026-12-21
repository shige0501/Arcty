//! Read-only CLI commands: probe, list and verify.

use arcty_archive::{Archive, CancelToken, LegacyNameEncoding, VerificationOutcome};

use super::{
    auto_jobs_for_plan, index_limits, install_cancel_handler, is_cancelled, open_archive,
    plan_options, selection,
};
use crate::args::Options;
use crate::progress::ProgressDisplay;

pub(crate) fn probe(archive_path: &std::path::Path, options: &Options) -> u8 {
    if options.deb_data || options.deb_control || options.zstd_dict.is_some() {
        return match open_archive(archive_path, options) {
            Ok(archive) => {
                println!("format: {}", archive.format());
                println!("entries: {}", archive.entry_count());
                for warning in archive.warnings() {
                    println!("warning: {warning}");
                }
                0
            }
            Err(error) => {
                eprintln!("probe failed: {error}");
                1
            }
        };
    }
    match Archive::probe_file_with_index_limits(archive_path, &index_limits(options)) {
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

pub(crate) fn list(archive_path: &std::path::Path, options: &Options) -> u8 {
    let archive = match open_archive(archive_path, options) {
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
    let page_size = options.page_size;
    let legacy = options.legacy.then_some(LegacyNameEncoding::Windows31J);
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

pub(crate) fn verify(archive_path: &std::path::Path, options: &Options) -> u8 {
    let archive = match open_archive(archive_path, options) {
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
    let mut progress = ProgressDisplay::new();
    let jobs = auto_jobs_for_plan(options, &plan);
    let result = if jobs > 1 {
        archive.verify_parallel(&plan, &token, jobs)
    } else {
        archive.verify_with_cancel_and_progress(&plan, &token, &mut |event| progress.handle(&event))
    };
    let report = match result {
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
