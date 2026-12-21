//! Transactional extraction and export finalization.

use arcty_archive::{
    Archive, CancelToken, ExportReport, ExportStatus, ExtractionControl, ExtractionResult,
};

use super::{
    auto_jobs_for_plan, index_limits, install_cancel_handler, is_cancelled, plan_options, selection,
};
use crate::args::Options;
use crate::manifest::write_manifest;
use crate::progress::ProgressDisplay;

pub(crate) fn extract(
    archive_path: &std::path::Path,
    output: &std::path::Path,
    options: &Options,
) -> u8 {
    let archive = match Archive::open_file_with_index_limits(archive_path, &index_limits(options)) {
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
    let mut progress = ProgressDisplay::new();
    let jobs = auto_jobs_for_plan(options, &plan);
    let result = if jobs > 1 {
        archive.extract_with_control_and_progress_parallel(
            &plan,
            &workspace_base,
            &control,
            &mut |event| progress.handle(&event),
            jobs,
            64 * 1024 * 1024,
        )
    } else {
        archive.extract_with_control_and_progress(&plan, &workspace_base, &control, &mut |event| {
            progress.handle(&event)
        })
    };
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            eprintln!("extract failed: {error}");
            return if is_cancelled(&error) { 130 } else { 1 };
        }
    };
    let report = result.export_to_with_cancel(output, &export_token);
    finish_extract_export(result, report, output, &export_token)
}

pub(super) fn emit_export_items(report: &ExportReport) {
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

pub(super) fn report_retained_workspace(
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
