//! Resume an incomplete export from a retained workspace.

use arcty_archive::{CancelToken, ExtractionResult};

use super::extract::{emit_export_items, report_retained_workspace};
use super::install_cancel_handler;
use crate::manifest::read_manifest;

pub(crate) fn resume_export(workspace: &std::path::Path, output: &std::path::Path) -> u8 {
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
