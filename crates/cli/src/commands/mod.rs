//! CLI command implementations shared by the binary entry point.

mod export;
mod extract;
mod query;

pub(crate) use export::resume_export;
pub(crate) use extract::extract;
pub(crate) use query::{list, probe, verify};

use crate::args::Options;
use arcty_archive::{
    ArchiveError, ErrorKind, IndexLimits, LegacyNameEncoding, Limits, PlanOptions, Selection,
};

pub(super) fn index_limits(options: &Options) -> IndexLimits {
    IndexLimits {
        max_entries: options.max_entries,
        max_normalized_bytes: options.max_normalized_bytes,
        ..IndexLimits::default()
    }
}

pub(crate) fn effective_jobs(options: &Options) -> usize {
    if options.jobs == 0 {
        std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
            .clamp(1, 8)
    } else {
        options.jobs
    }
}

pub(super) fn plan_options(options: &Options) -> PlanOptions {
    PlanOptions {
        legacy_name_encoding: options.legacy.then_some(LegacyNameEncoding::Windows31J),
        limits: Limits {
            max_file_size: options.max_file_size,
            max_total_output: options.max_total_output,
            max_decoded_bytes: options
                .max_total_output
                .max(Limits::default().max_decoded_bytes),
            ..Limits::default()
        },
    }
}

pub(super) fn selection(options: &Options) -> Selection {
    if options.entries.is_empty() {
        Selection::All
    } else {
        Selection::Ids(options.entries.clone())
    }
}

pub(super) fn install_cancel_handler(callback: impl Fn() + Send + 'static) {
    if let Err(error) = ctrlc::set_handler(callback) {
        eprintln!("warning: could not install Ctrl-C handler: {error}");
    }
}

pub(super) fn is_cancelled(error: &ArchiveError) -> bool {
    matches!(
        &error.kind,
        ErrorKind::Extract(arcty_archive::ExtractError::Cancelled { .. })
    )
}
