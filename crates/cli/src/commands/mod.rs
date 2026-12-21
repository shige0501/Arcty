//! CLI command implementations shared by the binary entry point.

mod export;
mod extract;
mod query;

pub(crate) use export::resume_export;
pub(crate) use extract::extract;
pub(crate) use query::{list, probe, verify};

use crate::args::Options;
use arcty_archive::{
    Archive, ArchiveError, CompressionMethod, ErrorKind, ExtractionPlan, IndexLimits,
    LegacyNameEncoding, Limits, PlanOptions, Selection,
};

pub(crate) fn open_archive(
    path: &std::path::Path,
    options: &Options,
) -> Result<Archive, ArchiveError> {
    let limits = index_limits(options);
    let dictionary = if let Some(dict_path) = &options.zstd_dict {
        Some(std::fs::read(dict_path).map_err(|error| {
            ArchiveError::io(
                arcty_archive::ErrorStage::Open,
                format!(
                    "could not read Zstandard dictionary {}: {error}",
                    dict_path.display()
                ),
            )
        })?)
    } else {
        None
    };
    let archive = if !options.rar_parts.is_empty() {
        let mut paths = Vec::with_capacity(options.rar_parts.len() + 1);
        paths.push(path.to_path_buf());
        paths.extend(options.rar_parts.iter().cloned());
        Archive::open_rar_files(&paths, &limits)?
    } else if !options.cab_parts.is_empty() {
        let mut paths = Vec::with_capacity(options.cab_parts.len() + 1);
        paths.push(path.to_path_buf());
        paths.extend(options.cab_parts.iter().cloned());
        Archive::open_cab_files(&paths, &limits)?
    } else if let Some(dict) = dictionary.as_deref() {
        Archive::open_file_with_zstd_dictionary(path, &limits, dict)?
    } else {
        Archive::open_file_with_index_limits(path, &limits)?
    };
    if options.deb_data {
        if let Some(dict) = dictionary.as_deref() {
            archive.open_deb_data_with_zstd_dictionary(&limits, dict)
        } else {
            archive.open_deb_data(&limits)
        }
    } else if options.deb_control {
        if let Some(dict) = dictionary.as_deref() {
            archive.open_deb_control_with_zstd_dictionary(&limits, dict)
        } else {
            archive.open_deb_control(&limits)
        }
    } else {
        Ok(archive)
    }
}

pub(super) fn index_limits(options: &Options) -> IndexLimits {
    IndexLimits {
        max_entries: options.max_entries,
        max_normalized_bytes: options.max_normalized_bytes,
        password: options
            .password
            .as_ref()
            .map(|password| password.encode_utf16().flat_map(u16::to_le_bytes).collect()),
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

/// Choose the per-archive worker count after the plan is known.
///
/// Tiny stored entries are dominated by per-item scheduling and filesystem
/// overhead, where spawning workers was measured to be slower than one thread.
/// Deflated or larger entries keep the bounded automatic worker count.
pub(super) fn auto_jobs_for_plan(options: &Options, plan: &ExtractionPlan) -> usize {
    if options.jobs != 0 {
        return options.jobs;
    }
    let entries = plan.entries();
    if entries.len() <= 1 {
        return 1;
    }
    let tiny_stored = entries
        .iter()
        .all(|entry| entry.method == CompressionMethod::Store && entry.uncompressed_size < 4096);
    if tiny_stored && plan.total_output() < 4 * 1024 * 1024 {
        return 1;
    }
    effective_jobs(options)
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
        zstd_dictionary: options
            .zstd_dict
            .as_ref()
            .and_then(|path| std::fs::read(path).ok())
            .map(std::sync::Arc::new),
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
