use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use arcty_extract::{CompletedExtraction, CompletedFile, SafeRelativePath};
use arcty_formats::EntryId;

use crate::workspace::FinishedDirectory;

/// Outcome of exporting one completed file to a destination directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportStatus {
    Saved,
    NotSaved { reason: String },
    Unknown { reason: String },
}

/// Export result for one completed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportItem {
    pub id: EntryId,
    pub path: SafeRelativePath,
    pub status: ExportStatus,
}

/// Per-item result of an export attempt. Call `export_to` again on the same
/// completed result to retry items that were not saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReport {
    pub items: Vec<ExportItem>,
}

impl ExportReport {
    pub fn is_complete(&self) -> bool {
        self.items
            .iter()
            .all(|item| matches!(item.status, ExportStatus::Saved))
    }

    pub fn saved_count(&self) -> usize {
        self.items
            .iter()
            .filter(|item| matches!(item.status, ExportStatus::Saved))
            .count()
    }
}

/// Committed extraction plus its app-owned workspace and per-item export state.
///
/// Export is deliberately separate from extraction: it copies completed files
/// without re-decoding, refuses to overwrite existing destination entries, and
/// remembers successful copies so a retry only attempts the failed items.
pub struct ExtractionResult {
    completed: CompletedExtraction<FinishedDirectory>,
    saved_destinations: Mutex<Vec<Vec<PathBuf>>>,
}

impl std::fmt::Debug for ExtractionResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtractionResult")
            .field("files", &self.completed.files)
            .field("workspace", &self.completed.workspace.path())
            .finish()
    }
}

impl ExtractionResult {
    pub(crate) fn new(completed: CompletedExtraction<FinishedDirectory>) -> Self {
        let saved_destinations = vec![Vec::new(); completed.files.len()];
        Self {
            completed,
            saved_destinations: Mutex::new(saved_destinations),
        }
    }

    pub fn files(&self) -> &[CompletedFile] {
        &self.completed.files
    }

    pub fn workspace(&self) -> &FinishedDirectory {
        &self.completed.workspace
    }

    fn saved(&self) -> MutexGuard<'_, Vec<Vec<PathBuf>>> {
        self.saved_destinations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn already_saved(&self, index: usize, destination: &Path) -> bool {
        self.saved()[index].iter().any(|saved| saved == destination)
    }

    fn mark_saved(&self, index: usize, destination: &Path) {
        let mut saved = self.saved();
        if !saved[index].iter().any(|existing| existing == destination) {
            saved[index].push(destination.to_path_buf());
        }
    }

    /// Copy completed files into `destination` without overwriting anything.
    ///
    /// The destination directory is created if needed. Each target is opened
    /// with `create_new`; if a target or its directory cannot be created, that
    /// item is `NotSaved` and other items are still attempted. A failed copy
    /// attempts to remove its partial target; failure to clean it up is
    /// reported as `Unknown` rather than `NotSaved`.
    pub fn export_to(&self, destination: impl AsRef<Path>) -> ExportReport {
        let destination = destination.as_ref().to_path_buf();
        let destination_ready = fs::create_dir_all(&destination);
        let mut items = Vec::with_capacity(self.completed.files.len());
        for (index, file) in self.completed.files.iter().enumerate() {
            let status = if self.already_saved(index, &destination) {
                ExportStatus::Saved
            } else if let Err(error) = &destination_ready {
                ExportStatus::NotSaved {
                    reason: format!("destination directory is unavailable: {error}"),
                }
            } else {
                let status = self.export_one(file, &destination);
                if matches!(status, ExportStatus::Saved) {
                    self.mark_saved(index, &destination);
                }
                status
            };
            items.push(ExportItem {
                id: file.id,
                path: file.path.clone(),
                status,
            });
        }
        ExportReport { items }
    }

    fn export_one(&self, file: &CompletedFile, destination: &Path) -> ExportStatus {
        let source = self.completed.workspace.resolve(&file.path);
        let mut target = destination.to_path_buf();
        for component in file.path.components() {
            target.push(component);
        }
        if let Some(parent) = target.parent() {
            if let Err(error) = fs::create_dir_all(parent) {
                return ExportStatus::NotSaved {
                    reason: format!("could not create destination directory: {error}"),
                };
            }
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut target_file = match options.open(&target) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return ExportStatus::NotSaved {
                    reason: "destination entry already exists; refusing to overwrite".to_owned(),
                };
            }
            Err(error) => {
                return ExportStatus::NotSaved {
                    reason: format!("could not create destination file: {error}"),
                };
            }
        };
        let mut source_file = match File::open(&source) {
            Ok(file) => file,
            Err(error) => {
                drop(target_file);
                return cleanup_failed_target(
                    &target,
                    format!("could not open completed workspace file: {error}"),
                );
            }
        };
        let result = io::copy(&mut source_file, &mut target_file).and_then(|_| target_file.flush());
        match result {
            Ok(_) => ExportStatus::Saved,
            Err(error) => {
                drop(target_file);
                cleanup_failed_target(&target, format!("copy failed: {error}"))
            }
        }
    }
}

fn cleanup_failed_target(target: &Path, reason: String) -> ExportStatus {
    match fs::remove_file(target) {
        Ok(()) => ExportStatus::NotSaved { reason },
        Err(cleanup) => ExportStatus::Unknown {
            reason: format!("{reason}; partial target cleanup failed: {cleanup}"),
        },
    }
}
