use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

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
    saved_copies: Mutex<Vec<Vec<SavedCopy>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedCopy {
    destination: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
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
            saved_copies: Mutex::new(saved_destinations),
        }
    }

    pub fn files(&self) -> &[CompletedFile] {
        &self.completed.files
    }

    pub fn workspace(&self) -> &FinishedDirectory {
        &self.completed.workspace
    }

    fn saved(&self) -> MutexGuard<'_, Vec<Vec<SavedCopy>>> {
        self.saved_copies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn already_saved(&self, index: usize, file: &CompletedFile, destination: &Path) -> bool {
        let mut saved = self.saved();
        saved[index].retain(|copy| {
            if copy.destination != destination {
                return true;
            }
            let target = target_path(destination, &file.path);
            match fs::symlink_metadata(&target) {
                Ok(metadata) => {
                    let file_type = metadata.file_type();
                    file_type.is_file()
                        && !file_type.is_symlink()
                        && metadata.len() == copy.len
                        && (copy.modified.is_none() || metadata.modified().ok() == copy.modified)
                }
                Err(_) => false,
            }
        });
        saved[index]
            .iter()
            .any(|copy| copy.destination == destination)
    }

    fn mark_saved(&self, index: usize, file: &CompletedFile, destination: &Path) {
        let target = target_path(destination, &file.path);
        let metadata = fs::symlink_metadata(&target).ok();
        let copy = SavedCopy {
            destination: destination.to_path_buf(),
            len: metadata.as_ref().map_or(file.bytes, fs::Metadata::len),
            modified: metadata
                .as_ref()
                .and_then(|metadata| metadata.modified().ok()),
        };
        let mut saved = self.saved();
        if let Some(existing) = saved[index]
            .iter_mut()
            .find(|existing| existing.destination == destination)
        {
            *existing = copy;
        } else {
            saved[index].push(copy);
        }
    }

    /// Copy completed files into `destination` without overwriting anything.
    ///
    /// The destination root is created if needed and must be a real directory,
    /// not a symbolic link. Parent directories inside it are created one
    /// component at a time and existing symlinks/reparse points are rejected.
    /// Each target is opened with `create_new`; if a target or its directory
    /// cannot be created, that item is `NotSaved` and other items are still
    /// attempted. A failed copy attempts to remove its partial target; failure
    /// to clean it up is reported as `Unknown` rather than `NotSaved`.
    ///
    /// Successful copies are remembered by canonical destination path together
    /// with the target's size and modification time. A cache hit is returned
    /// only if that regular file still exists with the same metadata, so a
    /// deleted or replaced export is retried instead of falsely reported saved.
    pub fn export_to(&self, destination: impl AsRef<Path>) -> ExportReport {
        let requested = destination.as_ref().to_path_buf();
        let destination_ready = ensure_destination_root(&requested);
        let destination_key = if destination_ready.is_ok() {
            fs::canonicalize(&requested).unwrap_or_else(|_| requested.clone())
        } else {
            requested
        };
        let mut items = Vec::with_capacity(self.completed.files.len());
        for (index, file) in self.completed.files.iter().enumerate() {
            let status = if let Err(error) = &destination_ready {
                ExportStatus::NotSaved {
                    reason: format!("destination directory is unavailable: {error}"),
                }
            } else if self.already_saved(index, file, &destination_key) {
                ExportStatus::Saved
            } else {
                let status = self.export_one(file, &destination_key);
                if matches!(status, ExportStatus::Saved) {
                    self.mark_saved(index, file, &destination_key);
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
        let components = file.path.components();
        let Some((file_name, parent_components)) = components.split_last() else {
            return ExportStatus::NotSaved {
                reason: "completed path has no file name".to_owned(),
            };
        };
        let mut parent = destination.to_path_buf();
        for component in parent_components {
            parent.push(component);
            match fs::create_dir(&parent) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    match fs::symlink_metadata(&parent) {
                        Ok(metadata)
                            if metadata.file_type().is_dir()
                                && !metadata.file_type().is_symlink() => {}
                        Ok(_) => {
                            return ExportStatus::NotSaved {
                                reason: format!(
                                    "destination parent is not a plain directory: {}",
                                    parent.display()
                                ),
                            };
                        }
                        Err(error) => {
                            return ExportStatus::NotSaved {
                                reason: format!("could not inspect destination parent: {error}"),
                            };
                        }
                    }
                }
                Err(error) => {
                    return ExportStatus::NotSaved {
                        reason: format!("could not create destination directory: {error}"),
                    };
                }
            }
        }
        let target = parent.join(file_name);
        if fs::symlink_metadata(&target).is_ok() {
            return ExportStatus::NotSaved {
                reason: "destination entry already exists; refusing to overwrite".to_owned(),
            };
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
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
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
        let result = io::copy(&mut source_file, &mut target_file)
            .and_then(|_| target_file.flush())
            .and_then(|_| target_file.sync_all());
        match result {
            Ok(_) => ExportStatus::Saved,
            Err(error) => {
                drop(target_file);
                cleanup_failed_target(&target, format!("copy failed: {error}"))
            }
        }
    }
}

fn target_path(destination: &Path, path: &SafeRelativePath) -> PathBuf {
    let mut target = destination.to_path_buf();
    for component in path.components() {
        target.push(component);
    }
    target
}

fn ensure_destination_root(destination: &Path) -> io::Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "destination root is a symbolic link",
                ));
            }
            if !file_type.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "destination path is not a directory",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(destination)?;
            let metadata = fs::symlink_metadata(destination)?;
            if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "destination root is not a plain directory",
                ));
            }
            Ok(())
        }
        Err(error) => Err(error),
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
