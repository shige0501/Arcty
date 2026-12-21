//! Non-overwriting export, per-item status and cross-process retry state.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use arcty_extract::{CancelToken, CompletedExtraction, CompletedFile, SafeRelativePath};
use arcty_formats::EntryId;

use crate::workspace::FinishedDirectory;

/// Outcome of exporting one completed file to a destination directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportStatus {
    Saved,
    NotSaved { reason: String },
    Unknown { reason: String },
    Cancelled,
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

    pub fn cancelled_count(&self) -> usize {
        self.items
            .iter()
            .filter(|item| matches!(item.status, ExportStatus::Cancelled))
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

    /// Consume the result while keeping its private workspace on disk. The
    /// returned path and file metadata can be passed to
    /// [`ExtractionResult::from_existing_workspace`] in another process to
    /// retry an incomplete export without re-extracting.
    pub fn preserve(self) -> (PathBuf, Vec<CompletedFile>) {
        let Self {
            completed,
            saved_copies: _,
        } = self;
        let CompletedExtraction { workspace, files } = completed;
        (workspace.keep(), files)
    }

    /// Adopt an existing private workspace directory and completed-file
    /// metadata, for example when resuming an incomplete export in a new
    /// process. The directory must be a real, non-symlink directory. Dropping
    /// the returned result deletes it, so call [`ExtractionResult::preserve`]
    /// again if a retry is still incomplete.
    pub fn from_existing_workspace(
        root: impl Into<PathBuf>,
        files: Vec<CompletedFile>,
    ) -> io::Result<Self> {
        let workspace = FinishedDirectory::adopt(root.into())?;
        Ok(Self::new(CompletedExtraction { workspace, files }))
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
        self.export_to_with_cancel(destination, &CancelToken::new())
    }

    /// Export with cooperative cancellation checked before each item and at
    /// each copy chunk boundary. A cancelled copy removes its partial target;
    /// if cleanup fails, the item is `Unknown` rather than `Cancelled`.
    pub fn export_to_with_cancel(
        &self,
        destination: impl AsRef<Path>,
        cancel: &CancelToken,
    ) -> ExportReport {
        let requested = destination.as_ref().to_path_buf();
        let destination_ready = ensure_destination_root(&requested);
        let destination_key = if destination_ready.is_ok() {
            fs::canonicalize(&requested).unwrap_or_else(|_| requested.clone())
        } else {
            requested
        };
        let mut items = Vec::with_capacity(self.completed.files.len());
        let mut created_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        let mut synced_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        for (index, file) in self.completed.files.iter().enumerate() {
            let status = if cancel.is_cancelled() {
                ExportStatus::Cancelled
            } else if let Err(error) = &destination_ready {
                ExportStatus::NotSaved {
                    reason: format!("destination directory is unavailable: {error}"),
                }
            } else if self.already_saved(index, file, &destination_key) {
                ExportStatus::Saved
            } else {
                let status = self.export_one(file, &destination_key, cancel, &mut created_dirs);
                if matches!(status, ExportStatus::Saved) {
                    self.mark_saved(index, file, &destination_key);
                    if let Some(parent) = target_path(&destination_key, &file.path).parent() {
                        synced_dirs.insert(parent.to_path_buf());
                    }
                }
                status
            };
            items.push(ExportItem {
                id: file.id,
                path: file.path.clone(),
                status,
            });
        }
        // Sync each destination directory once after all copies instead of
        // fsyncing every small file individually. On non-Unix targets the file
        // itself is still synced in `copy_with_cancel`.
        for directory in synced_dirs {
            let _ = sync_directory(&directory);
        }
        ExportReport { items }
    }

    fn export_one(
        &self,
        file: &CompletedFile,
        destination: &Path,
        cancel: &CancelToken,
        created_dirs: &mut BTreeSet<PathBuf>,
    ) -> ExportStatus {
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
            if created_dirs.contains(&parent) {
                continue;
            }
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
            created_dirs.insert(parent.clone());
        }
        let target = parent.join(file_name);
        if fs::symlink_metadata(&target).is_ok() {
            return if existing_matches_source(&source, &target) {
                ExportStatus::Saved
            } else {
                ExportStatus::NotSaved {
                    reason: "destination entry already exists with different content; refusing to overwrite"
                        .to_owned(),
                }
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
                return if existing_matches_source(&source, &target) {
                    ExportStatus::Saved
                } else {
                    ExportStatus::NotSaved {
                        reason: "destination entry already exists with different content; refusing to overwrite"
                            .to_owned(),
                    }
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
        let result = copy_with_cancel(&mut source_file, &mut target_file, cancel);
        match result {
            Ok(true) => ExportStatus::Saved,
            Ok(false) => {
                drop(target_file);
                match fs::remove_file(&target) {
                    Ok(()) => ExportStatus::Cancelled,
                    Err(cleanup) => ExportStatus::Unknown {
                        reason: format!(
                            "export was cancelled but partial target cleanup failed: {cleanup}"
                        ),
                    },
                }
            }
            Err(error) => {
                drop(target_file);
                cleanup_failed_target(&target, format!("copy failed: {error}"))
            }
        }
    }
}

/// Copy in bounded chunks so cancellation can be observed during large files.
/// Returns `Ok(false)` when cancellation was accepted before completion.
fn copy_with_cancel(
    source: &mut File,
    target: &mut File,
    cancel: &CancelToken,
) -> io::Result<bool> {
    let mut buffer = [0u8; 65_536];
    loop {
        if cancel.is_cancelled() {
            return Ok(false);
        }
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        target.write_all(&buffer[..read])?;
    }
    if cancel.is_cancelled() {
        return Ok(false);
    }
    target.flush()?;
    #[cfg(not(unix))]
    target.sync_all()?;
    if cancel.is_cancelled() {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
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

/// Read-only comparison used when a retry (possibly in a new process) finds a
/// destination entry. Only an existing regular, non-symlink file byte-for-byte
/// equal to the completed workspace file is adopted as already saved; nothing
/// is overwritten or truncated.
fn existing_matches_source(source: &Path, target: &Path) -> bool {
    let Ok(source_meta) = fs::symlink_metadata(source) else {
        return false;
    };
    let Ok(target_meta) = fs::symlink_metadata(target) else {
        return false;
    };
    let source_type = source_meta.file_type();
    let target_type = target_meta.file_type();
    if source_type.is_symlink()
        || target_type.is_symlink()
        || !source_type.is_file()
        || !target_type.is_file()
        || source_meta.len() != target_meta.len()
    {
        return false;
    }
    let (Ok(mut source_file), Ok(mut target_file)) = (File::open(source), File::open(target))
    else {
        return false;
    };
    let mut source_buffer = [0u8; 65_536];
    let mut target_buffer = [0u8; 65_536];
    loop {
        let source_read = match source_file.read(&mut source_buffer) {
            Ok(0) => {
                return target_file
                    .read(&mut target_buffer)
                    .is_ok_and(|read| read == 0)
            }
            Ok(read) => read,
            Err(_) => return false,
        };
        if target_file
            .read_exact(&mut target_buffer[..source_read])
            .is_err()
            || source_buffer[..source_read] != target_buffer[..source_read]
        {
            return false;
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
