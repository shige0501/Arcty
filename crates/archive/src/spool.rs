//! Bounded-memory temporary spool used by streaming decoders.
//!
//! A spool owns a unique temporary file and deletes it when the archive
//! session is dropped. Data stays on disk and is addressed through the same
//! `ArchiveInput` port as ordinary files, so the extraction engine can stream
//! selected ranges without loading the decoded payload into memory.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arcty_formats::{ArchiveInput, InputError};

use crate::input::FileInput;

static NEXT_SPOOL: AtomicU64 = AtomicU64::new(0);

pub(crate) struct SpoolInput {
    inner: FileInput,
    path: PathBuf,
    len: u64,
}

impl ArchiveInput for SpoolInput {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), InputError> {
        self.inner.read_exact_at(offset, buf)
    }
}

impl Drop for SpoolInput {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Create a unique temporary file in the system temporary directory.
pub(crate) fn create_spool() -> std::io::Result<(File, PathBuf)> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let sequence = NEXT_SPOOL.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("arcty-spool-{pid}-{sequence}.tmp"));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique spool file",
    ))
}

/// Flush and seal a spool file into a read-only `ArchiveInput` handle.
pub(crate) fn finish_spool(
    mut file: File,
    path: PathBuf,
) -> std::io::Result<Arc<dyn ArchiveInput>> {
    file.flush()?;
    let len = file.metadata()?.len();
    drop(file);
    let inner = FileInput::open(&path)?;
    Ok(Arc::new(SpoolInput { inner, path, len }))
}

/// Best-effort cleanup after a failed spool operation.
pub(crate) fn discard_spool(file: File, path: &Path) {
    drop(file);
    let _ = fs::remove_file(path);
}

/// Remove a spool file by path after a failed finish.
pub(crate) fn remove_spool_path(path: &Path) {
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spool_round_trip_and_cleanup() {
        let (mut file, path) = create_spool().unwrap();
        file.write_all(b"spooled data").unwrap();
        let input = finish_spool(file, path.clone()).unwrap();
        assert_eq!(input.len(), 12);
        let mut buf = [0u8; 12];
        input.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"spooled data");
        assert!(path.exists());
        drop(input);
        assert!(!path.exists());
    }
}
