//! Read-only file-system adapter for the `ArchiveInput` port.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use arcty_formats::{ArchiveInput, InputError};

/// Read-only host file adapter implementing repeatable range reads.
///
/// Reads are serialized through a mutex and seek to an explicit offset every
/// time, so no cursor state is shared with the domain. The file is never opened
/// writable and the same handle is retained for the archive's lifetime.
#[derive(Debug)]
pub struct FileInput {
    file: Mutex<File>,
    len: u64,
}

impl FileInput {
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            file: Mutex::new(file),
            len,
        })
    }

    fn lock(&self) -> MutexGuard<'_, File> {
        self.file.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ArchiveInput for FileInput {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), InputError> {
        let mut file = self.lock();
        file.seek(SeekFrom::Start(offset))
            .map_err(|error| InputError {
                offset,
                message: error.to_string(),
            })?;
        file.read_exact(buf).map_err(|error| InputError {
            offset,
            message: error.to_string(),
        })
    }
}
