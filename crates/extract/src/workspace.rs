//! Output abstractions owned by the extraction domain.
//!
//! The core never opens paths itself. A host adapter creates a private
//! workspace, returns exclusive file writers, and finalizes it only after every
//! planned file has been checked. The in-memory implementation is useful for
//! tests, embedded callers, and deterministic conformance checks.

use std::collections::BTreeMap;
use std::fmt;

use crate::path::SafeRelativePath;

/// Failure reported by an output adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputError {
    Io {
        operation: &'static str,
        message: String,
    },
    Rejected(String),
}

impl OutputError {
    pub fn io(operation: &'static str, error: impl fmt::Display) -> Self {
        Self::Io {
            operation,
            message: error.to_string(),
        }
    }

    pub fn operation(&self) -> &'static str {
        match self {
            Self::Io { operation, .. } => operation,
            Self::Rejected(_) => "workspace",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Io { message, .. } | Self::Rejected(message) => message,
        }
    }
}

impl fmt::Display for OutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, message } => {
                write!(f, "workspace {operation} failed: {message}")
            }
            Self::Rejected(message) => write!(f, "workspace rejected operation: {message}"),
        }
    }
}

impl std::error::Error for OutputError {}

/// Exclusive writer for one temporary output file.
pub trait OutputFile {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), OutputError>;

    /// Flush and close the file. This consumes the writer so no further bytes
    /// can be written after finalization.
    fn finish(self: Box<Self>) -> Result<(), OutputError>;
}

/// Host-provided transactional output area for one extraction job.
///
/// `finish` returns the app-owned handle only after every writer has finished.
/// `abort` must discard all partial output. Implementations should make the
/// finished handle clean up its storage on drop unless exported.
pub trait Workspace {
    type Finished;

    fn create_file(
        &mut self,
        path: &SafeRelativePath,
    ) -> Result<Box<dyn OutputFile + '_>, OutputError>;

    fn finish(self) -> Result<Self::Finished, OutputError>
    where
        Self: Sized;

    fn abort(self)
    where
        Self: Sized;
}

/// Completed in-memory workspace contents, keyed by normalized relative path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FinishedMemory {
    pub files: BTreeMap<String, Vec<u8>>,
}

/// Deterministic workspace backed by `BTreeMap`; no host file system is used.
#[derive(Debug, Default)]
pub struct MemoryWorkspace {
    files: BTreeMap<String, Vec<u8>>,
}

impl MemoryWorkspace {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Workspace for MemoryWorkspace {
    type Finished = FinishedMemory;

    fn create_file(
        &mut self,
        path: &SafeRelativePath,
    ) -> Result<Box<dyn OutputFile + '_>, OutputError> {
        let key = path.as_str().to_owned();
        if self.files.contains_key(&key) {
            return Err(OutputError::Rejected(format!(
                "output file already exists in workspace: {key}"
            )));
        }
        self.files.insert(key.clone(), Vec::new());
        let buffer = self
            .files
            .get_mut(&key)
            .ok_or_else(|| OutputError::Rejected("workspace file disappeared".to_owned()))?;
        Ok(Box::new(MemoryFile { buffer }))
    }

    fn finish(self) -> Result<Self::Finished, OutputError> {
        Ok(FinishedMemory { files: self.files })
    }

    fn abort(self) {}
}

struct MemoryFile<'a> {
    buffer: &'a mut Vec<u8>,
}

impl OutputFile for MemoryFile<'_> {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), OutputError> {
        self.buffer
            .try_reserve(bytes.len())
            .map_err(|error| OutputError::io("reserve", error))?;
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<(), OutputError> {
        Ok(())
    }
}
