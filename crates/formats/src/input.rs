//! Read-only random-access input port and in-memory adapter.

use std::fmt;

/// A failed range read from an archive input adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError {
    pub offset: u64,
    pub message: String,
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "input error at offset {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for InputError {}

/// Random-access, repeatable, read-only archive input.
///
/// Non-seekable mobile sources are adapted outside the domain by spooling to a
/// bounded temporary file when re-reading is required. The domain sees only
/// this capability.
pub trait ArchiveInput: Send + Sync {
    fn len(&self) -> u64;
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), InputError>;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Bounded in-memory input, useful for tests, embedded data, and FFI adapters
/// that already own a buffer.
#[derive(Debug, Clone)]
pub struct BytesInput {
    bytes: Vec<u8>,
}

impl BytesInput {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl ArchiveInput for BytesInput {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), InputError> {
        let start = usize::try_from(offset).map_err(|_| InputError {
            offset,
            message: "offset does not fit the platform address space".to_owned(),
        })?;
        let end = start.checked_add(buf.len()).ok_or_else(|| InputError {
            offset,
            message: "read range overflows".to_owned(),
        })?;
        let source = self.bytes.get(start..end).ok_or_else(|| InputError {
            offset,
            message: format!("short read: requested {} bytes", buf.len()),
        })?;
        buf.copy_from_slice(source);
        Ok(())
    }
}
