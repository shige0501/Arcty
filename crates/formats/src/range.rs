//! Checked half-open byte ranges used for all archive input slices.

/// A half-open byte range `[offset, offset + len)` in the archive input.
///
/// Construction rejects arithmetic overflow, so every later `end()` and
/// overlap check is exact. Empty ranges are valid and never overlap anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    pub(crate) offset: u64,
    pub(crate) len: u64,
}

impl ByteRange {
    pub fn new(offset: u64, len: u64) -> Option<Self> {
        offset.checked_add(len)?;
        Some(Self { offset, len })
    }

    pub const fn offset(&self) -> u64 {
        self.offset
    }

    pub const fn len(&self) -> u64 {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Exclusive end. Construction guarantees this does not overflow.
    pub const fn end(&self) -> u64 {
        self.offset + self.len
    }

    pub const fn contains(&self, offset: u64) -> bool {
        offset >= self.offset && offset < self.end()
    }

    /// True only when both ranges share at least one byte.
    pub const fn overlaps(&self, other: &Self) -> bool {
        if self.len == 0 || other.len == 0 {
            return false;
        }
        self.offset < other.end() && other.offset < self.end()
    }
}
