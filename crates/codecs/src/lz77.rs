//! LZ77 output history and the atomic match-copy operation.
//!
//! The ring buffer is the product implementation of the bounded-history
//! reference model studied in `proofs/lean`. Tests compare it with a list
//! model; that test agreement is not a formal Rust-to-Lean correspondence
//! proof.

use std::fmt;

/// DEFLATE's maximum backward distance and history size.
pub const WINDOW_SIZE: usize = 32_768;
/// Minimum legal DEFLATE match length.
pub const MIN_MATCH_LENGTH: usize = 3;
/// Maximum legal DEFLATE match length.
pub const MAX_MATCH_LENGTH: usize = 258;

/// Failures of the atomic [`copy_match`] operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchError {
    InvalidDistance {
        distance: usize,
        available: usize,
    },
    InvalidLength(usize),
    LimitExceeded {
        produced: u64,
        requested: u64,
        limit: u64,
    },
    Allocation,
}

impl fmt::Display for MatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDistance {
                distance,
                available,
            } => {
                write!(
                    f,
                    "distance {distance} is invalid for history length {available}"
                )
            }
            Self::InvalidLength(length) => write!(f, "match length {length} is outside 3..=258"),
            Self::LimitExceeded {
                produced,
                requested,
                limit,
            } => {
                write!(
                    f,
                    "match would exceed limit {limit}: produced {produced}, requested {requested}"
                )
            }
            Self::Allocation => f.write_str("could not reserve output capacity"),
        }
    }
}

impl std::error::Error for MatchError {}

/// A fixed-size 32 KiB history ring. Logical byte 0 is the oldest retained byte.
pub struct HistoryWindow {
    bytes: Box<[u8; WINDOW_SIZE]>,
    write_pos: usize,
    len: usize,
    total_output: u64,
}

impl fmt::Debug for HistoryWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryWindow")
            .field("len", &self.len)
            .field("write_pos", &self.write_pos)
            .field("total_output", &self.total_output)
            .finish()
    }
}

impl Default for HistoryWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl HistoryWindow {
    pub fn new() -> Self {
        Self {
            bytes: Box::new([0u8; WINDOW_SIZE]),
            write_pos: 0,
            len: 0,
            total_output: 0,
        }
    }

    /// Clear logical history while keeping the allocated ring buffer for reuse.
    /// Stale bytes are never addressable because all reads check `len`.
    pub fn reset(&mut self) {
        self.write_pos = 0;
        self.len = 0;
        self.total_output = 0;
    }

    /// Build a window by replaying bytes through the same append path used by
    /// the decoder. Only the last 32 KiB remain addressable.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut window = Self::new();
        for &byte in bytes {
            window.push(byte);
        }
        window
    }

    pub fn push(&mut self, byte: u8) {
        self.bytes[self.write_pos] = byte;
        self.write_pos += 1;
        if self.write_pos == WINDOW_SIZE {
            self.write_pos = 0;
        }
        if self.len < WINDOW_SIZE {
            self.len += 1;
        }
        self.total_output = self.total_output.saturating_add(1);
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total bytes ever appended. Under Arcty's budgets this never saturates.
    pub const fn total_output(&self) -> u64 {
        self.total_output
    }

    /// Read a byte `distance` positions behind the next write position.
    /// Distance is one-based, as in DEFLATE.
    pub fn byte_at_distance(&self, distance: usize) -> Option<u8> {
        if distance == 0 || distance > self.len {
            return None;
        }
        let index = (self.write_pos + WINDOW_SIZE - distance) % WINDOW_SIZE;
        Some(self.bytes[index])
    }

    /// Copy a legal match of `out.len()` bytes from `distance` positions
    /// behind the next write position, updating the history ring atomically.
    /// Returns false when `distance` is zero or exceeds the available history.
    /// Overlapping matches repeat the pattern already written in `out`.
    pub fn copy_match_to(&mut self, distance: usize, out: &mut [u8]) -> bool {
        if distance == 0 || distance > self.len || out.len() > WINDOW_SIZE {
            return false;
        }
        let count = out.len();
        if count == 0 {
            return true;
        }
        let read = (self.write_pos + WINDOW_SIZE - distance) % WINDOW_SIZE;
        if distance >= count {
            // No overlap with bytes produced by this match: read the history
            // range first, then append the result to the ring in chunks.
            let mut copied = 0usize;
            let mut cursor = read;
            while copied < count {
                let available = (WINDOW_SIZE - cursor).min(count - copied);
                out[copied..copied + available]
                    .copy_from_slice(&self.bytes[cursor..cursor + available]);
                copied += available;
                cursor = (cursor + available) % WINDOW_SIZE;
            }
        } else {
            // Overlapping match: the first `distance` bytes come from history;
            // the rest repeats the pattern already produced in `out`.
            let mut copied = 0usize;
            let mut cursor = read;
            while copied < distance {
                let available = (WINDOW_SIZE - cursor).min(distance - copied);
                out[copied..copied + available]
                    .copy_from_slice(&self.bytes[cursor..cursor + available]);
                copied += available;
                cursor = (cursor + available) % WINDOW_SIZE;
            }
            let mut filled = distance;
            while filled < count {
                let chunk = filled.min(count - filled);
                out.copy_within(0..chunk, filled);
                filled += chunk;
            }
        }
        let mut appended = 0usize;
        while appended < count {
            let space = WINDOW_SIZE - self.write_pos;
            let chunk = space.min(count - appended);
            self.bytes[self.write_pos..self.write_pos + chunk]
                .copy_from_slice(&out[appended..appended + chunk]);
            appended += chunk;
            self.write_pos = (self.write_pos + chunk) % WINDOW_SIZE;
        }
        self.len = (self.len + count).min(WINDOW_SIZE);
        self.total_output = self.total_output.saturating_add(count as u64);
        true
    }

    /// Logical oldest-to-newest history snapshot (at most 32 KiB).
    pub fn to_vec(&self) -> Vec<u8> {
        let start = (self.write_pos + WINDOW_SIZE - self.len) % WINDOW_SIZE;
        let first = self.len.min(WINDOW_SIZE - start);
        let mut out = Vec::with_capacity(self.len);
        out.extend_from_slice(&self.bytes[start..start + first]);
        out.extend_from_slice(&self.bytes[..self.len - first]);
        out
    }
}

/// Atomically append one legal DEFLATE match.
///
/// Preconditions are checked before either history or output is modified:
/// distance is in `1..=32768` and within available history, length is in
/// `3..=258`, and `history.total_output() + length <= max_total`. Overlapping
/// copies re-read bytes appended earlier in the same match.
pub fn copy_match(
    history: &mut HistoryWindow,
    out: &mut Vec<u8>,
    distance: usize,
    length: usize,
    max_total: u64,
) -> Result<(), MatchError> {
    if distance == 0 || distance > WINDOW_SIZE || distance > history.len() {
        return Err(MatchError::InvalidDistance {
            distance,
            available: history.len(),
        });
    }
    if !(MIN_MATCH_LENGTH..=MAX_MATCH_LENGTH).contains(&length) {
        return Err(MatchError::InvalidLength(length));
    }
    let produced = history.total_output();
    let requested = length as u64;
    if produced
        .checked_add(requested)
        .filter(|&end| end <= max_total)
        .is_none()
    {
        return Err(MatchError::LimitExceeded {
            produced,
            requested,
            limit: max_total,
        });
    }
    out.try_reserve(length)
        .map_err(|_| MatchError::Allocation)?;

    for _ in 0..length {
        // Validated above; the window's invariant keeps this byte addressable.
        let Some(byte) = history.byte_at_distance(distance) else {
            return Err(MatchError::InvalidDistance {
                distance,
                available: history.len(),
            });
        };
        history.push(byte);
        out.push(byte);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::HistoryWindow;

    #[test]
    fn copy_match_to_handles_overlap_and_invalid_distance() {
        let mut history = HistoryWindow::from_bytes(b"abc");
        let mut out = [0u8; 10];
        assert!(history.copy_match_to(3, &mut out));
        assert_eq!(&out, b"abcabcabca");
        assert_eq!(history.len(), 13);
        assert_eq!(history.to_vec(), b"abcabcabcabca");
        let mut bad = [0u8; 4];
        assert!(!history.copy_match_to(0, &mut bad));
        assert!(!history.copy_match_to(14, &mut bad));
        assert_eq!(history.len(), 13);
    }

    #[test]
    fn copy_match_to_handles_ring_wrap_and_long_distance() {
        let input: Vec<u8> = (0..33_000u32).map(|i| (i % 251) as u8).collect();
        let mut history = HistoryWindow::from_bytes(&input);
        let mut out = [0u8; 100];
        assert!(history.copy_match_to(32_768, &mut out));
        for (index, byte) in out.iter().enumerate() {
            assert_eq!(*byte, ((232 + index) % 251) as u8);
        }
        assert_eq!(history.len(), 32_768);
        let mut overlap = [0u8; 17];
        assert!(history.copy_match_to(1, &mut overlap));
        let last = history.byte_at_distance(1).unwrap();
        assert!(overlap.iter().all(|&byte| byte == last));
    }
}
