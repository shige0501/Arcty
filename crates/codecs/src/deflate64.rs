//! Raw Deflate64 (PKZIP method 9) decoder.
//!
//! Deflate64 extends RFC 1951 DEFLATE with a 64 KiB history window, two extra
//! distance codes (30 and 31, each with 14 extra bits) and a length code 285
//! that carries 16 extra bits and expands to lengths 3 through 65,538. The
//! block framing, stored blocks, fixed Huffman tables and dynamic Huffman
//! header are shared with DEFLATE, except that a dynamic block may declare up
//! to 32 distance codes.
//!
//! Like the DEFLATE decoder this is a bounded streaming decoder: callers feed
//! compressed bytes and output capacity, and receive [`DecodeStatus`] to know
//! whether more input or output space is required.

use crate::deflate::{fixed_tables, parse_dynamic_header, Cursor, DecodeStatus, HuffmanTable};
use crate::error::CodecError;

/// Deflate64's maximum backward distance and history size.
pub const DEFLATE64_WINDOW_SIZE: usize = 65_536;
/// Deflate64's maximum match length (length code 285 with 16 extra bits).
pub const DEFLATE64_MAX_MATCH_LENGTH: usize = 65_538;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    BlockHeader,
    StoredHeader { final_block: bool },
    Stored { remaining: usize, final_block: bool },
    DynamicHeader { final_block: bool },
    Compressed { final_block: bool },
    Finished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingMatch {
    remaining: usize,
    distance: usize,
}

/// A 64 KiB history ring for Deflate64 back-references.
struct History {
    bytes: Box<[u8]>,
    write_pos: usize,
    len: usize,
}

impl std::fmt::Debug for History {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("History")
            .field("len", &self.len)
            .field("write_pos", &self.write_pos)
            .finish()
    }
}

impl History {
    fn new() -> Self {
        Self {
            bytes: vec![0u8; DEFLATE64_WINDOW_SIZE].into_boxed_slice(),
            write_pos: 0,
            len: 0,
        }
    }

    fn reset(&mut self) {
        self.write_pos = 0;
        self.len = 0;
    }

    fn push(&mut self, byte: u8) {
        self.bytes[self.write_pos] = byte;
        self.write_pos += 1;
        if self.write_pos == DEFLATE64_WINDOW_SIZE {
            self.write_pos = 0;
        }
        if self.len < DEFLATE64_WINDOW_SIZE {
            self.len += 1;
        }
    }

    const fn len(&self) -> usize {
        self.len
    }

    /// Copy a match of `out.len()` bytes from `distance` positions behind the
    /// next write position, updating the ring atomically. Returns false when
    /// the distance is invalid or the requested slice exceeds the window.
    fn copy_match_to(&mut self, distance: usize, out: &mut [u8]) -> bool {
        let window = DEFLATE64_WINDOW_SIZE;
        if distance == 0 || distance > self.len || out.len() > window {
            return false;
        }
        let count = out.len();
        if count == 0 {
            return true;
        }
        let read = (self.write_pos + window - distance) % window;
        if distance >= count {
            let mut copied = 0usize;
            let mut cursor = read;
            while copied < count {
                let available = (window - cursor).min(count - copied);
                out[copied..copied + available]
                    .copy_from_slice(&self.bytes[cursor..cursor + available]);
                copied += available;
                cursor = (cursor + available) % window;
            }
        } else {
            let mut copied = 0usize;
            let mut cursor = read;
            while copied < distance {
                let available = (window - cursor).min(distance - copied);
                out[copied..copied + available]
                    .copy_from_slice(&self.bytes[cursor..cursor + available]);
                copied += available;
                cursor = (cursor + available) % window;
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
            let space = window - self.write_pos;
            let chunk = space.min(count - appended);
            self.bytes[self.write_pos..self.write_pos + chunk]
                .copy_from_slice(&out[appended..appended + chunk]);
            appended += chunk;
            self.write_pos = (self.write_pos + chunk) % window;
        }
        self.len = (self.len + count).min(window);
        true
    }
}

/// Streaming raw Deflate64 decoder.
pub struct Deflate64Decoder {
    data: Vec<u8>,
    cursor: Cursor,
    consumed_before: u64,
    state: State,
    lit_table: HuffmanTable,
    dist_table: HuffmanTable,
    history: History,
    pending_match: Option<PendingMatch>,
    total_output: u64,
    output_limit: u64,
    error: Option<CodecError>,
}

impl std::fmt::Debug for Deflate64Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deflate64Decoder")
            .field("state", &self.state)
            .field("buffered_input", &self.data.len())
            .field("cursor", &self.cursor)
            .field("total_output", &self.total_output)
            .field("output_limit", &self.output_limit)
            .field("pending_match", &self.pending_match)
            .finish()
    }
}

impl Default for Deflate64Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Deflate64Decoder {
    /// Create a decoder with no output limit.
    pub fn new() -> Self {
        Self::with_output_limit(u64::MAX)
    }

    /// Create a decoder whose total emitted bytes may not exceed `limit`.
    pub fn with_output_limit(limit: u64) -> Self {
        Self {
            data: Vec::new(),
            cursor: Cursor::default(),
            consumed_before: 0,
            state: State::BlockHeader,
            lit_table: HuffmanTable::empty(),
            dist_table: HuffmanTable::empty(),
            history: History::new(),
            pending_match: None,
            total_output: 0,
            output_limit: limit,
            error: None,
        }
    }

    /// Reset all stream state, including the history window, for a new member.
    pub fn reset(&mut self) {
        self.reset_with_output_limit(self.output_limit);
    }

    /// Reset for a new member and set its output limit, reusing allocations.
    pub fn reset_with_output_limit(&mut self, limit: u64) {
        self.data.clear();
        self.cursor = Cursor::default();
        self.consumed_before = 0;
        self.state = State::BlockHeader;
        self.lit_table.clear_reusable();
        self.dist_table.clear_reusable();
        self.history.reset();
        self.pending_match = None;
        self.total_output = 0;
        self.output_limit = limit;
        self.error = None;
    }

    pub fn is_finished(&self) -> bool {
        self.state == State::Finished
    }

    /// Logical bytes of the compressed stream consumed so far.
    pub fn stream_bytes_consumed(&self) -> u64 {
        self.consumed_before + self.cursor.byte as u64 + u64::from(self.cursor.bit != 0)
    }

    pub fn total_output(&self) -> u64 {
        self.total_output
    }

    pub fn output_limit(&self) -> u64 {
        self.output_limit
    }

    /// Feed up to `input.len()` compressed bytes and produce up to
    /// `output.len()` bytes. State is retained across calls.
    pub fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<DecodeOutcome, CodecError> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        if self.state == State::Finished {
            return Ok(DecodeOutcome {
                consumed_input: 0,
                produced_output: 0,
                status: DecodeStatus::Finished,
            });
        }
        let accepted = input.len();
        self.data.extend_from_slice(input);
        let mut produced = 0usize;
        let result = self.decode_inner(output, &mut produced);
        match result {
            Ok(status) => {
                self.compact();
                Ok(DecodeOutcome {
                    consumed_input: accepted,
                    produced_output: produced,
                    status,
                })
            }
            Err(error) => {
                self.error = Some(error.clone());
                Err(error)
            }
        }
    }

    fn compact(&mut self) {
        if self.cursor.byte > 0 && (self.cursor.byte > 4096 || self.cursor.byte == self.data.len())
        {
            let consumed = self.cursor.byte;
            self.data.drain(..consumed);
            self.consumed_before += consumed as u64;
            self.cursor.byte = 0;
        }
    }

    fn decode_inner(
        &mut self,
        output: &mut [u8],
        produced: &mut usize,
    ) -> Result<DecodeStatus, CodecError> {
        loop {
            match self.state {
                State::Finished => return Ok(DecodeStatus::Finished),
                State::BlockHeader => {
                    let mut cursor = self.cursor;
                    let Some(header) = cursor.read_bits(&self.data, 3) else {
                        return Ok(DecodeStatus::NeedInput);
                    };
                    let final_block = header & 1 != 0;
                    let block_type = ((header >> 1) & 3) as u8;
                    match block_type {
                        0 => {
                            cursor.align_to_byte();
                            self.cursor = cursor;
                            self.state = State::StoredHeader { final_block };
                        }
                        1 => {
                            let (lit_table, dist_table) = fixed_tables()?;
                            self.cursor = cursor;
                            self.lit_table = lit_table;
                            self.dist_table = dist_table;
                            self.state = State::Compressed { final_block };
                        }
                        2 => {
                            self.cursor = cursor;
                            self.state = State::DynamicHeader { final_block };
                        }
                        _ => return Err(CodecError::InvalidBlockType(block_type)),
                    }
                }
                State::StoredHeader { final_block } => {
                    let mut cursor = self.cursor;
                    let Some(len) = cursor.read_bits(&self.data, 16) else {
                        return Ok(DecodeStatus::NeedInput);
                    };
                    let Some(nlen) = cursor.read_bits(&self.data, 16) else {
                        return Ok(DecodeStatus::NeedInput);
                    };
                    let len = len as u16;
                    let nlen = nlen as u16;
                    if len ^ 0xFFFF != nlen {
                        return Err(CodecError::StoredLengthMismatch { len, nlen });
                    }
                    let requested = u64::from(len);
                    if self
                        .total_output
                        .checked_add(requested)
                        .filter(|&end| end <= self.output_limit)
                        .is_none()
                    {
                        return Err(CodecError::OutputLimitExceeded {
                            limit: self.output_limit,
                            produced: self.total_output,
                            requested,
                        });
                    }
                    self.cursor = cursor;
                    self.state = if len == 0 {
                        if final_block {
                            State::Finished
                        } else {
                            State::BlockHeader
                        }
                    } else {
                        State::Stored {
                            remaining: usize::from(len),
                            final_block,
                        }
                    };
                }
                State::Stored {
                    remaining,
                    final_block,
                } => {
                    let available = self.data.len().saturating_sub(self.cursor.byte);
                    if available == 0 {
                        return Ok(DecodeStatus::NeedInput);
                    }
                    let space = output.len() - *produced;
                    if space == 0 {
                        return Ok(DecodeStatus::NeedOutput);
                    }
                    let count = remaining.min(available).min(space);
                    let start = self.cursor.byte;
                    for index in 0..count {
                        let byte = self.data[start + index];
                        output[*produced + index] = byte;
                        self.history.push(byte);
                    }
                    *produced += count;
                    self.cursor.byte += count;
                    self.total_output += count as u64;
                    let left = remaining - count;
                    self.state = if left == 0 {
                        if final_block {
                            State::Finished
                        } else {
                            State::BlockHeader
                        }
                    } else {
                        State::Stored {
                            remaining: left,
                            final_block,
                        }
                    };
                }
                State::DynamicHeader { final_block } => {
                    match parse_dynamic_header(
                        &self.data,
                        self.cursor,
                        &mut self.lit_table,
                        &mut self.dist_table,
                        32,
                    ) {
                        None => return Ok(DecodeStatus::NeedInput),
                        Some(Err(error)) => return Err(error),
                        Some(Ok(cursor)) => {
                            self.cursor = cursor;
                            self.state = State::Compressed { final_block };
                        }
                    }
                }
                State::Compressed { final_block } => {
                    if *produced == output.len() {
                        return Ok(DecodeStatus::NeedOutput);
                    }
                    if let Some(pending) = self.pending_match {
                        let space = output.len() - *produced;
                        let count = pending.remaining.min(space).min(DEFLATE64_WINDOW_SIZE);
                        let destination = &mut output[*produced..*produced + count];
                        if !self.history.copy_match_to(pending.distance, destination) {
                            return Err(CodecError::InvalidDistance(pending.distance as u32));
                        }
                        *produced += count;
                        self.total_output += count as u64;
                        let left = pending.remaining - count;
                        if left == 0 {
                            self.pending_match = None;
                        } else {
                            self.pending_match = Some(PendingMatch {
                                remaining: left,
                                distance: pending.distance,
                            });
                            return Ok(DecodeStatus::NeedOutput);
                        }
                        continue;
                    }

                    let cursor = self.cursor;
                    let Some((symbol, bits)) = self.lit_table.decode_symbol(&cursor, &self.data)?
                    else {
                        return Ok(DecodeStatus::NeedInput);
                    };

                    if symbol < 256 {
                        if self
                            .total_output
                            .checked_add(1)
                            .filter(|&end| end <= self.output_limit)
                            .is_none()
                        {
                            return Err(CodecError::OutputLimitExceeded {
                                limit: self.output_limit,
                                produced: self.total_output,
                                requested: 1,
                            });
                        }
                        if *produced == output.len() {
                            return Ok(DecodeStatus::NeedOutput);
                        }
                        let mut cursor = cursor;
                        cursor.consume_bits(usize::from(bits));
                        self.cursor = cursor;
                        let byte = symbol as u8;
                        output[*produced] = byte;
                        *produced += 1;
                        self.history.push(byte);
                        self.total_output += 1;
                        continue;
                    }

                    if symbol == 256 {
                        let mut cursor = cursor;
                        cursor.consume_bits(usize::from(bits));
                        self.cursor = cursor;
                        self.state = if final_block {
                            State::Finished
                        } else {
                            State::BlockHeader
                        };
                        continue;
                    }

                    if symbol > 285 {
                        return Err(CodecError::InvalidSymbol(symbol));
                    }

                    let mut match_cursor = cursor;
                    match_cursor.consume_bits(usize::from(bits));
                    let length_index = usize::from(symbol - 257);
                    let Some(length_extra) =
                        match_cursor.read_bits(&self.data, LENGTH64_EXTRA[length_index])
                    else {
                        return Ok(DecodeStatus::NeedInput);
                    };
                    let length = LENGTH64_BASE[length_index] + length_extra as usize;
                    let Some((distance_symbol, distance_bits)) =
                        self.dist_table.decode_symbol(&match_cursor, &self.data)?
                    else {
                        return Ok(DecodeStatus::NeedInput);
                    };
                    if distance_symbol >= 32 {
                        return Err(CodecError::InvalidSymbol(distance_symbol));
                    }
                    let distance_index = usize::from(distance_symbol);
                    match_cursor.consume_bits(usize::from(distance_bits));
                    let Some(distance_extra) =
                        match_cursor.read_bits(&self.data, DIST64_EXTRA[distance_index])
                    else {
                        return Ok(DecodeStatus::NeedInput);
                    };
                    let distance = DIST64_BASE[distance_index] + distance_extra as usize;
                    if distance == 0
                        || distance > DEFLATE64_WINDOW_SIZE
                        || distance > self.history.len()
                    {
                        return Err(CodecError::InvalidDistance(distance as u32));
                    }
                    let requested = length as u64;
                    if self
                        .total_output
                        .checked_add(requested)
                        .filter(|&end| end <= self.output_limit)
                        .is_none()
                    {
                        return Err(CodecError::OutputLimitExceeded {
                            limit: self.output_limit,
                            produced: self.total_output,
                            requested,
                        });
                    }
                    self.cursor = match_cursor;
                    self.pending_match = Some(PendingMatch {
                        remaining: length,
                        distance,
                    });
                }
            }
        }
    }
}

/// Amounts accepted/produced by one [`Deflate64Decoder::decode`] call.
pub use crate::deflate::DecodeOutcome;

const LENGTH64_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 3,
];
const LENGTH64_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16,
];
const DIST64_BASE: [usize; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
];
const DIST64_EXTRA: [u8; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];

/// Decode one complete raw Deflate64 stream into a new `Vec<u8>`.
///
/// `output_limit` bounds the total output. Extra complete bytes after the
/// final block are rejected with [`CodecError::TrailingData`].
pub fn decompress_deflate64(input: &[u8], output_limit: usize) -> Result<Vec<u8>, CodecError> {
    let mut decoder = Deflate64Decoder::with_output_limit(output_limit as u64);
    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut fed = 0usize;
    loop {
        let chunk = if fed < input.len() {
            let end = (fed + buffer.len()).min(input.len());
            let chunk = &input[fed..end];
            fed = end;
            chunk
        } else {
            &[]
        };
        let outcome = decoder.decode(chunk, &mut buffer)?;
        output.extend_from_slice(&buffer[..outcome.produced_output]);
        match outcome.status {
            DecodeStatus::Finished => {
                if decoder.stream_bytes_consumed() != input.len() as u64 {
                    return Err(CodecError::TrailingData);
                }
                return Ok(output);
            }
            DecodeStatus::NeedInput => {
                if fed >= input.len() {
                    return Err(CodecError::UnexpectedEof);
                }
            }
            DecodeStatus::NeedOutput => {}
        }
    }
}
