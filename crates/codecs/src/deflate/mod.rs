//! Raw DEFLATE (RFC 1951) decoder with explicit input, output, and limit state.
//!
//! The decoder never reads from a file and never writes outside the output
//! slice. When a call returns [`DecodeStatus::NeedInput`] or
//! [`DecodeStatus::NeedOutput`], all consumed bits, partial matches, Huffman
//! tables, and the 32 KiB history are retained for the next call.

mod bit;
mod huffman;

pub use bit::BitReader;
pub(crate) use bit::Cursor;
pub(crate) use huffman::HuffmanTable;

use crate::error::{CodecError, HuffmanError};
use crate::lz77::{HistoryWindow, WINDOW_SIZE};

/// Result of one decoder call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeStatus {
    /// All buffered input was consumed while more bits are required.
    NeedInput,
    /// More output capacity is required; state has been retained.
    NeedOutput,
    /// The final block's end-of-block symbol was consumed.
    Finished,
}

/// Amounts accepted/produced by one [`DeflateDecoder::decode`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeOutcome {
    /// Bytes from this call's `input` slice accepted into the decoder buffer.
    pub consumed_input: usize,
    /// Bytes written into the output slice during this call.
    pub produced_output: usize,
    pub status: DecodeStatus,
}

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

/// Streaming raw DEFLATE decoder.
pub struct DeflateDecoder {
    data: Vec<u8>,
    cursor: Cursor,
    consumed_before: u64,
    state: State,
    lit_table: HuffmanTable,
    dist_table: HuffmanTable,
    history: HistoryWindow,
    pending_match: Option<PendingMatch>,
    total_output: u64,
    output_limit: u64,
    error: Option<CodecError>,
}

impl std::fmt::Debug for DeflateDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeflateDecoder")
            .field("state", &self.state)
            .field("buffered_input", &self.data.len())
            .field("cursor", &self.cursor)
            .field("total_output", &self.total_output)
            .field("output_limit", &self.output_limit)
            .field("pending_match", &self.pending_match)
            .finish()
    }
}

impl Default for DeflateDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DeflateDecoder {
    /// Create a decoder with no output limit. Archive use cases should prefer
    /// [`DeflateDecoder::with_output_limit`] so declared sizes bound decoding.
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
            history: HistoryWindow::new(),
            pending_match: None,
            total_output: 0,
            output_limit: limit,
            error: None,
        }
    }

    /// Reset all stream state, including the history window, for a new member.
    /// The 32 KiB history allocation is reused; stale bytes are never visible.
    pub fn reset(&mut self) {
        self.reset_with_output_limit(self.output_limit);
    }

    /// Reset for a new member and set its output limit, reusing the history
    /// allocation and any buffered capacity from the previous entry.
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

    /// Logical bytes of the compressed stream consumed so far. Once finished,
    /// a trailing partial byte is counted as consumed and any later complete
    /// bytes remain trailing data.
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
    /// `output.len()` bytes.
    ///
    /// Input is buffered, so `consumed_input` reports acceptance into that
    /// buffer rather than logical stream consumption; use
    /// [`DeflateDecoder::stream_bytes_consumed`] for the latter.
    ///
    /// A zero-length output slice cannot make progress in a compressed block:
    /// the decoder returns `NeedOutput` with zero produced bytes until the
    /// caller supplies capacity. On `Err`, discard any bytes written into
    /// `output` during that call; no `produced_output` count is returned.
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
                        30,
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
                    // Do not consume the next symbol or match header while the
                    // caller has no output capacity. This gives a deterministic
                    // NeedOutput boundary even when the next symbol would be
                    // end-of-block.
                    if *produced == output.len() {
                        return Ok(DecodeStatus::NeedOutput);
                    }
                    if let Some(pending) = self.pending_match {
                        let space = output.len() - *produced;
                        if space == 0 {
                            return Ok(DecodeStatus::NeedOutput);
                        }
                        let count = pending.remaining.min(space);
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

                    // Parse the entire match header on a local cursor. If any
                    // field lacks bits, nothing is committed and a later call
                    // re-parses the same bits with more buffered input.
                    let mut match_cursor = cursor;
                    match_cursor.consume_bits(usize::from(bits));
                    let length_index = usize::from(symbol - 257);
                    let Some(length_extra) =
                        match_cursor.read_bits(&self.data, LENGTH_EXTRA[length_index])
                    else {
                        return Ok(DecodeStatus::NeedInput);
                    };
                    let length = LENGTH_BASE[length_index] + length_extra as usize;
                    let Some((distance_symbol, distance_bits)) =
                        self.dist_table.decode_symbol(&match_cursor, &self.data)?
                    else {
                        return Ok(DecodeStatus::NeedInput);
                    };
                    if distance_symbol >= 30 {
                        return Err(CodecError::InvalidSymbol(distance_symbol));
                    }
                    let distance_index = usize::from(distance_symbol);
                    match_cursor.consume_bits(usize::from(distance_bits));
                    let Some(distance_extra) =
                        match_cursor.read_bits(&self.data, DIST_EXTRA[distance_index])
                    else {
                        return Ok(DecodeStatus::NeedInput);
                    };
                    let distance = DIST_BASE[distance_index] + distance_extra as usize;
                    if distance == 0 || distance > WINDOW_SIZE || distance > self.history.len() {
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

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn build_fixed_tables() -> Result<(HuffmanTable, HuffmanTable), CodecError> {
    let mut lit_lengths = [0u8; 288];
    for length in &mut lit_lengths[..144] {
        *length = 8;
    }
    for length in &mut lit_lengths[144..256] {
        *length = 9;
    }
    for length in &mut lit_lengths[256..280] {
        *length = 7;
    }
    for length in &mut lit_lengths[280..] {
        *length = 8;
    }
    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTable::from_lengths(&lit_lengths).map_err(CodecError::Huffman)?,
        HuffmanTable::from_lengths(&dist_lengths).map_err(CodecError::Huffman)?,
    ))
}

/// Fixed Huffman tables are immutable and identical for every DEFLATE block.
/// Cache them once; cloning a table only clones the shared symbol Arc.
pub(crate) fn fixed_tables() -> Result<(HuffmanTable, HuffmanTable), CodecError> {
    static CACHE: std::sync::OnceLock<Result<(HuffmanTable, HuffmanTable), CodecError>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(build_fixed_tables).clone()
}

/// Speculatively parse a complete dynamic header. `None` means more bits are
/// required; the caller's cursor is untouched in every case.
#[allow(clippy::option_option)]
pub(crate) fn parse_dynamic_header(
    data: &[u8],
    start: Cursor,
    lit_table: &mut HuffmanTable,
    dist_table: &mut HuffmanTable,
    max_distance_symbols: usize,
) -> Option<Result<Cursor, CodecError>> {
    let mut cursor = start;
    let header = cursor.read_bits(data, 14)?;
    let hlit = (header & 0x1F) as usize + 257;
    let hdist = ((header >> 5) & 0x1F) as usize + 1;
    let hclen = ((header >> 10) & 0x0F) as usize + 4;
    if hlit > 286 || hdist > max_distance_symbols {
        return Some(Err(CodecError::Huffman(HuffmanError::TooManySymbols)));
    }

    let mut code_lengths = [0u8; 19];
    for &symbol in CODE_LENGTH_ORDER.iter().take(hclen) {
        let length = cursor.read_bits(data, 3)?;
        code_lengths[symbol] = length as u8;
    }
    let code_table = match HuffmanTable::from_lengths(&code_lengths) {
        Ok(table) => table,
        Err(error) => return Some(Err(CodecError::Huffman(error))),
    };
    if code_table.is_empty() {
        return Some(Err(CodecError::Huffman(HuffmanError::EmptyTree)));
    }
    if code_table.incomplete {
        return Some(Err(CodecError::Huffman(HuffmanError::Incomplete)));
    }

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let (symbol, bits) = match code_table.decode_symbol(&cursor, data) {
            Ok(Some(symbol)) => symbol,
            Ok(None) => return None,
            Err(error) => return Some(Err(error)),
        };
        cursor.consume_bits(usize::from(bits));
        match symbol {
            0..=15 => lengths.push(symbol as u8),
            16 => {
                let Some(&previous) = lengths.last() else {
                    return Some(Err(CodecError::Huffman(HuffmanError::InvalidRepeat)));
                };
                let extra = cursor.read_bits(data, 2)?;
                let repeat = 3 + extra as usize;
                if lengths.len() + repeat > total {
                    return Some(Err(CodecError::Huffman(HuffmanError::InvalidRepeat)));
                }
                lengths.extend(std::iter::repeat_n(previous, repeat));
            }
            17 => {
                let extra = cursor.read_bits(data, 3)?;
                let repeat = 3 + extra as usize;
                if lengths.len() + repeat > total {
                    return Some(Err(CodecError::Huffman(HuffmanError::InvalidRepeat)));
                }
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            18 => {
                let extra = cursor.read_bits(data, 7)?;
                let repeat = 11 + extra as usize;
                if lengths.len() + repeat > total {
                    return Some(Err(CodecError::Huffman(HuffmanError::InvalidRepeat)));
                }
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            other => return Some(Err(CodecError::InvalidSymbol(other))),
        }
    }

    let (lit_lengths, dist_lengths) = lengths.split_at(hlit);
    if let Err(error) = lit_table.rebuild_from_lengths(lit_lengths) {
        return Some(Err(CodecError::Huffman(error)));
    }
    if lit_table.is_empty() {
        return Some(Err(CodecError::Huffman(HuffmanError::EmptyTree)));
    }
    if lit_lengths[256] == 0 {
        return Some(Err(CodecError::Huffman(HuffmanError::MissingEndOfBlock)));
    }
    if lit_table.incomplete && !(lit_table.max_bits == 1 && lit_table.symbol_count == 1) {
        return Some(Err(CodecError::Huffman(HuffmanError::Incomplete)));
    }

    if let Err(error) = dist_table.rebuild_from_lengths(dist_lengths) {
        return Some(Err(CodecError::Huffman(error)));
    }
    if dist_table.incomplete && !(dist_table.max_bits == 1 && dist_table.symbol_count == 1) {
        return Some(Err(CodecError::Huffman(HuffmanError::Incomplete)));
    }
    Some(Ok(cursor))
}

/// Fast path for a raw DEFLATE stream made only of multiple stored blocks.
/// Stored blocks carry independent byte payloads, so they can be copied in
/// parallel. Any non-stored block, malformed header, trailing data or output
/// limit excess returns `None` and falls back to the full streaming decoder.
fn try_decompress_stored_blocks(input: &[u8], output_limit: usize) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut blocks: Vec<(usize, usize)> = Vec::new();
    let mut total = 0usize;
    loop {
        let header = *input.get(pos)?;
        pos += 1;
        let last = header & 1 != 0;
        if (header >> 1) & 3 != 0 {
            return None;
        }
        let length_bytes = input.get(pos..pos + 2)?;
        let length = usize::from(u16::from_le_bytes(length_bytes.try_into().ok()?));
        let complement_bytes = input.get(pos + 2..pos + 4)?;
        let complement = u16::from_le_bytes(complement_bytes.try_into().ok()?);
        if u16::from_le_bytes([length as u8, (length >> 8) as u8]) != !complement {
            return None;
        }
        pos += 4;
        let end = pos.checked_add(length)?;
        if end > input.len() {
            return None;
        }
        total = total.checked_add(length)?;
        if total > output_limit {
            return None;
        }
        blocks.push((pos, length));
        pos = end;
        if last {
            break;
        }
    }
    if pos != input.len() || blocks.len() <= 1 {
        return None;
    }
    let workers = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .min(blocks.len());
    type Slot = std::sync::Mutex<Option<Vec<u8>>>;
    let results: Vec<Slot> = blocks.iter().map(|_| std::sync::Mutex::new(None)).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if index >= blocks.len() {
                    break;
                }
                let (start, length) = blocks[index];
                *results[index].lock().unwrap() = Some(input[start..start + length].to_vec());
            });
        }
    });
    let mut output = Vec::with_capacity(total);
    for slot in results {
        output.extend_from_slice(
            &slot
                .into_inner()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .expect("DEFLATE stored block worker produced no result"),
        );
    }
    Some(output)
}

/// Decode one complete raw DEFLATE stream into a new `Vec<u8>`.
///
/// `output_limit` bounds the total output. Extra complete bytes after the
/// final block are rejected with [`CodecError::TrailingData`].
pub fn decompress(input: &[u8], output_limit: usize) -> Result<Vec<u8>, CodecError> {
    if let Some(output) = try_decompress_stored_blocks(input, output_limit) {
        return Ok(output);
    }
    let mut decoder = DeflateDecoder::with_output_limit(output_limit as u64);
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

/// Decode a raw DEFLATE stream with a preset history dictionary (for example
/// a previous MSZIP block). The dictionary is replayed through the normal
/// 32 KiB history ring and does not count toward the output limit.
pub fn decompress_with_dictionary(
    input: &[u8],
    output_limit: usize,
    dictionary: &[u8],
) -> Result<Vec<u8>, CodecError> {
    if let Some(output) = try_decompress_stored_blocks(input, output_limit) {
        return Ok(output);
    }
    let mut decoder = DeflateDecoder::with_output_limit(output_limit as u64);
    decoder.history = HistoryWindow::from_bytes(dictionary);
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

#[cfg(test)]
mod tests;
