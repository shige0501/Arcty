//! Raw DEFLATE (RFC 1951) decoder with explicit input, output, and limit state.
//!
//! The decoder never reads from a file and never writes outside the output
//! slice. When a call returns [`DecodeStatus::NeedInput`] or
//! [`DecodeStatus::NeedOutput`], all consumed bits, partial matches, Huffman
//! tables, and the 32 KiB history are retained for the next call.

mod bit;
mod huffman;

pub use bit::BitReader;

use crate::error::{CodecError, HuffmanError};
use crate::lz77::{HistoryWindow, WINDOW_SIZE};
use bit::Cursor;
use huffman::HuffmanTable;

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
    pub fn reset(&mut self) {
        *self = Self::with_output_limit(self.output_limit);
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
                    match parse_dynamic_header(&self.data, self.cursor) {
                        None => return Ok(DecodeStatus::NeedInput),
                        Some(Err(error)) => return Err(error),
                        Some(Ok((cursor, lit_table, dist_table))) => {
                            self.cursor = cursor;
                            self.lit_table = lit_table;
                            self.dist_table = dist_table;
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
                        for index in 0..count {
                            let Some(byte) = self.history.byte_at_distance(pending.distance) else {
                                return Err(CodecError::InvalidDistance(pending.distance as u32));
                            };
                            output[*produced + index] = byte;
                            self.history.push(byte);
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

fn fixed_tables() -> Result<(HuffmanTable, HuffmanTable), CodecError> {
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

/// Speculatively parse a complete dynamic header. `None` means more bits are
/// required; the caller's cursor is untouched in every case.
#[allow(clippy::option_option)]
fn parse_dynamic_header(
    data: &[u8],
    start: Cursor,
) -> Option<Result<(Cursor, HuffmanTable, HuffmanTable), CodecError>> {
    let mut cursor = start;
    let header = cursor.read_bits(data, 14)?;
    let hlit = (header & 0x1F) as usize + 257;
    let hdist = ((header >> 5) & 0x1F) as usize + 1;
    let hclen = ((header >> 10) & 0x0F) as usize + 4;
    if hlit > 286 || hdist > 30 {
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
    let lit_table = match HuffmanTable::from_lengths(lit_lengths) {
        Ok(table) => table,
        Err(error) => return Some(Err(CodecError::Huffman(error))),
    };
    if lit_table.is_empty() {
        return Some(Err(CodecError::Huffman(HuffmanError::EmptyTree)));
    }
    if lit_lengths[256] == 0 {
        return Some(Err(CodecError::Huffman(HuffmanError::MissingEndOfBlock)));
    }
    if lit_table.incomplete && !(lit_table.max_bits == 1 && lit_table.symbol_count == 1) {
        return Some(Err(CodecError::Huffman(HuffmanError::Incomplete)));
    }

    let dist_table = match HuffmanTable::from_lengths(dist_lengths) {
        Ok(table) => table,
        Err(error) => return Some(Err(CodecError::Huffman(error))),
    };
    if dist_table.incomplete && !(dist_table.max_bits == 1 && dist_table.symbol_count == 1) {
        return Some(Err(CodecError::Huffman(HuffmanError::Incomplete)));
    }
    Some(Ok((cursor, lit_table, dist_table)))
}

/// Decode one complete raw DEFLATE stream into a new `Vec<u8>`.
///
/// `output_limit` bounds the total output. Extra complete bytes after the
/// final block are rejected with [`CodecError::TrailingData`].
pub fn decompress(input: &[u8], output_limit: usize) -> Result<Vec<u8>, CodecError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct BitWriter {
        bytes: Vec<u8>,
        current: u8,
        used: u8,
    }

    impl BitWriter {
        fn push_bits(&mut self, value: u32, count: u8) {
            for index in 0..count {
                let bit = ((value >> index) & 1) as u8;
                self.current |= bit << self.used;
                self.used += 1;
                if self.used == 8 {
                    self.bytes.push(self.current);
                    self.current = 0;
                    self.used = 0;
                }
            }
        }

        fn push_code(&mut self, code: u32, length: u8) {
            for index in (0..length).rev() {
                self.push_bits((code >> index) & 1, 1);
            }
        }

        fn finish(mut self) -> Vec<u8> {
            if self.used != 0 {
                self.bytes.push(self.current);
            }
            self.bytes
        }
    }

    // Code-length alphabet indexed by symbol: symbol 0 -> 1 bit,
    // symbol 1 -> 10, symbol 18 -> 11. HCLEN=18 covers order position 17,
    // which is symbol 1.
    const STANDARD_CODE_LENGTHS: [u8; 19] =
        [1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    fn dynamic_header(
        writer: &mut BitWriter,
        hlit: usize,
        hdist: usize,
        hclen: usize,
        code_lengths: &[u8; 19],
        final_block: bool,
    ) {
        writer.push_bits(u32::from(final_block), 1);
        writer.push_bits(2, 2); // BTYPE = 10 (dynamic), packed LSB-first
        writer.push_bits((hlit - 257) as u32, 5);
        writer.push_bits((hdist - 1) as u32, 5);
        writer.push_bits((hclen - 4) as u32, 4);
        for &symbol in CODE_LENGTH_ORDER.iter().take(hclen) {
            writer.push_bits(u32::from(code_lengths[symbol]), 3);
        }
    }

    fn emit_zero_run(writer: &mut BitWriter, count: usize) {
        let mut left = count;
        while left > 0 {
            let run = left.min(138);
            debug_assert!(run >= 11);
            writer.push_code(0b11, 2); // code-length symbol 18
            writer.push_bits((run - 11) as u32, 7);
            left -= run;
        }
    }

    #[test]
    fn dynamic_literal_only_stream_needs_no_distance_codes() {
        let mut writer = BitWriter::default();
        dynamic_header(&mut writer, 257, 1, 18, &STANDARD_CODE_LENGTHS, true);
        emit_zero_run(&mut writer, 65); // lengths[0..65] = 0
        writer.push_code(0b10, 2); // lengths[65] = 1 ('A')
        emit_zero_run(&mut writer, 190); // lengths[66..256] = 0
        writer.push_code(0b10, 2); // lengths[256] = 1 (EOB)
        writer.push_code(0, 1); // the only distance length is 0
        writer.push_code(0, 1); // literal 'A' canonical code 0
        writer.push_code(1, 1); // end-of-block canonical code 1
        let bytes = writer.finish();
        assert_eq!(decompress(&bytes, 1).unwrap(), b"A");
        assert!(matches!(
            decompress(&bytes, 0),
            Err(CodecError::OutputLimitExceeded { .. })
        ));
    }

    #[test]
    fn dynamic_header_rejects_missing_end_of_block() {
        let mut writer = BitWriter::default();
        dynamic_header(&mut writer, 257, 1, 18, &STANDARD_CODE_LENGTHS, true);
        emit_zero_run(&mut writer, 65);
        writer.push_code(0b10, 2); // only symbol 65 has length 1
        emit_zero_run(&mut writer, 191);
        writer.push_code(0, 1); // distance length 0
        let bytes = writer.finish();
        assert!(matches!(
            decompress(&bytes, 16),
            Err(CodecError::Huffman(HuffmanError::MissingEndOfBlock))
        ));
    }

    #[test]
    fn dynamic_header_rejects_oversubscribed_literal_tree() {
        let mut writer = BitWriter::default();
        dynamic_header(&mut writer, 257, 1, 18, &STANDARD_CODE_LENGTHS, true);
        emit_zero_run(&mut writer, 65);
        writer.push_code(0b10, 2);
        writer.push_code(0b10, 2); // three total codes of length 1
        emit_zero_run(&mut writer, 189);
        writer.push_code(0b10, 2);
        writer.push_code(0, 1);
        let bytes = writer.finish();
        assert!(matches!(
            decompress(&bytes, 16),
            Err(CodecError::Huffman(HuffmanError::Oversubscribed))
        ));
    }

    #[test]
    fn dynamic_header_rejects_first_repeat_16_and_excessive_repeat() {
        // Code-length alphabet: symbol 16 -> 0, symbol 0 -> 10, symbol 18 -> 11.
        let mut code_lengths = [0u8; 19];
        code_lengths[16] = 1;
        code_lengths[0] = 2;
        code_lengths[18] = 2;
        let mut writer = BitWriter::default();
        dynamic_header(&mut writer, 257, 1, 4, &code_lengths, true);
        writer.push_code(0, 1); // symbol 16 before any previous length
        writer.push_bits(0, 2);
        let bytes = writer.finish();
        assert!(matches!(
            decompress(&bytes, 16),
            Err(CodecError::Huffman(HuffmanError::InvalidRepeat))
        ));

        let mut writer = BitWriter::default();
        dynamic_header(&mut writer, 257, 1, 18, &STANDARD_CODE_LENGTHS, true);
        writer.push_code(0b11, 2);
        writer.push_bits(127, 7); // 138 zeros
        writer.push_code(0b11, 2);
        writer.push_bits(127, 7); // another 138 would exceed 258 lengths
        let bytes = writer.finish();
        assert!(matches!(
            decompress(&bytes, 16),
            Err(CodecError::Huffman(HuffmanError::InvalidRepeat))
        ));
    }

    #[test]
    fn dynamic_header_rejects_incomplete_code_length_tree() {
        let mut code_lengths = [0u8; 19];
        code_lengths[16] = 1; // one 1-bit code leaves the other branch unused
        let mut writer = BitWriter::default();
        dynamic_header(&mut writer, 257, 1, 4, &code_lengths, true);
        let bytes = writer.finish();
        assert!(matches!(
            decompress(&bytes, 16),
            Err(CodecError::Huffman(HuffmanError::Incomplete))
        ));
    }

    #[test]
    fn dynamic_header_rejects_excessive_hlit_and_hdist() {
        let mut writer = BitWriter::default();
        dynamic_header(&mut writer, 287, 1, 4, &STANDARD_CODE_LENGTHS, true);
        let bytes = writer.finish();
        assert!(matches!(
            decompress(&bytes, 16),
            Err(CodecError::Huffman(HuffmanError::TooManySymbols))
        ));

        let mut writer = BitWriter::default();
        dynamic_header(&mut writer, 257, 31, 4, &STANDARD_CODE_LENGTHS, true);
        let bytes = writer.finish();
        assert!(matches!(
            decompress(&bytes, 16),
            Err(CodecError::Huffman(HuffmanError::TooManySymbols))
        ));
    }
}
