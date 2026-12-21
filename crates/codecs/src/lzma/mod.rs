//! Self-contained LZMA1 and LZMA2 decoders.
//!
//! The implementation follows the public LZMA SDK format description
//! (`lzma.txt`, `LzmaDec.c`, `Lzma2Dec.c` from 7-Zip, public domain). It keeps
//! the whole decoded history in the output buffer, so memory use is bounded by
//! the declared unpacked size rather than by the declared dictionary size; the
//! dictionary size is still enforced as a maximum match distance and as a
//! configurable resource limit before any allocation happens.
//!
//! No file-system, path, clock, or threading facilities are used here.

use crate::CodecError;

/// Resource limits applied before and while decoding an LZMA stream.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Eq, Ord, Hash)]
pub struct LzmaLimits {
    /// Largest dictionary declared in stream properties that will be accepted.
    pub max_dictionary_size: u64,
    /// Largest output that a single call may produce.
    pub max_output_size: u64,
}

impl Default for LzmaLimits {
    fn default() -> Self {
        Self {
            max_dictionary_size: 64 * 1024 * 1024,
            max_output_size: 1024 * 1024 * 1024,
        }
    }
}

/// Decoded LZMA properties (lc, lp, pb and dictionary size).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaProperties {
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
    pub dictionary_size: u32,
}

impl LzmaProperties {
    /// Parses the five-byte property block used by the 7z LZMA coder.
    pub fn parse(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() != 5 {
            return Err(CodecError::InvalidLzmaProperties(
                "LZMA properties must be exactly five bytes",
            ));
        }
        let (lc, lp, pb) = parse_lc_lp_pb(bytes[0])?;
        let dictionary_size = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        if dictionary_size == 0 {
            return Err(CodecError::InvalidLzmaProperties(
                "LZMA dictionary size is zero",
            ));
        }
        Ok(Self {
            lc,
            lp,
            pb,
            dictionary_size,
        })
    }
}

/// Parses the packed `lc`, `lp` and `pb` values shared by LZMA1 and LZMA2.
fn parse_lc_lp_pb(byte: u8) -> Result<(u8, u8, u8), CodecError> {
    let mut value = u32::from(byte);
    if value >= 9 * 5 * 5 {
        return Err(CodecError::InvalidLzmaProperties(
            "LZMA property byte exceeds 224",
        ));
    }
    let lc = (value % 9) as u8;
    value /= 9;
    let lp = (value % 5) as u8;
    let pb = (value / 5) as u8;
    if lc > 8 || lp > 4 || pb > 4 {
        return Err(CodecError::InvalidLzmaProperties(
            "LZMA lc, lp or pb is outside its allowed range",
        ));
    }
    if lc + lp > 4 {
        return Err(CodecError::InvalidLzmaProperties(
            "LZMA lc + lp exceeds four",
        ));
    }
    Ok((lc, lp, pb))
}

/// Decodes an LZMA2 dictionary-size property byte into a dictionary size.
pub fn lzma2_dictionary_size(property: u8) -> Result<u32, CodecError> {
    if property > 40 {
        return Err(CodecError::InvalidLzmaProperties(
            "LZMA2 dictionary property exceeds 40",
        ));
    }
    if property == 40 {
        Ok(u32::MAX)
    } else {
        Ok((2 | u32::from(property & 1)) << (u32::from(property / 2) + 11))
    }
}

const TOP_VALUE: u32 = 1 << 24;
const PROBABILITY_BITS: u32 = 11;
const PROBABILITY_TOTAL: u32 = 1 << PROBABILITY_BITS;
const MOVE_BITS: u32 = 5;
const PROBABILITY_INIT: u16 = (PROBABILITY_TOTAL / 2) as u16;

const NUM_STATES: usize = 12;
const NUM_LIT_STATES: u32 = 7;
const NUM_POS_STATES_MAX: usize = 16;
const LEN_LOW_SYMBOLS: u32 = 1 << 3;
const DIST_STATES: usize = 4;
const POS_SLOT_BITS: usize = 6;
const START_POS_MODEL_INDEX: u32 = 4;
const END_POS_MODEL_INDEX: u32 = 14;
const NUM_FULL_DISTANCES: usize = 1 << (END_POS_MODEL_INDEX as usize / 2);
const ALIGN_BITS: u32 = 4;
const ALIGN_TABLE_SIZE: usize = 1 << ALIGN_BITS;
const LITERAL_CODER_SIZE: usize = 0x300;
const MATCH_MIN_LEN: u32 = 2;

enum RangeSource<'a> {
    Slice {
        data: &'a [u8],
        pos: usize,
    },
    Reader {
        reader: Box<dyn std::io::Read + 'a>,
        buffer: Vec<u8>,
        pos: usize,
        eof: bool,
    },
}

/// Range decoder over one LZMA or LZMA2 compressed chunk.
struct RangeDecoder<'a> {
    source: RangeSource<'a>,
    position: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(input: &'a [u8]) -> Result<Self, CodecError> {
        if input.len() < 5 {
            return Err(CodecError::UnexpectedEof);
        }
        if input[0] != 0 {
            return Err(CodecError::InvalidLzmaStream(
                "range coder initial byte is not zero",
            ));
        }
        let code = u32::from_be_bytes([input[1], input[2], input[3], input[4]]);
        Ok(Self {
            source: RangeSource::Slice {
                data: input,
                pos: 5,
            },
            position: 5,
            range: 0xFFFF_FFFF,
            code,
        })
    }

    fn new_reader(reader: Box<dyn std::io::Read + 'a>) -> Result<Self, CodecError> {
        let mut header = [0u8; 5];
        let mut filled = 0usize;
        let mut source = RangeSource::Reader {
            reader,
            buffer: Vec::new(),
            pos: 0,
            eof: false,
        };
        while filled < 5 {
            match &mut source {
                RangeSource::Reader { reader, eof, .. } => {
                    let mut byte = [0u8; 1];
                    loop {
                        match reader.read(&mut byte) {
                            Ok(0) => {
                                *eof = true;
                                return Err(CodecError::UnexpectedEof);
                            }
                            Ok(_) => break,
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                            Err(error) => return Err(CodecError::Io(error.to_string())),
                        }
                    }
                    header[filled] = byte[0];
                    filled += 1;
                }
                RangeSource::Slice { .. } => return Err(CodecError::UnexpectedEof),
            }
        }
        if header[0] != 0 {
            return Err(CodecError::InvalidLzmaStream(
                "range coder initial byte is not zero",
            ));
        }
        let code = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        Ok(Self {
            source,
            position: 5,
            range: 0xFFFF_FFFF,
            code,
        })
    }

    fn read_byte(&mut self) -> Result<u8, CodecError> {
        let byte = match &mut self.source {
            RangeSource::Slice { data, pos } => {
                let byte = *data.get(*pos).ok_or(CodecError::UnexpectedEof)?;
                *pos += 1;
                byte
            }
            RangeSource::Reader {
                reader,
                buffer,
                pos,
                eof,
            } => {
                if *pos >= buffer.len() {
                    if *eof {
                        return Err(CodecError::UnexpectedEof);
                    }
                    let mut chunk = [0u8; 65_536];
                    let count = loop {
                        match reader.read(&mut chunk) {
                            Ok(count) => break count,
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                            Err(error) => return Err(CodecError::Io(error.to_string())),
                        }
                    };
                    if count == 0 {
                        *eof = true;
                        return Err(CodecError::UnexpectedEof);
                    }
                    buffer.clear();
                    buffer.extend_from_slice(&chunk[..count]);
                    *pos = 0;
                }
                let byte = buffer[*pos];
                *pos += 1;
                byte
            }
        };
        self.position += 1;
        Ok(byte)
    }

    #[inline]
    fn normalize(&mut self) -> Result<(), CodecError> {
        if self.range < TOP_VALUE {
            let byte = self.read_byte()?;
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(byte);
        }
        Ok(())
    }

    #[inline]
    fn bit(&mut self, probability: &mut u16) -> Result<u32, CodecError> {
        self.normalize()?;
        let p = u32::from(*probability);
        let bound = (self.range >> PROBABILITY_BITS) * p;
        if self.code < bound {
            self.range = bound;
            *probability = (p + ((PROBABILITY_TOTAL - p) >> MOVE_BITS)) as u16;
            Ok(0)
        } else {
            self.range -= bound;
            self.code -= bound;
            *probability = (p - (p >> MOVE_BITS)) as u16;
            Ok(1)
        }
    }

    fn direct_bits(&mut self, count: u32) -> Result<u32, CodecError> {
        let mut value = 0u32;
        for _ in 0..count {
            self.normalize()?;
            self.range >>= 1;
            let bit = if self.code >= self.range {
                self.code -= self.range;
                1
            } else {
                0
            };
            value = (value << 1) | bit;
        }
        Ok(value)
    }

    fn bit_tree(&mut self, probabilities: &mut [u16], bits: u32) -> Result<u32, CodecError> {
        let mut symbol = 1usize;
        for _ in 0..bits {
            let bit = self.bit(&mut probabilities[symbol])?;
            symbol = (symbol << 1) | bit as usize;
        }
        Ok((symbol - (1usize << bits)) as u32)
    }

    fn reverse_bit_tree(
        &mut self,
        probabilities: &mut [u16],
        bits: u32,
    ) -> Result<u32, CodecError> {
        let mut model = 1usize;
        let mut symbol = 0u32;
        for index in 0..bits {
            let bit = self.bit(&mut probabilities[model])?;
            model = (model << 1) | bit as usize;
            symbol |= bit << index;
        }
        Ok(symbol)
    }
}

#[derive(Clone)]
struct LenCoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; NUM_POS_STATES_MAX],
    mid: [[u16; 8]; NUM_POS_STATES_MAX],
    high: [u16; 256],
}

impl LenCoder {
    fn new() -> Self {
        Self {
            choice: PROBABILITY_INIT,
            choice2: PROBABILITY_INIT,
            low: [[PROBABILITY_INIT; 8]; NUM_POS_STATES_MAX],
            mid: [[PROBABILITY_INIT; 8]; NUM_POS_STATES_MAX],
            high: [PROBABILITY_INIT; 256],
        }
    }

    fn reset(&mut self) {
        self.choice = PROBABILITY_INIT;
        self.choice2 = PROBABILITY_INIT;
        for table in &mut self.low {
            table.fill(PROBABILITY_INIT);
        }
        for table in &mut self.mid {
            table.fill(PROBABILITY_INIT);
        }
        self.high.fill(PROBABILITY_INIT);
    }

    fn decode(
        &mut self,
        range: &mut RangeDecoder<'_>,
        pos_state: usize,
    ) -> Result<u32, CodecError> {
        if range.bit(&mut self.choice)? == 0 {
            range.bit_tree(&mut self.low[pos_state], 3)
        } else if range.bit(&mut self.choice2)? == 0 {
            Ok(LEN_LOW_SYMBOLS + range.bit_tree(&mut self.mid[pos_state], 3)?)
        } else {
            Ok(LEN_LOW_SYMBOLS * 2 + range.bit_tree(&mut self.high, 8)?)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkEnd {
    OutputFilled,
    EndMarker,
}

/// Output abstraction shared by the in-memory decoder and the streaming
/// decoder. Distances are one-based positions behind the end of the output.
trait LzmaOutput {
    fn output_len(&self) -> usize;
    fn output_byte(&self, distance: usize) -> Option<u8>;
    fn push_byte(&mut self, byte: u8) -> Result<(), CodecError>;
    fn append_bytes(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        for &byte in bytes {
            self.push_byte(byte)?;
        }
        Ok(())
    }
    fn reset_history(&mut self) {}
}

impl LzmaOutput for Vec<u8> {
    fn output_len(&self) -> usize {
        self.len()
    }

    fn output_byte(&self, distance: usize) -> Option<u8> {
        if distance == 0 || distance > self.len() {
            None
        } else {
            Some(self[self.len() - distance])
        }
    }

    fn push_byte(&mut self, byte: u8) -> Result<(), CodecError> {
        self.push(byte);
        Ok(())
    }

    fn append_bytes(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

/// Bounded history ring that forwards decoded bytes to a sink in chunks.
struct StreamingOutput<'a> {
    ring: Vec<u8>,
    ring_pos: usize,
    filled: usize,
    total: usize,
    pending: Vec<u8>,
    sink: &'a mut dyn FnMut(&[u8]) -> Result<(), String>,
}

impl<'a> StreamingOutput<'a> {
    fn new(window: usize, sink: &'a mut dyn FnMut(&[u8]) -> Result<(), String>) -> Self {
        let window = window.max(1);
        Self {
            ring: vec![0u8; window],
            ring_pos: 0,
            filled: 0,
            total: 0,
            pending: Vec::with_capacity(65_536),
            sink,
        }
    }

    fn flush(&mut self) -> Result<(), CodecError> {
        if !self.pending.is_empty() {
            let chunk = std::mem::take(&mut self.pending);
            let result = (self.sink)(&chunk)
                .map_err(|message| CodecError::Io(format!("LZMA output sink failed: {message}")));
            self.pending = chunk;
            self.pending.clear();
            result?;
        }
        Ok(())
    }
}

impl LzmaOutput for StreamingOutput<'_> {
    fn output_len(&self) -> usize {
        self.total
    }

    fn output_byte(&self, distance: usize) -> Option<u8> {
        if distance == 0 || distance > self.filled {
            return None;
        }
        let window = self.ring.len();
        let index = (self.ring_pos + window - distance) % window;
        Some(self.ring[index])
    }

    fn push_byte(&mut self, byte: u8) -> Result<(), CodecError> {
        let window = self.ring.len();
        self.ring[self.ring_pos] = byte;
        self.ring_pos = (self.ring_pos + 1) % window;
        if self.filled < window {
            self.filled += 1;
        }
        self.total += 1;
        self.pending.push(byte);
        if self.pending.len() >= 65_536 {
            self.flush()?;
        }
        Ok(())
    }

    fn reset_history(&mut self) {
        self.ring_pos = 0;
        self.filled = 0;
    }
}

struct LzmaState {
    lc: u32,
    lp: u32,
    pb: u32,
    dictionary_size: u32,
    state: u32,
    rep0: u32,
    rep1: u32,
    rep2: u32,
    rep3: u32,
    is_match: [u16; NUM_POS_STATES_MAX * NUM_STATES],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [u16; NUM_POS_STATES_MAX * NUM_STATES],
    pos_slot: [u16; DIST_STATES * (1 << POS_SLOT_BITS)],
    spec_pos: [u16; NUM_FULL_DISTANCES],
    align: [u16; ALIGN_TABLE_SIZE],
    len: LenCoder,
    rep_len: LenCoder,
    literals: Vec<u16>,
}

impl LzmaState {
    fn new(properties: LzmaProperties) -> Self {
        let mut state = Self {
            lc: u32::from(properties.lc),
            lp: u32::from(properties.lp),
            pb: u32::from(properties.pb),
            dictionary_size: properties.dictionary_size,
            state: 0,
            rep0: 1,
            rep1: 1,
            rep2: 1,
            rep3: 1,
            is_match: [PROBABILITY_INIT; NUM_POS_STATES_MAX * NUM_STATES],
            is_rep: [PROBABILITY_INIT; NUM_STATES],
            is_rep_g0: [PROBABILITY_INIT; NUM_STATES],
            is_rep_g1: [PROBABILITY_INIT; NUM_STATES],
            is_rep_g2: [PROBABILITY_INIT; NUM_STATES],
            is_rep0_long: [PROBABILITY_INIT; NUM_POS_STATES_MAX * NUM_STATES],
            pos_slot: [PROBABILITY_INIT; DIST_STATES * (1 << POS_SLOT_BITS)],
            spec_pos: [PROBABILITY_INIT; NUM_FULL_DISTANCES],
            align: [PROBABILITY_INIT; ALIGN_TABLE_SIZE],
            len: LenCoder::new(),
            rep_len: LenCoder::new(),
            literals: Vec::new(),
        };
        state.allocate_literals();
        state
    }

    fn allocate_literals(&mut self) {
        let count = LITERAL_CODER_SIZE << (self.lc + self.lp);
        self.literals.clear();
        self.literals.resize(count, PROBABILITY_INIT);
    }

    fn set_properties(&mut self, lc: u8, lp: u8, pb: u8) {
        self.lc = u32::from(lc);
        self.lp = u32::from(lp);
        self.pb = u32::from(pb);
        self.allocate_literals();
    }

    fn reset_state(&mut self) {
        self.state = 0;
        self.rep0 = 1;
        self.rep1 = 1;
        self.rep2 = 1;
        self.rep3 = 1;
        self.is_match.fill(PROBABILITY_INIT);
        self.is_rep.fill(PROBABILITY_INIT);
        self.is_rep_g0.fill(PROBABILITY_INIT);
        self.is_rep_g1.fill(PROBABILITY_INIT);
        self.is_rep_g2.fill(PROBABILITY_INIT);
        self.is_rep0_long.fill(PROBABILITY_INIT);
        self.pos_slot.fill(PROBABILITY_INIT);
        self.spec_pos.fill(PROBABILITY_INIT);
        self.align.fill(PROBABILITY_INIT);
        self.len.reset();
        self.rep_len.reset();
        self.literals.fill(PROBABILITY_INIT);
    }

    fn validate_distance(&self, rep0: u32, processed: u64) -> Result<usize, CodecError> {
        if rep0 == 0 {
            return Err(CodecError::InvalidLzmaStream("match distance is zero"));
        }
        let distance = u64::from(rep0);
        let window = processed.min(u64::from(self.dictionary_size));
        if distance > window {
            return Err(CodecError::InvalidLzmaStream(
                "match distance reaches before available history",
            ));
        }
        usize::try_from(distance).map_err(|_| {
            CodecError::InvalidLzmaStream("match distance does not fit the address space")
        })
    }

    fn copy_match<O: LzmaOutput>(
        output: &mut O,
        distance: usize,
        length: u32,
        target_length: usize,
    ) -> Result<(), CodecError> {
        let length = length as usize;
        let end = output
            .output_len()
            .checked_add(length)
            .ok_or(CodecError::InvalidLzmaStream("match length overflows"))?;
        if end > target_length {
            return Err(CodecError::InvalidLzmaStream(
                "match length exceeds the declared unpacked size",
            ));
        }
        for _ in 0..length {
            let byte = output
                .output_byte(distance)
                .ok_or(CodecError::InvalidLzmaStream("match distance is invalid"))?;
            output.push_byte(byte)?;
        }
        Ok(())
    }

    /// Decodes exactly `output_length` bytes from one range-coded chunk,
    /// appending to `output`. `dict_base` is the output index where the
    /// current dictionary started (reset by LZMA2 dictionary resets).
    fn decode_chunk<O: LzmaOutput>(
        &mut self,
        range: &mut RangeDecoder<'_>,
        output: &mut O,
        output_length: usize,
        dict_base: usize,
        allow_end_marker: bool,
    ) -> Result<ChunkEnd, CodecError> {
        let target_length =
            output
                .output_len()
                .checked_add(output_length)
                .ok_or(CodecError::InvalidLzmaStream(
                    "declared unpacked size overflows the output position",
                ))?;
        let pb_mask = (1u32 << self.pb) - 1;
        let lp_mask = (1u32 << self.lp) - 1;
        let lc = self.lc;

        loop {
            let at_target = output.output_len() >= target_length;
            if at_target && (!allow_end_marker || output.output_len() > target_length) {
                break;
            }
            let processed = (output.output_len() - dict_base) as u64;
            let pos_state = ((processed as u32) & pb_mask) as usize;
            let combined = pos_state * NUM_STATES + self.state as usize;
            if range.bit(&mut self.is_match[combined])? == 0 {
                // Literal byte.
                let mut context = 0usize;
                if processed != 0 {
                    let previous = output.output_byte(1).ok_or(CodecError::InvalidLzmaStream(
                        "literal context has no previous byte",
                    ))?;
                    context = ((((processed as u32) & lp_mask) << lc)
                        + (u32::from(previous) >> (8 - lc))) as usize;
                }
                let base = context * LITERAL_CODER_SIZE;
                let symbol = if self.state < NUM_LIT_STATES {
                    self.state -= if self.state < 4 { self.state } else { 3 };
                    let mut value = 1usize;
                    for _ in 0..8 {
                        let bit = range.bit(&mut self.literals[base + value])?;
                        value = (value << 1) | bit as usize;
                    }
                    (value - 0x100) as u8
                } else {
                    let rep0 = self.validate_distance(self.rep0, processed)?;
                    let mut match_byte = u32::from(
                        output
                            .output_byte(rep0)
                            .ok_or(CodecError::InvalidLzmaStream("match distance is invalid"))?,
                    );
                    let mut offset = 0x100u32;
                    self.state -= if self.state < 10 { 3 } else { 6 };
                    let mut value = 1usize;
                    for _ in 0..8 {
                        match_byte <<= 1;
                        let bit = offset;
                        offset &= match_byte;
                        let index = base + (offset + bit + value as u32) as usize;
                        let decoded = range.bit(&mut self.literals[index])?;
                        value = (value << 1) | decoded as usize;
                        if decoded == 0 {
                            offset ^= bit;
                        }
                    }
                    (value - 0x100) as u8
                };
                if at_target {
                    return Err(CodecError::InvalidLzmaStream(
                        "literal follows the declared unpacked size",
                    ));
                }
                output.push_byte(symbol)?;
                continue;
            }

            // Match or repeated match.
            if range.bit(&mut self.is_rep[self.state as usize])? == 0 {
                // New match.
                self.state += NUM_STATES as u32;
                let mut mut_length = self.len.decode(range, pos_state)?;
                let len_to_pos_state = mut_length.min(DIST_STATES as u32 - 1) as usize;
                let slot_base = len_to_pos_state * (1 << POS_SLOT_BITS);
                let pos_slot = range.bit_tree(&mut self.pos_slot[slot_base..slot_base + 64], 6)?;
                let distance = if pos_slot < START_POS_MODEL_INDEX {
                    pos_slot
                } else {
                    let direct_count = (pos_slot >> 1) - 1;
                    let low_bits = 2 | (pos_slot & 1);
                    if pos_slot < END_POS_MODEL_INDEX {
                        let mut index = ((low_bits << direct_count) + 1) as usize;
                        let mut model = 1u32;
                        for _ in 0..direct_count {
                            let bit = range.bit(&mut self.spec_pos[index])?;
                            if bit == 0 {
                                index += model as usize;
                            } else {
                                index += (model * 2) as usize;
                            }
                            model <<= 1;
                        }
                        (index as u32) - model
                    } else {
                        let high = range.direct_bits(direct_count - ALIGN_BITS)?;
                        let low = range.reverse_bit_tree(&mut self.align, ALIGN_BITS)?;
                        (low_bits << direct_count) | (high << ALIGN_BITS) | low
                    }
                };
                if distance == u32::MAX {
                    // Unknown-size legacy .lzma streams terminate at the end
                    // marker without a declared target; known-size callers
                    // pass allow_end_marker only for the post-target symbol.
                    if allow_end_marker {
                        self.state -= NUM_STATES as u32;
                        return Ok(ChunkEnd::EndMarker);
                    }
                    return Err(CodecError::InvalidLzmaStream(
                        "unexpected LZMA end marker inside a sized stream",
                    ));
                }
                if at_target {
                    return Err(CodecError::InvalidLzmaStream(
                        "match follows the declared unpacked size",
                    ));
                }
                self.rep3 = self.rep2;
                self.rep2 = self.rep1;
                self.rep1 = self.rep0;
                self.rep0 = distance
                    .checked_add(1)
                    .ok_or(CodecError::InvalidLzmaStream("match distance overflows"))?;
                self.state = if self.state < NUM_STATES as u32 + NUM_LIT_STATES {
                    NUM_LIT_STATES
                } else {
                    NUM_LIT_STATES + 3
                };
                mut_length += MATCH_MIN_LEN;
                let rep0 = self.validate_distance(self.rep0, processed)?;
                Self::copy_match(output, rep0, mut_length, target_length)?;
                continue;
            }

            // Repeated match.
            if range.bit(&mut self.is_rep_g0[self.state as usize])? == 0 {
                if range.bit(&mut self.is_rep0_long[combined])? == 0 {
                    // Short rep: copy a single byte at rep0.
                    if at_target {
                        return Err(CodecError::InvalidLzmaStream(
                            "repeated match follows the declared unpacked size",
                        ));
                    }
                    let rep0 = self.validate_distance(self.rep0, processed)?;
                    let byte = output
                        .output_byte(rep0)
                        .ok_or(CodecError::InvalidLzmaStream("match distance is invalid"))?;
                    output.push_byte(byte)?;
                    self.state = if self.state < NUM_LIT_STATES { 9 } else { 11 };
                    continue;
                }
            } else {
                let distance;
                if range.bit(&mut self.is_rep_g1[self.state as usize])? == 0 {
                    distance = self.rep1;
                } else {
                    if range.bit(&mut self.is_rep_g2[self.state as usize])? == 0 {
                        distance = self.rep2;
                    } else {
                        distance = self.rep3;
                        self.rep3 = self.rep2;
                    }
                    self.rep2 = self.rep1;
                }
                self.rep1 = self.rep0;
                self.rep0 = distance;
            }
            self.state = if self.state < NUM_LIT_STATES { 8 } else { 11 };
            let length = self.rep_len.decode(range, pos_state)? + MATCH_MIN_LEN;
            if at_target {
                return Err(CodecError::InvalidLzmaStream(
                    "repeated match follows the declared unpacked size",
                ));
            }
            let rep0 = self.validate_distance(self.rep0, processed)?;
            Self::copy_match(output, rep0, length, target_length)?;
        }
        Ok(ChunkEnd::OutputFilled)
    }
}

fn decode_lzma_known_into<O: LzmaOutput>(
    mut state: LzmaState,
    mut range: RangeDecoder<'_>,
    unpacked_size: u64,
    output: &mut O,
) -> Result<(), CodecError> {
    let length = usize::try_from(unpacked_size).map_err(|_| CodecError::OutputLimitExceeded {
        limit: unpacked_size,
        produced: 0,
        requested: unpacked_size,
    })?;
    state.decode_chunk(&mut range, output, length, 0, false)?;
    range.normalize()?;
    if range.code != 0 {
        match state.decode_chunk(&mut range, output, 0, 0, true)? {
            ChunkEnd::EndMarker => {
                range.normalize()?;
                if range.code != 0 {
                    return Err(CodecError::InvalidLzmaStream(
                        "range coder did not finish at zero after the end marker",
                    ));
                }
            }
            ChunkEnd::OutputFilled => {
                return Err(CodecError::InvalidLzmaStream(
                    "range coder did not finish at zero",
                ));
            }
        }
    }
    Ok(())
}

fn decode_lzma_known(
    state: LzmaState,
    range: RangeDecoder<'_>,
    unpacked_size: u64,
    limits: LzmaLimits,
) -> Result<Vec<u8>, CodecError> {
    let length = usize::try_from(unpacked_size).map_err(|_| CodecError::OutputLimitExceeded {
        limit: limits.max_output_size,
        produced: 0,
        requested: unpacked_size,
    })?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| CodecError::OutputLimitExceeded {
            limit: limits.max_output_size,
            produced: 0,
            requested: unpacked_size,
        })?;
    decode_lzma_known_into(state, range, unpacked_size, &mut output)?;
    Ok(output)
}

/// Decodes an LZMA1 stream (7z LZMA coder) with five-byte properties.
pub fn decompress_lzma(
    input: &[u8],
    properties: &[u8],
    unpacked_size: u64,
    limits: LzmaLimits,
) -> Result<Vec<u8>, CodecError> {
    let props = LzmaProperties::parse(properties)?;
    check_limits(props.dictionary_size, unpacked_size, limits)?;
    let state = LzmaState::new(props);
    let range = RangeDecoder::new(input)?;
    decode_lzma_known(state, range, unpacked_size, limits)
}

/// Decode a known-size legacy LZMA1 stream from a `Read` source.
pub fn decompress_lzma_reader<R: std::io::Read>(
    reader: R,
    properties: &[u8],
    unpacked_size: u64,
    limits: LzmaLimits,
) -> Result<Vec<u8>, CodecError> {
    let props = LzmaProperties::parse(properties)?;
    check_limits(props.dictionary_size, unpacked_size, limits)?;
    let state = LzmaState::new(props);
    let range = RangeDecoder::new_reader(Box::new(reader))?;
    decode_lzma_known(state, range, unpacked_size, limits)
}

fn decode_lzma_unknown_into<O: LzmaOutput>(
    mut state: LzmaState,
    mut range: RangeDecoder<'_>,
    limits: LzmaLimits,
    output: &mut O,
) -> Result<(), CodecError> {
    let max_len = usize::try_from(limits.max_output_size).unwrap_or(usize::MAX - 1);
    loop {
        let before = output.output_len();
        let room = max_len.saturating_sub(before);
        let request = room.saturating_add(1);
        match state.decode_chunk(&mut range, output, request, 0, true)? {
            ChunkEnd::EndMarker => {
                range.normalize()?;
                if range.code != 0 {
                    return Err(CodecError::InvalidLzmaStream(
                        "range coder did not finish at zero after the end marker",
                    ));
                }
                return Ok(());
            }
            ChunkEnd::OutputFilled => {
                if output.output_len() > max_len {
                    return Err(CodecError::OutputLimitExceeded {
                        limit: limits.max_output_size,
                        produced: before as u64,
                        requested: (output.output_len() - before) as u64,
                    });
                }
            }
        }
    }
}

fn decode_lzma_unknown(
    state: LzmaState,
    range: RangeDecoder<'_>,
    limits: LzmaLimits,
) -> Result<Vec<u8>, CodecError> {
    let mut output = Vec::new();
    decode_lzma_unknown_into(state, range, limits, &mut output)?;
    Ok(output)
}

/// Decode a legacy `.lzma` stream whose header does not declare the unpacked
/// size. The LZMA1 end marker terminates the output; `max_output_size` bounds
/// memory before the marker can be reached.
pub fn decompress_lzma_unknown_size(
    input: &[u8],
    properties: &[u8],
    limits: LzmaLimits,
) -> Result<Vec<u8>, CodecError> {
    let props = LzmaProperties::parse(properties)?;
    check_limits(props.dictionary_size, 0, limits)?;
    let state = LzmaState::new(props);
    let range = RangeDecoder::new(input)?;
    decode_lzma_unknown(state, range, limits)
}

/// Decode an unknown-size legacy LZMA1 stream from a `Read` source.
pub fn decompress_lzma_unknown_size_reader<R: std::io::Read>(
    reader: R,
    properties: &[u8],
    limits: LzmaLimits,
) -> Result<Vec<u8>, CodecError> {
    let props = LzmaProperties::parse(properties)?;
    check_limits(props.dictionary_size, 0, limits)?;
    let state = LzmaState::new(props);
    let range = RangeDecoder::new_reader(Box::new(reader))?;
    decode_lzma_unknown(state, range, limits)
}

/// Decode a known-size LZMA1 stream from a `Read` source directly into a
/// bounded sink. Only a history ring of at most the dictionary size is kept in
/// memory; decoded chunks are forwarded as they become available.
pub fn decompress_lzma_reader_to_sink<R: std::io::Read>(
    reader: R,
    properties: &[u8],
    unpacked_size: u64,
    limits: LzmaLimits,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, CodecError> {
    let props = LzmaProperties::parse(properties)?;
    check_limits(props.dictionary_size, unpacked_size, limits)?;
    let state = LzmaState::new(props);
    let range = RangeDecoder::new_reader(Box::new(reader))?;
    let window = usize::try_from(u64::from(props.dictionary_size).min(unpacked_size))
        .unwrap_or(usize::MAX)
        .max(1);
    let mut output = StreamingOutput::new(window, sink);
    decode_lzma_known_into(state, range, unpacked_size, &mut output)?;
    output.flush()?;
    Ok(output.total as u64)
}

/// Decode an unknown-size (EOS-terminated) LZMA1 stream from a `Read` source
/// directly into a bounded sink. The dictionary-size history ring is retained
/// and the output limit is enforced as bytes are produced.
pub fn decompress_lzma_unknown_size_reader_to_sink<R: std::io::Read>(
    reader: R,
    properties: &[u8],
    limits: LzmaLimits,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, CodecError> {
    let props = LzmaProperties::parse(properties)?;
    check_limits(props.dictionary_size, 0, limits)?;
    let state = LzmaState::new(props);
    let range = RangeDecoder::new_reader(Box::new(reader))?;
    let window = usize::try_from(u64::from(props.dictionary_size)).unwrap_or(usize::MAX);
    let mut output = StreamingOutput::new(window, sink);
    decode_lzma_unknown_into(state, range, limits, &mut output)?;
    output.flush()?;
    Ok(output.total as u64)
}

fn check_limits(
    dictionary_size: u32,
    unpacked_size: u64,
    limits: LzmaLimits,
) -> Result<(), CodecError> {
    if u64::from(dictionary_size) > limits.max_dictionary_size {
        return Err(CodecError::DictionaryLimitExceeded {
            size: u64::from(dictionary_size),
            limit: limits.max_dictionary_size,
        });
    }
    if unpacked_size > limits.max_output_size {
        return Err(CodecError::OutputLimitExceeded {
            limit: limits.max_output_size,
            produced: 0,
            requested: unpacked_size,
        });
    }
    Ok(())
}
#[cfg(test)]
mod tests;

mod lzma2;
pub use lzma2::{decompress_lzma2, decompress_lzma2_to_sink};
