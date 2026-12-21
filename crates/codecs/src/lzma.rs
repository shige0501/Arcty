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

/// Range decoder over one LZMA or LZMA2 compressed chunk.
struct RangeDecoder<'a> {
    input: &'a [u8],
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
            input,
            position: 5,
            range: 0xFFFF_FFFF,
            code,
        })
    }

    #[inline]
    fn normalize(&mut self) -> Result<(), CodecError> {
        if self.range < TOP_VALUE {
            let byte = *self
                .input
                .get(self.position)
                .ok_or(CodecError::UnexpectedEof)?;
            self.position += 1;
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

    fn copy_match(
        output: &mut Vec<u8>,
        distance: usize,
        length: u32,
        target_length: usize,
    ) -> Result<(), CodecError> {
        let length = length as usize;
        let end = output
            .len()
            .checked_add(length)
            .ok_or(CodecError::InvalidLzmaStream("match length overflows"))?;
        if end > target_length {
            return Err(CodecError::InvalidLzmaStream(
                "match length exceeds the declared unpacked size",
            ));
        }
        let start = output
            .len()
            .checked_sub(distance)
            .ok_or(CodecError::InvalidLzmaStream("match distance is invalid"))?;
        for index in 0..length {
            let byte = output[start + index];
            output.push(byte);
        }
        Ok(())
    }

    /// Decodes exactly `output_length` bytes from one range-coded chunk,
    /// appending to `output`. `dict_base` is the output index where the
    /// current dictionary started (reset by LZMA2 dictionary resets).
    fn decode_chunk(
        &mut self,
        range: &mut RangeDecoder<'_>,
        output: &mut Vec<u8>,
        output_length: usize,
        dict_base: usize,
        allow_end_marker: bool,
    ) -> Result<ChunkEnd, CodecError> {
        let target_length =
            output
                .len()
                .checked_add(output_length)
                .ok_or(CodecError::InvalidLzmaStream(
                    "declared unpacked size overflows the output position",
                ))?;
        let pb_mask = (1u32 << self.pb) - 1;
        let lp_mask = (1u32 << self.lp) - 1;
        let lc = self.lc;

        loop {
            let at_target = output.len() >= target_length;
            if at_target && (!allow_end_marker || output.len() > target_length) {
                break;
            }
            let processed = (output.len() - dict_base) as u64;
            let pos_state = ((processed as u32) & pb_mask) as usize;
            let combined = pos_state * NUM_STATES + self.state as usize;
            if range.bit(&mut self.is_match[combined])? == 0 {
                // Literal byte.
                let mut context = 0usize;
                if processed != 0 {
                    let previous = output[output.len() - 1];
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
                    let mut match_byte = u32::from(output[output.len() - rep0]);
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
                output.push(symbol);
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
                    if allow_end_marker && at_target {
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
                    let byte = output[output.len() - rep0];
                    output.push(byte);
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

/// Decodes an LZMA1 stream (7z LZMA coder) with five-byte properties.
pub fn decompress_lzma(
    input: &[u8],
    properties: &[u8],
    unpacked_size: u64,
    limits: LzmaLimits,
) -> Result<Vec<u8>, CodecError> {
    let props = LzmaProperties::parse(properties)?;
    check_limits(props.dictionary_size, unpacked_size, limits)?;
    let mut state = LzmaState::new(props);
    let mut range = RangeDecoder::new(input)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(usize::try_from(unpacked_size).map_err(|_| {
            CodecError::OutputLimitExceeded {
                limit: limits.max_output_size,
                produced: 0,
                requested: unpacked_size,
            }
        })?)
        .map_err(|_| CodecError::OutputLimitExceeded {
            limit: limits.max_output_size,
            produced: 0,
            requested: unpacked_size,
        })?;
    let length = usize::try_from(unpacked_size).map_err(|_| CodecError::OutputLimitExceeded {
        limit: limits.max_output_size,
        produced: 0,
        requested: unpacked_size,
    })?;
    state.decode_chunk(&mut range, &mut output, length, 0, false)?;
    range.normalize()?;
    if range.code != 0 {
        // Streams without a known size (and some raw LZMA1 writers) append an
        // end marker symbol after the last output byte. Consume exactly that
        // symbol; anything else after the declared output is an error.
        match state.decode_chunk(&mut range, &mut output, 0, 0, true)? {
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
    Ok(output)
}

/// Decodes an LZMA2 stream with a single dictionary property byte.
pub fn decompress_lzma2(
    input: &[u8],
    property: u8,
    unpacked_size: u64,
    limits: LzmaLimits,
) -> Result<Vec<u8>, CodecError> {
    let dictionary_size = lzma2_dictionary_size(property)?;
    check_limits(dictionary_size, unpacked_size, limits)?;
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
    let mut state: Option<LzmaState> = None;
    let mut dict_base = 0usize;
    let mut position = 0usize;
    let mut need_init_level: u8 = 0xE0;

    loop {
        let control = *input.get(position).ok_or(CodecError::UnexpectedEof)?;
        position += 1;
        if control == 0 {
            if position != input.len() {
                return Err(CodecError::TrailingData);
            }
            break;
        }
        if control < 0x80 {
            if control > 2 {
                return Err(CodecError::InvalidLzmaStream("invalid LZMA2 control byte"));
            }
            if control == 1 {
                dict_base = output.len();
                need_init_level = 0xC0;
            } else if need_init_level == 0xE0 {
                return Err(CodecError::InvalidLzmaStream(
                    "LZMA2 stream starts with an uncompressed chunk without dictionary reset",
                ));
            }
            let header = input
                .get(position..position + 2)
                .ok_or(CodecError::UnexpectedEof)?;
            let chunk_length = usize::from(u16::from_be_bytes([header[0], header[1]])) + 1;
            position += 2;
            let chunk = input
                .get(position..position + chunk_length)
                .ok_or(CodecError::UnexpectedEof)?;
            position += chunk_length;
            if output.len() + chunk_length > length {
                return Err(CodecError::InvalidLzmaStream(
                    "LZMA2 output exceeds the declared unpacked size",
                ));
            }
            output.extend_from_slice(chunk);
            continue;
        }

        // Compressed LZMA chunk.
        if control < need_init_level {
            return Err(CodecError::InvalidLzmaStream(
                "LZMA2 chunk does not reset the state required by the previous chunk",
            ));
        }
        need_init_level = 0;
        let header = input
            .get(position..position + 4)
            .ok_or(CodecError::UnexpectedEof)?;
        let unpack_size = ((u32::from(control & 0x1F) << 16)
            | (u32::from(header[0]) << 8)
            | u32::from(header[1]))
            + 1;
        let pack_size = ((u32::from(header[2]) << 8) | u32::from(header[3])) as usize + 1;
        position += 4;
        let reset_properties = control >= 0xC0;
        let reset_state = control >= 0xA0;
        let reset_dictionary = control >= 0xE0;
        if reset_properties {
            let prop_byte = *input.get(position).ok_or(CodecError::UnexpectedEof)?;
            position += 1;
            let (lc, lp, pb) = parse_lc_lp_pb(prop_byte).map_err(|_| {
                CodecError::InvalidLzmaProperties("invalid LZMA2 LZMA property byte")
            })?;
            if reset_dictionary || state.is_none() {
                state = Some(LzmaState::new(LzmaProperties {
                    lc,
                    lp,
                    pb,
                    dictionary_size,
                }));
            } else if let Some(existing) = state.as_mut() {
                existing.set_properties(lc, lp, pb);
            }
        }
        let Some(active) = state.as_mut() else {
            return Err(CodecError::InvalidLzmaStream(
                "LZMA2 compressed chunk appears before properties were set",
            ));
        };
        if reset_dictionary {
            dict_base = output.len();
            active.dictionary_size = dictionary_size;
        }
        if reset_state {
            active.reset_state();
        }
        let chunk = input
            .get(position..position + pack_size)
            .ok_or(CodecError::UnexpectedEof)?;
        position += pack_size;
        let unpack_usize = usize::try_from(unpack_size)
            .map_err(|_| CodecError::InvalidLzmaStream("LZMA2 chunk unpacked size does not fit"))?;
        if output.len() + unpack_usize > length {
            return Err(CodecError::InvalidLzmaStream(
                "LZMA2 output exceeds the declared unpacked size",
            ));
        }
        let mut range = RangeDecoder::new(chunk)?;
        active.decode_chunk(&mut range, &mut output, unpack_usize, dict_base, false)?;
        range.normalize()?;
        if range.position != chunk.len() || range.code != 0 {
            return Err(CodecError::InvalidLzmaStream(
                "LZMA2 chunk did not consume its packed size exactly",
            ));
        }
    }

    if output.len() != length {
        return Err(CodecError::InvalidLzmaStream(
            "LZMA2 stream ended before the declared unpacked size",
        ));
    }
    Ok(output)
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
mod tests {
    use super::*;

    fn test_state() -> LzmaState {
        LzmaState::new(LzmaProperties {
            lc: 3,
            lp: 0,
            pb: 2,
            dictionary_size: 4096,
        })
    }

    #[test]
    fn match_distance_must_be_nonzero_and_within_history_and_dictionary() {
        let state = test_state();
        assert!(matches!(
            state.validate_distance(0, 100),
            Err(CodecError::InvalidLzmaStream(_))
        ));
        assert!(state.validate_distance(1, 0).is_err());
        assert!(state.validate_distance(101, 100).is_err());
        assert_eq!(state.validate_distance(100, 100).unwrap(), 100);
        assert_eq!(state.validate_distance(4096, 10_000).unwrap(), 4096);
        assert!(state.validate_distance(4097, 10_000).is_err());
    }

    #[test]
    fn fresh_state_uses_the_spec_initial_rep_distances() {
        let state = test_state();
        assert_eq!(state.state, 0);
        assert_eq!(
            (state.rep0, state.rep1, state.rep2, state.rep3),
            (1, 1, 1, 1)
        );
        assert_eq!(state.literals.len(), 0x300 << (state.lc + state.lp));
    }
}
