//! Self-contained decoders for the LHA/LZH methods used by Arcty.
//!
//! Supported methods are `-lh0-` (stored), `-lh5-`, `-lh6-` and `-lh7-`.
//! The three compressed methods share one static-Huffman LZSS algorithm and
//! differ only in dictionary size and offset-code alphabet:
//!
//! | Method | Dictionary | Offset-code bits | Offset codes | Maximum distance |
//! | --- | --- | --- | --- | --- |
//! | `-lh5-` | 8 KiB | 4 | 14 | 8,192 |
//! | `-lh6-` | 32 KiB | 5 | 16 | 32,768 |
//! | `-lh7-` | 64 KiB | 5 | 17 | 65,536 |
//!
//! The implementation is written from public format descriptions and was
//! checked against archives produced by LHa for Unix and decoded by Lhasa.
//! It contains no code from those projects and uses no runtime dependencies.
//!
//! The decoder is a bounded, all-at-once API: the caller supplies the exact
//! compressed range and the declared original size, and receives either the
//! complete output or an error. The declared size is checked against the
//! output limit *before* any allocation. A stream that would emit more than
//! the declared size fails instead of returning a partial member.
//!
//! As in the reference decoders, the history ring starts filled with ASCII
//! spaces, so a back-reference may address the space-filled prehistory. The
//! first byte a decoder ever writes is at ring position zero.

use std::fmt;

/// LHA methods that this crate can decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LhaCodec {
    /// `-lh0-`: stored bytes.
    Stored,
    /// `-lh5-`: 8 KiB dictionary.
    Lh5,
    /// `-lh6-`: 32 KiB dictionary.
    Lh6,
    /// `-lh7-`: 64 KiB dictionary.
    Lh7,
}

impl LhaCodec {
    /// Map a raw five-byte method ID to a supported codec.
    ///
    /// Directory markers (`-lhd-`), encrypted or unknown methods return
    /// `None`; the archive layer keeps the raw bytes in its metadata and
    /// refuses to decode them.
    pub fn from_method_id(method: &[u8; 5]) -> Option<Self> {
        match method {
            b"-lh0-" => Some(Self::Stored),
            b"-lh5-" => Some(Self::Lh5),
            b"-lh6-" => Some(Self::Lh6),
            b"-lh7-" => Some(Self::Lh7),
            _ => None,
        }
    }

    /// The canonical five-byte method ID.
    pub const fn method_id(self) -> &'static [u8; 5] {
        match self {
            Self::Stored => b"-lh0-",
            Self::Lh5 => b"-lh5-",
            Self::Lh6 => b"-lh6-",
            Self::Lh7 => b"-lh7-",
        }
    }

    /// History window size in bytes; zero for the stored method.
    pub const fn dictionary_size(self) -> usize {
        match self {
            Self::Stored => 0,
            Self::Lh5 => 1 << 13,
            Self::Lh6 => 1 << 15,
            Self::Lh7 => 1 << 16,
        }
    }
}

/// A failure while decoding an LHA member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LhaDecodeError {
    /// The compressed range ended before the stream was complete.
    UnexpectedEof,
    /// A table header or code-length list violates the format.
    InvalidTable(&'static str),
    /// A single-symbol table names a symbol outside its alphabet.
    InvalidSymbol { table: &'static str, symbol: u16 },
    /// Bits did not match any code in the active table.
    InvalidCode(&'static str),
    /// A back-reference distance is zero or outside the dictionary.
    InvalidDistance { distance: u32, dictionary_size: u32 },
    /// A block declared zero commands, which cannot make progress.
    ZeroLengthBlock,
    /// A command would emit more bytes than the member declares.
    OutputOverrun {
        produced: u64,
        requested: u64,
        declared: u64,
    },
    /// The declared original size exceeds the caller's output limit.
    OutputLimitExceeded { limit: u64, declared: u64 },
    /// Stored data length differs from the declared original size.
    SizeMismatch { expected: u64, actual: u64 },
    /// The supplied compressed range is not the length the archive declared.
    CompressedSizeMismatch { expected: u64, actual: u64 },
    /// The decoded bytes do not match the member's CRC-16.
    ChecksumMismatch { expected: u16, actual: u16 },
    /// The member uses a method (including directory markers) this crate
    /// cannot decode. The raw five-byte method ID is preserved.
    UnsupportedMethod([u8; 5]),
    /// Output memory could not be reserved.
    Allocation,
}

impl fmt::Display for LhaDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("compressed LHA data ended unexpectedly"),
            Self::InvalidTable(reason) => write!(f, "invalid LHA Huffman table: {reason}"),
            Self::InvalidSymbol { table, symbol } => {
                write!(f, "invalid LHA {table} symbol {symbol}")
            }
            Self::InvalidCode(table) => write!(f, "bit pattern is not a code in the {table} table"),
            Self::InvalidDistance {
                distance,
                dictionary_size,
            } => write!(
                f,
                "LHA back-reference distance {distance} is outside the {dictionary_size}-byte dictionary"
            ),
            Self::ZeroLengthBlock => f.write_str("LHA block declares zero commands"),
            Self::OutputOverrun {
                produced,
                requested,
                declared,
            } => write!(
                f,
                "LHA command would emit {requested} bytes after {produced} (declared size {declared})"
            ),
            Self::OutputLimitExceeded { limit, declared } => write!(
                f,
                "declared LHA output size {declared} exceeds output limit {limit}"
            ),
            Self::SizeMismatch { expected, actual } => write!(
                f,
                "stored LHA data has {actual} bytes but the header declares {expected}"
            ),
            Self::CompressedSizeMismatch { expected, actual } => write!(
                f,
                "LHA compressed range has {actual} bytes but the archive declares {expected}"
            ),
            Self::ChecksumMismatch { expected, actual } => write!(
                f,
                "decoded LHA member CRC-16 is {actual:#06x}, header declares {expected:#06x}"
            ),
            Self::UnsupportedMethod(method) => {
                write!(f, "unsupported LHA method {:?}", String::from_utf8_lossy(method))
            }
            Self::Allocation => f.write_str("could not reserve memory for LHA output"),
        }
    }
}

impl std::error::Error for LhaDecodeError {}

/// Decode `-lh0-` stored bytes.
///
/// The compressed range must contain exactly `original_size` bytes. Nothing
/// is copied unless the size is within `max_output`.
pub fn decode_stored(
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    if original_size > max_output {
        return Err(LhaDecodeError::OutputLimitExceeded {
            limit: max_output,
            declared: original_size,
        });
    }
    let actual = compressed.len() as u64;
    if actual != original_size {
        return Err(LhaDecodeError::SizeMismatch {
            expected: original_size,
            actual,
        });
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(compressed.len())
        .map_err(|_| LhaDecodeError::Allocation)?;
    output.extend_from_slice(compressed);
    Ok(output)
}

/// Decode `-lh5-` compressed bytes.
pub fn decode_lh5(
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    decode_lh(LhParams::LH5, compressed, original_size, max_output)
}

/// Decode `-lh6-` compressed bytes.
pub fn decode_lh6(
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    decode_lh(LhParams::LH6, compressed, original_size, max_output)
}

/// Decode `-lh7-` compressed bytes.
pub fn decode_lh7(
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    decode_lh(LhParams::LH7, compressed, original_size, max_output)
}

/// Decode one supported LHA method.
pub fn decode(
    codec: LhaCodec,
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    match codec {
        LhaCodec::Stored => decode_stored(compressed, original_size, max_output),
        LhaCodec::Lh5 => decode_lh5(compressed, original_size, max_output),
        LhaCodec::Lh6 => decode_lh6(compressed, original_size, max_output),
        LhaCodec::Lh7 => decode_lh7(compressed, original_size, max_output),
    }
}

#[derive(Debug, Clone, Copy)]
struct LhParams {
    dictionary_bits: u32,
    offset_bits: u32,
    offset_codes: usize,
}

impl LhParams {
    const LH5: Self = Self {
        dictionary_bits: 13,
        offset_bits: 4,
        offset_codes: 14,
    };
    const LH6: Self = Self {
        dictionary_bits: 15,
        offset_bits: 5,
        offset_codes: 16,
    };
    const LH7: Self = Self {
        dictionary_bits: 16,
        offset_bits: 5,
        offset_codes: 17,
    };
}

/// Number of symbols in the literal/length alphabet: 256 literals plus 254
/// match-length codes covering lengths 3..=256.
const NUM_CODES: usize = 510;
/// Symbols in the temporary table that encodes the literal/length table.
const NUM_TEMP_CODES: usize = 31;
/// Largest offset alphabet (lh7).
const MAX_OFFSET_CODES: usize = 17;
/// Deepest canonical code this decoder accepts.
const MAX_CODE_BITS: usize = 32;

/// MSB-first bit reader over the exact compressed range.
struct BitReader<'a> {
    data: &'a [u8],
    next_byte: usize,
    buffer: u64,
    available: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            next_byte: 0,
            buffer: 0,
            available: 0,
        }
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, LhaDecodeError> {
        debug_assert!(count <= 32);
        if count == 0 {
            return Ok(0);
        }
        while self.available < count {
            let Some(&byte) = self.data.get(self.next_byte) else {
                return Err(LhaDecodeError::UnexpectedEof);
            };
            self.next_byte += 1;
            self.buffer = (self.buffer << 8) | u64::from(byte);
            self.available += 8;
        }
        let remaining = self.available - count;
        let value = (self.buffer >> remaining) & ((1u64 << count) - 1);
        self.available = remaining;
        self.buffer &= if remaining == 0 {
            0
        } else {
            (1u64 << remaining) - 1
        };
        Ok(value as u32)
    }
}

/// Canonical Huffman decoding table. It stores only counts and sorted symbols,
/// so a malformed tree can never index outside the fixed symbol array.
struct CodeTable {
    counts: [u16; MAX_CODE_BITS + 1],
    first_code: [u64; MAX_CODE_BITS + 1],
    first_symbol: [u16; MAX_CODE_BITS + 1],
    symbols: [u16; NUM_CODES],
    max_bits: usize,
    single: Option<u16>,
}

impl CodeTable {
    fn empty() -> Self {
        Self {
            counts: [0; MAX_CODE_BITS + 1],
            first_code: [0; MAX_CODE_BITS + 1],
            first_symbol: [0; MAX_CODE_BITS + 1],
            symbols: [0; NUM_CODES],
            max_bits: 0,
            single: None,
        }
    }

    fn single(symbol: u16) -> Self {
        let mut table = Self::empty();
        table.single = Some(symbol);
        table
    }

    /// Build a canonical code from code lengths. Oversubscribed trees are
    /// rejected; incomplete trees are accepted and any unassigned bit pattern
    /// fails at decode time.
    fn from_lengths(lengths: &[u8], table: &'static str) -> Result<Self, LhaDecodeError> {
        debug_assert!(lengths.len() <= NUM_CODES);
        let mut counts = [0u16; MAX_CODE_BITS + 1];
        let mut max_bits = 0usize;
        for &length in lengths {
            let length = usize::from(length);
            if length == 0 {
                continue;
            }
            if length > MAX_CODE_BITS {
                return Err(LhaDecodeError::InvalidTable(table));
            }
            counts[length] += 1;
            max_bits = max_bits.max(length);
        }
        if max_bits == 0 {
            return Err(LhaDecodeError::InvalidTable(table));
        }
        // Kraft sum scaled to a common denominator: sum(count[len] * 2^(32-len)).
        let capacity = 1u64 << MAX_CODE_BITS;
        let mut kraft = 0u64;
        for (length, &count) in counts.iter().enumerate().skip(1).take(max_bits) {
            let term = u64::from(count) << (MAX_CODE_BITS - length);
            kraft = kraft
                .checked_add(term)
                .ok_or(LhaDecodeError::InvalidTable(table))?;
        }
        if kraft > capacity {
            return Err(LhaDecodeError::InvalidTable(table));
        }

        let mut built = Self::empty();
        built.counts = counts;
        built.max_bits = max_bits;
        let mut code = 0u64;
        let mut index = 0usize;
        for (length, &count) in counts.iter().enumerate().take(max_bits + 1).skip(1) {
            built.first_code[length] = code;
            built.first_symbol[length] = index as u16;
            for (symbol, &symbol_length) in lengths.iter().enumerate() {
                if usize::from(symbol_length) == length {
                    built.symbols[index] = symbol as u16;
                    index += 1;
                }
            }
            code = (code + u64::from(count)) << 1;
        }
        Ok(built)
    }

    fn decode(&self, bits: &mut BitReader<'_>, table: &'static str) -> Result<u16, LhaDecodeError> {
        if let Some(symbol) = self.single {
            return Ok(symbol);
        }
        let mut code = 0u64;
        for length in 1..=self.max_bits {
            code = (code << 1) | u64::from(bits.read_bits(1)?);
            let count = u64::from(self.counts[length]);
            if count == 0 {
                continue;
            }
            let first = self.first_code[length];
            if code >= first && code - first < count {
                let index = usize::from(self.first_symbol[length]) + (code - first) as usize;
                return Ok(self.symbols[index]);
            }
        }
        Err(LhaDecodeError::InvalidCode(table))
    }
}

/// Read the variable-length code-length field: a 3-bit value, with 7 extended
/// by a unary count of further bits until a zero bit terminates it.
fn read_code_length(bits: &mut BitReader<'_>) -> Result<u8, LhaDecodeError> {
    let mut length = bits.read_bits(3)?;
    if length == 7 {
        loop {
            if bits.read_bits(1)? == 0 {
                break;
            }
            length += 1;
            if length as usize > MAX_CODE_BITS {
                return Err(LhaDecodeError::InvalidTable("code length exceeds 32 bits"));
            }
        }
    }
    Ok(length as u8)
}

fn read_temp_table(bits: &mut BitReader<'_>) -> Result<CodeTable, LhaDecodeError> {
    let count = bits.read_bits(5)? as usize;
    if count == 0 {
        let symbol = bits.read_bits(5)?;
        if symbol as usize >= NUM_TEMP_CODES {
            return Err(LhaDecodeError::InvalidSymbol {
                table: "temporary",
                symbol: symbol as u16,
            });
        }
        return Ok(CodeTable::single(symbol as u16));
    }
    let mut lengths = [0u8; NUM_TEMP_CODES];
    let mut index = 0usize;
    while index < count {
        lengths[index] = read_code_length(bits)?;
        index += 1;
        if index == 3 {
            let skip = bits.read_bits(2)? as usize;
            for _ in 0..skip {
                if index < count {
                    lengths[index] = 0;
                    index += 1;
                }
            }
        }
    }
    CodeTable::from_lengths(&lengths[..count], "temporary")
}

fn read_code_table(
    bits: &mut BitReader<'_>,
    temp: &CodeTable,
) -> Result<CodeTable, LhaDecodeError> {
    let declared = bits.read_bits(9)? as usize;
    if declared == 0 {
        let symbol = bits.read_bits(9)?;
        if symbol as usize >= NUM_CODES {
            return Err(LhaDecodeError::InvalidSymbol {
                table: "literal/length",
                symbol: symbol as u16,
            });
        }
        return Ok(CodeTable::single(symbol as u16));
    }
    // The field is nine bits wide and can name 511; the alphabet ends at 509.
    let count = declared.min(NUM_CODES);
    let mut lengths = [0u8; NUM_CODES];
    let mut index = 0usize;
    while index < count {
        let symbol = temp.decode(bits, "temporary")? as usize;
        if symbol <= 2 {
            let skip = match symbol {
                0 => 1,
                1 => bits.read_bits(4)? as usize + 3,
                _ => bits.read_bits(9)? as usize + 20,
            };
            // A run may extend past the declared count; it only zero-fills.
            index += skip.min(count - index);
        } else {
            // `symbol` is at most 30, so the length is in 1..=28.
            lengths[index] = (symbol - 2) as u8;
            index += 1;
        }
    }
    CodeTable::from_lengths(&lengths[..count], "literal/length")
}

fn read_offset_table(
    bits: &mut BitReader<'_>,
    params: &LhParams,
) -> Result<CodeTable, LhaDecodeError> {
    let declared = bits.read_bits(params.offset_bits)? as usize;
    if declared == 0 {
        let symbol = bits.read_bits(params.offset_bits)?;
        if symbol as usize >= params.offset_codes {
            return Err(LhaDecodeError::InvalidSymbol {
                table: "offset",
                symbol: symbol as u16,
            });
        }
        return Ok(CodeTable::single(symbol as u16));
    }
    let mut lengths = [0u8; MAX_OFFSET_CODES];
    for (index, slot) in lengths.iter_mut().enumerate() {
        if index >= declared {
            break;
        }
        *slot = read_code_length(bits)?;
    }
    // Lengths beyond the offset alphabet are consumed but not used, as in
    // the reference decoder's `MIN(n, nn)` handling.
    for _ in params.offset_codes..declared {
        let _ = read_code_length(bits)?;
    }
    CodeTable::from_lengths(&lengths[..params.offset_codes], "offset")
}

fn decode_lh(
    params: LhParams,
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    if original_size > max_output {
        return Err(LhaDecodeError::OutputLimitExceeded {
            limit: max_output,
            declared: original_size,
        });
    }
    let target =
        usize::try_from(original_size).map_err(|_| LhaDecodeError::OutputLimitExceeded {
            limit: max_output,
            declared: original_size,
        })?;
    let mut output: Vec<u8> = Vec::new();
    output
        .try_reserve_exact(target)
        .map_err(|_| LhaDecodeError::Allocation)?;
    let dictionary_size = 1usize << params.dictionary_bits;
    debug_assert!(dictionary_size <= 1 << 16);
    let mut ring = Vec::new();
    ring.try_reserve_exact(dictionary_size)
        .map_err(|_| LhaDecodeError::Allocation)?;
    ring.resize(dictionary_size, b' ');

    let mut bits = BitReader::new(compressed);
    let mut ring_pos = 0usize;
    let mut block_remaining: u32 = 0;
    let mut code_table = CodeTable::empty();
    let mut offset_table = CodeTable::empty();

    while (output.len() as u64) < original_size {
        if block_remaining == 0 {
            let block_commands = bits.read_bits(16)?;
            if block_commands == 0 {
                return Err(LhaDecodeError::ZeroLengthBlock);
            }
            block_remaining = block_commands;
            let temp = read_temp_table(&mut bits)?;
            code_table = read_code_table(&mut bits, &temp)?;
            offset_table = read_offset_table(&mut bits, &params)?;
        }
        block_remaining -= 1;
        let code = code_table.decode(&mut bits, "literal/length")?;
        if code < 256 {
            let byte = code as u8;
            ring[ring_pos] = byte;
            ring_pos += 1;
            if ring_pos == dictionary_size {
                ring_pos = 0;
            }
            output.push(byte);
            continue;
        }
        // The table alphabet is 0..=509, so this is a length code.
        let length = usize::from(code) - 256 + 3;
        let offset_symbol = usize::from(offset_table.decode(&mut bits, "offset")?);
        if offset_symbol >= params.offset_codes {
            return Err(LhaDecodeError::InvalidSymbol {
                table: "offset",
                symbol: offset_symbol as u16,
            });
        }
        let offset = if offset_symbol == 0 {
            0u32
        } else {
            let extra_bits = (offset_symbol - 1) as u32;
            (1u32 << extra_bits) + bits.read_bits(extra_bits)?
        };
        let distance = offset as usize + 1;
        if distance == 0 || distance > dictionary_size {
            return Err(LhaDecodeError::InvalidDistance {
                distance: distance as u32,
                dictionary_size: dictionary_size as u32,
            });
        }
        let produced = output.len() as u64;
        let remaining = original_size - produced;
        if length as u64 > remaining {
            return Err(LhaDecodeError::OutputOverrun {
                produced,
                requested: length as u64,
                declared: original_size,
            });
        }
        let mut source = (ring_pos + dictionary_size - distance) % dictionary_size;
        for _ in 0..length {
            let byte = ring[source];
            ring[ring_pos] = byte;
            output.push(byte);
            source += 1;
            if source == dictionary_size {
                source = 0;
            }
            ring_pos += 1;
            if ring_pos == dictionary_size {
                ring_pos = 0;
            }
        }
    }
    Ok(output)
}
