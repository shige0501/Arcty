//! Self-contained decoders for the LHA/LZH methods used by Arcty.
//!
//! Supported methods are `-lh0-` (stored), `-lh1-`, `-lh4-`, `-lh5-`, `-lh6-`,
//! `-lh7-`, `-lz5-` and `-lzs-`. `-lh1-` is the legacy LHarc adaptive-Huffman
//! method with a 4 KiB history ring; its code tree is reordered after every
//! decoded symbol and rebuilt periodically. `-lz5-` and `-lzs-` are the old
//! LArc block-copy methods. `-lh4-` shares the static Huffman layout of
//! `-lh5-`. The static-Huffman methods use:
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
    /// `-lh1-`: legacy LHarc adaptive Huffman with a 4 KiB dictionary.
    Lh1,
    /// `-lh2-`: 8 KiB dictionary with adaptive literal/length and position trees.
    Lh2,
    /// `-lh3-`: 8 KiB dictionary with static literal/length and position trees.
    Lh3,
    /// `-lh4-`: static Huffman using the `-lh5-` layout.
    Lh4,
    /// `-lh5-`: 8 KiB dictionary.
    Lh5,
    /// `-lh6-`: 32 KiB dictionary.
    Lh6,
    /// `-lh7-`: 64 KiB dictionary.
    Lh7,
    /// `-lz5-`: legacy LArc run-of-eight block copy with a 4 KiB ring.
    Lz5,
    /// `-lzs-`: legacy LArc block copy with a 2 KiB ring.
    Lzs,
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
            b"-lh1-" => Some(Self::Lh1),
            b"-lh2-" => Some(Self::Lh2),
            b"-lh3-" => Some(Self::Lh3),
            b"-lh4-" => Some(Self::Lh4),
            b"-lh5-" => Some(Self::Lh5),
            b"-lh6-" => Some(Self::Lh6),
            b"-lh7-" => Some(Self::Lh7),
            b"-lz5-" => Some(Self::Lz5),
            b"-lzs-" => Some(Self::Lzs),
            _ => None,
        }
    }

    /// The canonical five-byte method ID.
    pub const fn method_id(self) -> &'static [u8; 5] {
        match self {
            Self::Stored => b"-lh0-",
            Self::Lh1 => b"-lh1-",
            Self::Lh2 => b"-lh2-",
            Self::Lh3 => b"-lh3-",
            Self::Lh4 => b"-lh4-",
            Self::Lh5 => b"-lh5-",
            Self::Lh6 => b"-lh6-",
            Self::Lh7 => b"-lh7-",
            Self::Lz5 => b"-lz5-",
            Self::Lzs => b"-lzs-",
        }
    }

    /// History window size in bytes; zero for the stored method.
    pub const fn dictionary_size(self) -> usize {
        match self {
            Self::Stored => 0,
            Self::Lh1 => 1 << 12,
            Self::Lh2 => 1 << 13,
            Self::Lh3 => 1 << 13,
            Self::Lh4 => 1 << 13,
            Self::Lh5 => 1 << 13,
            Self::Lh6 => 1 << 15,
            Self::Lh7 => 1 << 16,
            Self::Lz5 => 1 << 12,
            Self::Lzs => 1 << 11,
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

/// Decode `-lh1-` compressed bytes (legacy LHarc adaptive Huffman, 4 KiB
/// dictionary).
pub fn decode_lh1(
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
    let mut decoder = Lh1Decoder::new();
    let mut bits = BitReader::new(compressed);
    while output.len() < target {
        let code = decoder.read_code(&mut bits)?;
        if code < 0x100 {
            let byte = code as u8;
            decoder.push(byte);
            output.push(byte);
            continue;
        }
        let offset = decoder.read_offset(&mut bits)?;
        let count = usize::from(code - 0x100) + LH1_COPY_THRESHOLD;
        let produced = output.len() as u64;
        if count as u64 > original_size - produced {
            return Err(LhaDecodeError::OutputOverrun {
                produced,
                requested: count as u64,
                declared: original_size,
            });
        }
        let mut source =
            (decoder.ring_pos + LH1_RING_SIZE - offset + LH1_RING_SIZE - 1) % LH1_RING_SIZE;
        for _ in 0..count {
            let byte = decoder.ring[source];
            decoder.push(byte);
            output.push(byte);
            source += 1;
            if source == LH1_RING_SIZE {
                source = 0;
            }
        }
    }
    Ok(output)
}

/// Decode `-lh2-` compressed bytes using the clean-room compcol LHA
/// decoder. The method is size-terminated, so the declared original size is
/// supplied out of band and bounded before allocation.
pub fn decode_lh2(
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    use compcol::Algorithm as _;
    use compcol::Decoder as _;
    let (target, mut output) = lha_output_buffer(original_size, max_output)?;
    output.resize(target, 0);
    let mut decoder =
        compcol::lha::Lh2::decoder_with(compcol::lha::DecoderConfig::with_len(target));
    let mut consumed = 0usize;
    let mut written = 0usize;
    while written < target {
        let input = compressed.get(consumed..).unwrap_or(&[]);
        let (progress, _status) = decoder
            .decode(input, &mut output[written..])
            .map_err(|_| LhaDecodeError::InvalidCode("lh2"))?;
        consumed = consumed.saturating_add(progress.consumed);
        written = written.saturating_add(progress.written);
        if written == target {
            break;
        }
        if progress.consumed == 0 && progress.written == 0 {
            let (finished, status) = decoder
                .finish(&mut output[written..])
                .map_err(|_| LhaDecodeError::InvalidCode("lh2"))?;
            written = written.saturating_add(finished.written);
            if written == target || status == compcol::Status::StreamEnd || finished.written == 0 {
                break;
            }
        }
    }
    if written != target {
        return Err(LhaDecodeError::UnexpectedEof);
    }
    Ok(output)
}

fn read_lh3_code_table(bits: &mut BitReader<'_>) -> Result<CodeTable, LhaDecodeError> {
    let mut lengths = [0u8; 286];
    for index in 0..lengths.len() {
        if bits.read_bits(1)? != 0 {
            lengths[index] = bits.read_bits(4)? as u8 + 1;
        }
        if index == 2 && lengths[0] == 1 && lengths[1] == 1 && lengths[2] == 1 {
            let symbol = bits.read_bits(9)? as u16;
            if symbol >= 286 {
                return Err(LhaDecodeError::InvalidSymbol {
                    table: "literal/length",
                    symbol,
                });
            }
            return Ok(CodeTable::single(symbol));
        }
    }
    CodeTable::from_lengths(&lengths, "literal/length")
}

fn read_lh3_offset_table(bits: &mut BitReader<'_>) -> Result<CodeTable, LhaDecodeError> {
    if bits.read_bits(1)? != 0 {
        let mut lengths = [0u8; 128];
        for index in 0..lengths.len() {
            lengths[index] = bits.read_bits(4)? as u8;
            if index == 2 && lengths[0] == 1 && lengths[1] == 1 && lengths[2] == 1 {
                let symbol = bits.read_bits(7)? as u16;
                if symbol >= 128 {
                    return Err(LhaDecodeError::InvalidSymbol {
                        table: "offset",
                        symbol,
                    });
                }
                return Ok(CodeTable::single(symbol));
            }
        }
        return CodeTable::from_lengths(&lengths, "offset");
    }
    // ready_made(1) from the original LHa static-Huffman decoder.
    let fixed: [u8; 7] = [1, 1, 3, 6, 13, 31, 78];
    let mut lengths = [0u8; 128];
    let mut length = 2u8;
    let mut table_index = 0usize;
    for (index, slot) in lengths.iter_mut().enumerate() {
        while table_index < fixed.len() && usize::from(fixed[table_index]) == index {
            length += 1;
            table_index += 1;
        }
        *slot = length;
    }
    CodeTable::from_lengths(&lengths, "offset")
}

/// Decode `-lh3-` compressed bytes: an 8 KiB sliding dictionary with static
/// literal/length and high-offset Huffman trees plus six raw low-offset bits.
pub fn decode_lh3(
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
    const DICTIONARY_SIZE: usize = 1 << 13;
    let mut ring = vec![b' '; DICTIONARY_SIZE];
    let mut ring_pos = 0usize;
    let mut bits = BitReader::new(compressed);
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
            code_table = read_lh3_code_table(&mut bits)?;
            offset_table = read_lh3_offset_table(&mut bits)?;
        }
        block_remaining -= 1;
        let mut code = code_table.decode(&mut bits, "literal/length")?;
        if code == 285 {
            code = code
                .checked_add(bits.read_bits(8)? as u16)
                .ok_or(LhaDecodeError::InvalidTable("literal/length"))?;
        }
        if code < 256 {
            let byte = code as u8;
            ring[ring_pos] = byte;
            ring_pos += 1;
            if ring_pos == DICTIONARY_SIZE {
                ring_pos = 0;
            }
            output.push(byte);
            continue;
        }
        let length = usize::from(code)
            .checked_sub(253)
            .ok_or(LhaDecodeError::InvalidSymbol {
                table: "literal/length",
                symbol: code,
            })?;
        let offset_symbol = offset_table.decode(&mut bits, "offset")?;
        if offset_symbol >= 128 {
            return Err(LhaDecodeError::InvalidSymbol {
                table: "offset",
                symbol: offset_symbol,
            });
        }
        let low = bits.read_bits(6)? as usize;
        let distance = ((usize::from(offset_symbol) << 6) | low) + 1;
        if distance > DICTIONARY_SIZE {
            return Err(LhaDecodeError::InvalidDistance {
                distance: distance as u32,
                dictionary_size: DICTIONARY_SIZE as u32,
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
        let mut source = (ring_pos + DICTIONARY_SIZE - distance) % DICTIONARY_SIZE;
        for _ in 0..length {
            let byte = ring[source];
            ring[ring_pos] = byte;
            output.push(byte);
            source += 1;
            if source == DICTIONARY_SIZE {
                source = 0;
            }
            ring_pos += 1;
            if ring_pos == DICTIONARY_SIZE {
                ring_pos = 0;
            }
        }
    }
    Ok(output)
}

/// Decode `-lh4-` compressed bytes. Its bitstream layout is the same as
/// `-lh5-`; only the encoder's block sizing differs.
pub fn decode_lh4(
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    decode_lh(LhParams::LH5, compressed, original_size, max_output)
}

fn lha_output_buffer(
    original_size: u64,
    max_output: u64,
) -> Result<(usize, Vec<u8>), LhaDecodeError> {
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
    Ok((target, output))
}

/// Decode `-lzs-` compressed bytes (old LArc block copy, 2 KiB ring).
pub fn decode_lzs(
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    const RING_SIZE: usize = 2048;
    const START_OFFSET: usize = 17;
    const THRESHOLD: usize = 2;
    let (target, mut output) = lha_output_buffer(original_size, max_output)?;
    let mut ring = vec![b' '; RING_SIZE];
    let mut ring_pos = RING_SIZE - START_OFFSET;
    let mut bits = BitReader::new(compressed);
    while output.len() < target {
        let literal = bits.read_bits(1)? != 0;
        if literal {
            let byte = bits.read_bits(8)? as u8;
            ring[ring_pos] = byte;
            ring_pos = (ring_pos + 1) % RING_SIZE;
            output.push(byte);
            continue;
        }
        let start = bits.read_bits(11)? as usize;
        let count = bits.read_bits(4)? as usize + THRESHOLD;
        let produced = output.len() as u64;
        if count as u64 > original_size - produced {
            return Err(LhaDecodeError::OutputOverrun {
                produced,
                requested: count as u64,
                declared: original_size,
            });
        }
        for index in 0..count {
            let byte = ring[(start + index) % RING_SIZE];
            ring[ring_pos] = byte;
            ring_pos = (ring_pos + 1) % RING_SIZE;
            output.push(byte);
        }
    }
    Ok(output)
}

fn lz5_initial_ring() -> Vec<u8> {
    let mut ring = Vec::with_capacity(4096);
    for value in 0..=255u8 {
        ring.extend(std::iter::repeat_n(value, 13));
    }
    ring.extend(0..=255u8);
    ring.extend((0..=255u8).rev());
    ring.extend(std::iter::repeat_n(0u8, 128));
    ring.extend(std::iter::repeat_n(b' ', 110));
    ring.extend(std::iter::repeat_n(0u8, 18));
    debug_assert_eq!(ring.len(), 4096);
    ring
}

/// Decode `-lz5-` compressed bytes (old LArc run-of-eight block copy, 4 KiB
/// ring with a pre-filled history).
pub fn decode_lz5(
    compressed: &[u8],
    original_size: u64,
    max_output: u64,
) -> Result<Vec<u8>, LhaDecodeError> {
    const RING_SIZE: usize = 4096;
    const START_OFFSET: usize = 18;
    const THRESHOLD: usize = 3;
    let (target, mut output) = lha_output_buffer(original_size, max_output)?;
    let mut ring = lz5_initial_ring();
    let mut ring_pos = RING_SIZE - START_OFFSET;
    let mut cursor = 0usize;
    while output.len() < target {
        let Some(&bitmap) = compressed.get(cursor) else {
            return Err(LhaDecodeError::UnexpectedEof);
        };
        cursor += 1;
        for bit in 0..8 {
            if output.len() >= target {
                break;
            }
            if bitmap & (1 << bit) != 0 {
                let Some(&byte) = compressed.get(cursor) else {
                    return Err(LhaDecodeError::UnexpectedEof);
                };
                cursor += 1;
                ring[ring_pos] = byte;
                ring_pos = (ring_pos + 1) % RING_SIZE;
                output.push(byte);
            } else {
                let Some(&low) = compressed.get(cursor) else {
                    return Err(LhaDecodeError::UnexpectedEof);
                };
                let Some(&high) = compressed.get(cursor + 1) else {
                    return Err(LhaDecodeError::UnexpectedEof);
                };
                cursor += 2;
                let start = ((usize::from(high) & 0xf0) << 4) | usize::from(low);
                let count = (usize::from(high) & 0x0f) + THRESHOLD;
                let produced = output.len() as u64;
                if count as u64 > original_size - produced {
                    return Err(LhaDecodeError::OutputOverrun {
                        produced,
                        requested: count as u64,
                        declared: original_size,
                    });
                }
                for index in 0..count {
                    let byte = ring[(start + index) % RING_SIZE];
                    ring[ring_pos] = byte;
                    ring_pos = (ring_pos + 1) % RING_SIZE;
                    output.push(byte);
                }
            }
        }
    }
    Ok(output)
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
        LhaCodec::Lh1 => decode_lh1(compressed, original_size, max_output),
        LhaCodec::Lh2 => decode_lh2(compressed, original_size, max_output),
        LhaCodec::Lh3 => decode_lh3(compressed, original_size, max_output),
        LhaCodec::Lh4 => decode_lh4(compressed, original_size, max_output),
        LhaCodec::Lh5 => decode_lh5(compressed, original_size, max_output),
        LhaCodec::Lh6 => decode_lh6(compressed, original_size, max_output),
        LhaCodec::Lh7 => decode_lh7(compressed, original_size, max_output),
        LhaCodec::Lz5 => decode_lz5(compressed, original_size, max_output),
        LhaCodec::Lzs => decode_lzs(compressed, original_size, max_output),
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

    fn ensure(&mut self, count: u32) -> Result<(), LhaDecodeError> {
        while self.available < count {
            let Some(&byte) = self.data.get(self.next_byte) else {
                return Err(LhaDecodeError::UnexpectedEof);
            };
            self.next_byte += 1;
            self.buffer = (self.buffer << 8) | u64::from(byte);
            self.available += 8;
        }
        Ok(())
    }

    fn peek_bits(&mut self, count: u32) -> Result<u32, LhaDecodeError> {
        debug_assert!(count <= 32);
        if count == 0 {
            return Ok(0);
        }
        self.ensure(count)?;
        let remaining = self.available - count;
        let value = (self.buffer >> remaining) & ((1u64 << count) - 1);
        Ok(value as u32)
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, LhaDecodeError> {
        debug_assert!(count <= 32);
        if count == 0 {
            return Ok(0);
        }
        self.ensure(count)?;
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

const LH1_RING_SIZE: usize = 4096;
const LH1_COPY_THRESHOLD: usize = 3;
const LH1_NUM_CODES: usize = 314;
const LH1_NUM_TREE_NODES: usize = LH1_NUM_CODES * 2 - 1;
const LH1_NUM_OFFSETS: usize = 64;
const LH1_TREE_REORDER_LIMIT: u16 = 32 * 1024;
const LH1_OFFSET_FDIST: [usize; 6] = [1, 3, 8, 12, 24, 16];

#[derive(Debug, Clone, Copy, Default)]
struct Lh1Node {
    leaf: bool,
    child_index: u16,
    parent: u16,
    freq: u16,
    group: u16,
}

/// Legacy LHarc `-lh1-` adaptive Huffman decoder state.
struct Lh1Decoder {
    nodes: Box<[Lh1Node]>,
    leaf_nodes: [u16; LH1_NUM_CODES],
    groups: [u16; LH1_NUM_TREE_NODES],
    num_groups: usize,
    group_leader: [u16; LH1_NUM_TREE_NODES],
    offset_lookup: [u8; 256],
    offset_lengths: [u8; LH1_NUM_OFFSETS],
    ring: [u8; LH1_RING_SIZE],
    ring_pos: usize,
}

impl Lh1Decoder {
    fn new() -> Self {
        let mut decoder = Self {
            nodes: vec![Lh1Node::default(); LH1_NUM_TREE_NODES].into_boxed_slice(),
            leaf_nodes: [0; LH1_NUM_CODES],
            groups: [0; LH1_NUM_TREE_NODES],
            num_groups: 0,
            group_leader: [0; LH1_NUM_TREE_NODES],
            offset_lookup: [0; 256],
            offset_lengths: [0; LH1_NUM_OFFSETS],
            ring: [b' '; LH1_RING_SIZE],
            ring_pos: 0,
        };
        decoder.init_groups();
        decoder.init_tree();
        decoder.init_offset_table();
        decoder
    }

    fn init_groups(&mut self) {
        for (index, group) in self.groups.iter_mut().enumerate() {
            *group = index as u16;
        }
        self.num_groups = 0;
    }

    fn alloc_group(&mut self) -> u16 {
        debug_assert!(self.num_groups < LH1_NUM_TREE_NODES);
        let group = self.groups[self.num_groups];
        self.num_groups += 1;
        group
    }

    fn free_group(&mut self, group: u16) {
        debug_assert!(self.num_groups > 0);
        self.num_groups -= 1;
        self.groups[self.num_groups] = group;
    }

    fn init_tree(&mut self) {
        let mut node_index = LH1_NUM_TREE_NODES as isize - 1;
        let leaf_group = self.alloc_group();
        for code in 0..LH1_NUM_CODES {
            let index = node_index as usize;
            let node = &mut self.nodes[index];
            node.leaf = true;
            node.child_index = code as u16;
            node.freq = 1;
            node.group = leaf_group;
            self.group_leader[leaf_group as usize] = node_index as u16;
            self.leaf_nodes[code] = node_index as u16;
            node_index -= 1;
        }
        let mut child = LH1_NUM_TREE_NODES - 1;
        while node_index >= 0 {
            let index = node_index as usize;
            let freq = u32::from(self.nodes[child].freq) + u32::from(self.nodes[child - 1].freq);
            let group = if freq == u32::from(self.nodes[index + 1].freq) {
                self.nodes[index + 1].group
            } else {
                self.alloc_group()
            };
            self.nodes[index].leaf = false;
            self.nodes[index].child_index = child as u16;
            self.nodes[index].freq = freq as u16;
            self.nodes[index].group = group;
            self.nodes[child].parent = node_index as u16;
            self.nodes[child - 1].parent = node_index as u16;
            self.group_leader[group as usize] = node_index as u16;
            node_index -= 1;
            child -= 2;
        }
    }

    fn init_offset_table(&mut self) {
        let mut code = 0u8;
        let mut offset = 0usize;
        for (index, &count) in LH1_OFFSET_FDIST.iter().enumerate() {
            let len = (index + 3) as u8;
            let iterbit = 1u8 << (8 - len);
            let mask = iterbit - 1;
            for _ in 0..count {
                for low in 0..=mask {
                    self.offset_lookup[usize::from(code | low)] = offset as u8;
                }
                self.offset_lengths[offset] = len;
                code = code.wrapping_add(iterbit);
                offset += 1;
            }
        }
        debug_assert_eq!(offset, LH1_NUM_OFFSETS);
    }

    fn push(&mut self, byte: u8) {
        self.ring[self.ring_pos] = byte;
        self.ring_pos += 1;
        if self.ring_pos == LH1_RING_SIZE {
            self.ring_pos = 0;
        }
    }

    fn read_code(&mut self, bits: &mut BitReader<'_>) -> Result<u16, LhaDecodeError> {
        let mut node_index = 0usize;
        while !self.nodes[node_index].leaf {
            let bit = bits.read_bits(1)? as usize;
            let child = usize::from(self.nodes[node_index].child_index);
            node_index = child - bit;
        }
        let code = self.nodes[node_index].child_index;
        self.increment_for_code(code);
        Ok(code)
    }

    fn read_offset(&mut self, bits: &mut BitReader<'_>) -> Result<usize, LhaDecodeError> {
        let future = bits.peek_bits(8)? as usize;
        let offset = usize::from(self.offset_lookup[future]);
        let length = u32::from(self.offset_lengths[offset]);
        bits.read_bits(length)?;
        let low = bits.read_bits(6)? as usize;
        Ok((offset << 6) | low)
    }

    fn make_group_leader(&mut self, node_index: u16) -> u16 {
        let group = self.nodes[usize::from(node_index)].group;
        let leader_index = self.group_leader[usize::from(group)];
        if leader_index == node_index {
            return node_index;
        }
        let node = usize::from(node_index);
        let leader = usize::from(leader_index);
        let node_leaf = self.nodes[node].leaf;
        let node_child = self.nodes[node].child_index;
        let leader_leaf = self.nodes[leader].leaf;
        let leader_child = self.nodes[leader].child_index;
        self.nodes[leader].leaf = node_leaf;
        self.nodes[leader].child_index = node_child;
        self.nodes[node].leaf = leader_leaf;
        self.nodes[node].child_index = leader_child;
        if self.nodes[node].leaf {
            let code = usize::from(self.nodes[node].child_index);
            self.leaf_nodes[code] = node_index;
        } else {
            let child = usize::from(self.nodes[node].child_index);
            self.nodes[child].parent = node_index;
            self.nodes[child - 1].parent = node_index;
        }
        if self.nodes[leader].leaf {
            let code = usize::from(self.nodes[leader].child_index);
            self.leaf_nodes[code] = leader_index;
        } else {
            let child = usize::from(self.nodes[leader].child_index);
            self.nodes[child].parent = leader_index;
            self.nodes[child - 1].parent = leader_index;
        }
        leader_index
    }

    fn increment_node_freq(&mut self, node_index: u16) {
        let index = usize::from(node_index);
        debug_assert!(index > 0);
        let freq = self.nodes[index].freq.wrapping_add(1);
        self.nodes[index].freq = freq;
        let group = self.nodes[index].group;
        if index < LH1_NUM_TREE_NODES - 1 && group == self.nodes[index + 1].group {
            self.group_leader[usize::from(group)] += 1;
            if freq == self.nodes[index - 1].freq {
                self.nodes[index].group = self.nodes[index - 1].group;
            } else {
                let new_group = self.alloc_group();
                self.nodes[index].group = new_group;
                self.group_leader[usize::from(new_group)] = node_index;
            }
        } else if freq == self.nodes[index - 1].freq {
            self.free_group(group);
            self.nodes[index].group = self.nodes[index - 1].group;
        }
    }

    fn reconstruct_tree(&mut self) {
        let mut leaf_count = 0usize;
        for index in 0..LH1_NUM_TREE_NODES {
            let source = self.nodes[index];
            if source.leaf {
                let destination = &mut self.nodes[leaf_count];
                destination.leaf = true;
                destination.child_index = source.child_index;
                destination.freq = source.freq.div_ceil(2);
                leaf_count += 1;
            }
        }
        debug_assert_eq!(leaf_count, LH1_NUM_CODES);
        let mut leaf = LH1_NUM_CODES as isize - 1;
        let mut child = LH1_NUM_TREE_NODES - 1;
        let mut index = LH1_NUM_TREE_NODES as isize - 1;
        while index >= 0 {
            while child as isize - index < 2 {
                let source = self.nodes[leaf as usize];
                self.nodes[index as usize] = source;
                self.leaf_nodes[usize::from(source.child_index)] = index as u16;
                index -= 1;
                leaf -= 1;
            }
            let freq = u32::from(self.nodes[child].freq) + u32::from(self.nodes[child - 1].freq);
            while leaf >= 0 && freq >= u32::from(self.nodes[leaf as usize].freq) {
                let source = self.nodes[leaf as usize];
                self.nodes[index as usize] = source;
                self.leaf_nodes[usize::from(source.child_index)] = index as u16;
                index -= 1;
                leaf -= 1;
            }
            let position = index as usize;
            self.nodes[position].leaf = false;
            self.nodes[position].freq = freq as u16;
            self.nodes[position].child_index = child as u16;
            self.nodes[child].parent = index as u16;
            self.nodes[child - 1].parent = index as u16;
            index -= 1;
            child -= 2;
        }
        self.init_groups();
        let group = self.alloc_group();
        self.nodes[0].group = group;
        self.group_leader[usize::from(group)] = 0;
        for position in 1..LH1_NUM_TREE_NODES {
            if self.nodes[position].freq == self.nodes[position - 1].freq {
                self.nodes[position].group = self.nodes[position - 1].group;
            } else {
                let group = self.alloc_group();
                self.nodes[position].group = group;
                self.group_leader[usize::from(group)] = position as u16;
            }
        }
    }

    fn increment_for_code(&mut self, code: u16) {
        if self.nodes[0].freq >= LH1_TREE_REORDER_LIMIT {
            self.reconstruct_tree();
        }
        self.nodes[0].freq = self.nodes[0].freq.wrapping_add(1);
        let mut node_index = self.leaf_nodes[usize::from(code)];
        while node_index != 0 {
            node_index = self.make_group_leader(node_index);
            self.increment_node_freq(node_index);
            node_index = self.nodes[usize::from(node_index)].parent;
        }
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
