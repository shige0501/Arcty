//! BCJ2 (x86 CALL/JUMP converter version 2) decoder.
//!
//! The decoder consumes the four BCJ2 streams: the main byte stream, the
//! absolute-address CALL and JUMP streams (four big-endian bytes per entry),
//! and the range-coder stream that records whether each marker was converted.
//! It reconstructs the original x86 byte stream with 32-bit relative offsets.
//!
//! The implementation is a bounded single-shot decoder written from the
//! public BCJ2 format description (7-Zip's `Bcj2.h` / `Bcj2.c`); it contains
//! no third-party code and has no runtime dependencies.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bcj2Error {
    /// The range-coder stream is shorter than its five-byte initialization.
    TruncatedRangeStream,
    /// The first range-coder byte must be zero.
    InvalidRangePrefix,
    /// The initial range-coder code is the forbidden all-ones value.
    InvalidRangeCode,
    /// A CALL/JUMP stream is not a whole number of four-byte entries.
    MisalignedBranchStream,
    /// The declared output size does not equal main + call + jump lengths.
    SizeMismatch { declared: u64, available: u64 },
    /// A branch stream ended before a converted marker could be rebuilt.
    TruncatedBranchStream,
    /// The output would exceed the declared final size.
    OutputOverrun { limit: u64 },
    /// The range-coder stream ended while a probability bit was needed.
    TruncatedRangeBits,
    /// The probability index is outside the 258-entry model.
    InvalidProbabilityIndex(u32),
    /// The output or input streams were not fully consumed at completion.
    Unfinished { output: usize, expected: usize },
}

impl fmt::Display for Bcj2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedRangeStream => f.write_str("BCJ2 range-coder stream is truncated"),
            Self::InvalidRangePrefix => f.write_str("BCJ2 range-coder prefix is not zero"),
            Self::InvalidRangeCode => f.write_str("BCJ2 range-coder initial code is invalid"),
            Self::MisalignedBranchStream => {
                f.write_str("BCJ2 CALL/JUMP stream length is not a multiple of four")
            }
            Self::SizeMismatch {
                declared,
                available,
            } => write!(
                f,
                "BCJ2 declared output {declared} does not match main+call+jump size {available}"
            ),
            Self::TruncatedBranchStream => {
                f.write_str("BCJ2 CALL/JUMP stream ended inside a converted branch")
            }
            Self::OutputOverrun { limit } => {
                write!(f, "BCJ2 output would exceed declared size {limit}")
            }
            Self::TruncatedRangeBits => {
                f.write_str("BCJ2 range-coder stream ended while reading a probability bit")
            }
            Self::InvalidProbabilityIndex(index) => {
                write!(f, "BCJ2 probability index {index} is outside the model")
            }
            Self::Unfinished { output, expected } => write!(
                f,
                "BCJ2 decoded {output} bytes but expected {expected} with all streams consumed"
            ),
        }
    }
}

impl std::error::Error for Bcj2Error {}

const TOP_VALUE: u32 = 1 << 24;
const PROBABILITY_BITS: u32 = 11;
const PROBABILITY_TOTAL: u32 = 1 << PROBABILITY_BITS;
const MOVE_BITS: u32 = 5;
const PROBABILITY_INIT: u16 = (PROBABILITY_TOTAL / 2) as u16;

/// Decode one BCJ2 stream set. `expected_size` is the declared final output
/// size; it must equal `main.len() + call.len() + jump.len()`.
pub fn bcj2_decode(
    main: &[u8],
    call: &[u8],
    jump: &[u8],
    range_coder: &[u8],
    expected_size: u64,
) -> Result<Vec<u8>, Bcj2Error> {
    if !call.len().is_multiple_of(4) || !jump.len().is_multiple_of(4) {
        return Err(Bcj2Error::MisalignedBranchStream);
    }
    let available = (main.len() as u64)
        .checked_add(call.len() as u64)
        .and_then(|value| value.checked_add(jump.len() as u64))
        .ok_or(Bcj2Error::OutputOverrun {
            limit: expected_size,
        })?;
    if available != expected_size {
        return Err(Bcj2Error::SizeMismatch {
            declared: expected_size,
            available,
        });
    }
    if range_coder.len() < 5 {
        return Err(Bcj2Error::TruncatedRangeStream);
    }
    if range_coder[0] != 0 {
        return Err(Bcj2Error::InvalidRangePrefix);
    }
    let mut range = 0xffff_ffffu32;
    let mut code = u32::from_be_bytes([
        range_coder[1],
        range_coder[2],
        range_coder[3],
        range_coder[4],
    ]);
    if code == 0xffff_ffff {
        return Err(Bcj2Error::InvalidRangeCode);
    }
    let mut range_pos = 5usize;
    let mut probs = [PROBABILITY_INIT; 258];
    let expected = usize::try_from(expected_size).map_err(|_| Bcj2Error::OutputOverrun {
        limit: expected_size,
    })?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(expected)
        .map_err(|_| Bcj2Error::OutputOverrun {
            limit: expected_size,
        })?;
    let mut main_pos = 0usize;
    let mut call_pos = 0usize;
    let mut jump_pos = 0usize;
    let mut v = 0u32;

    while output.len() < expected {
        let mut marker = false;
        while main_pos < main.len() {
            let byte = main[main_pos];
            main_pos += 1;
            if output.len() >= expected {
                return Err(Bcj2Error::OutputOverrun {
                    limit: expected_size,
                });
            }
            output.push(byte);
            v = (v << 24) | u32::from(byte);
            let is_call_or_jump = byte == 0xe8 || byte == 0xe9;
            let is_overlapped = (v & 0xffff_fff0) == 0x0f00_0080;
            if is_call_or_jump || is_overlapped {
                marker = true;
                break;
            }
        }
        if !marker {
            break;
        }
        if output.len() >= expected {
            break;
        }
        if range < TOP_VALUE {
            let Some(&byte) = range_coder.get(range_pos) else {
                return Err(Bcj2Error::TruncatedRangeBits);
            };
            range_pos += 1;
            range <<= 8;
            code = (code << 8) | u32::from(byte);
        }
        let c = (v.wrapping_add(0x17) >> 6) & 1;
        let index = (((0u32.wrapping_sub(c)) & (v >> 24)) + c + ((v >> 5) & 1)) as usize;
        if index >= probs.len() {
            return Err(Bcj2Error::InvalidProbabilityIndex(index as u32));
        }
        let probability = u32::from(probs[index]);
        let bound = (range >> PROBABILITY_BITS) * probability;
        if code < bound {
            range = bound;
            probs[index] = (probability + ((PROBABILITY_TOTAL - probability) >> MOVE_BITS)) as u16;
            continue;
        }
        range -= bound;
        code -= bound;
        probs[index] = (probability - (probability >> MOVE_BITS)) as u16;

        let is_call = ((v.wrapping_add(0x57) >> 6) & 1) == 0;
        let (stream, position) = if is_call {
            (call, &mut call_pos)
        } else {
            (jump, &mut jump_pos)
        };
        let Some(entry) = stream.get(*position..*position + 4) else {
            return Err(Bcj2Error::TruncatedBranchStream);
        };
        *position += 4;
        let absolute = u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let next_ip = u32::try_from(output.len() + 4).unwrap_or(u32::MAX);
        let value = absolute.wrapping_sub(next_ip);
        if output.len() + 4 > expected {
            return Err(Bcj2Error::OutputOverrun {
                limit: expected_size,
            });
        }
        output.extend_from_slice(&value.to_le_bytes());
        v = value >> 24;
    }
    if output.len() != expected
        || main_pos != main.len()
        || call_pos != call.len()
        || jump_pos != jump.len()
    {
        return Err(Bcj2Error::Unfinished {
            output: output.len(),
            expected,
        });
    }
    Ok(output)
}
