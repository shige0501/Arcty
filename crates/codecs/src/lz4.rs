//! Pure LZ4 frame decoder (RFC 1036 style frame format, magic `04 22 4D 18`).
//!
//! Supports independent and linked blocks, optional block/content checksums,
//! concatenated frames and skippable frames. Dictionary IDs are rejected
//! explicitly because Arcty does not accept external preset dictionaries.

use std::fmt;

const FRAME_MAGIC: u32 = 0x184D_2204;
const SKIPPABLE_MIN: u32 = 0x184D_2A50;
const SKIPPABLE_MAX: u32 = 0x184D_2A5F;
const PRIME1: u32 = 0x9E37_79B1;
const PRIME2: u32 = 0x85EB_CA77;
const PRIME3: u32 = 0xC2B2_AE3D;
const PRIME4: u32 = 0x27D4_EB2F;
const PRIME5: u32 = 0x1656_67B1;

/// Failure while decoding an LZ4 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lz4Error {
    Truncated,
    InvalidHeader(&'static str),
    InvalidBlock(&'static str),
    UnsupportedDictionary,
    ChecksumMismatch {
        kind: &'static str,
        expected: u32,
        actual: u32,
    },
    OutputLimitExceeded {
        limit: u64,
        produced: u64,
    },
    Allocation,
}

impl fmt::Display for Lz4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("LZ4 frame ended unexpectedly"),
            Self::InvalidHeader(reason) => write!(f, "invalid LZ4 frame header: {reason}"),
            Self::InvalidBlock(reason) => write!(f, "invalid LZ4 block: {reason}"),
            Self::UnsupportedDictionary => {
                f.write_str("LZ4 preset dictionary IDs are not supported")
            }
            Self::ChecksumMismatch {
                kind,
                expected,
                actual,
            } => write!(
                f,
                "LZ4 {kind} checksum mismatch: expected {expected:08x}, actual {actual:08x}"
            ),
            Self::OutputLimitExceeded { limit, produced } => write!(
                f,
                "LZ4 output limit {limit} exceeded (already produced {produced})"
            ),
            Self::Allocation => f.write_str("could not reserve LZ4 output buffer"),
        }
    }
}

impl std::error::Error for Lz4Error {}

fn read_u32(input: &[u8], pos: &mut usize) -> Result<u32, Lz4Error> {
    let end = pos.checked_add(4).ok_or(Lz4Error::Truncated)?;
    let bytes = input.get(*pos..end).ok_or(Lz4Error::Truncated)?;
    *pos = end;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(input: &[u8], pos: &mut usize) -> Result<u64, Lz4Error> {
    let end = pos.checked_add(8).ok_or(Lz4Error::Truncated)?;
    let bytes = input.get(*pos..end).ok_or(Lz4Error::Truncated)?;
    *pos = end;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_u8(input: &[u8], pos: &mut usize) -> Result<u8, Lz4Error> {
    let byte = *input.get(*pos).ok_or(Lz4Error::Truncated)?;
    *pos += 1;
    Ok(byte)
}

fn rotl(value: u32, count: u32) -> u32 {
    value.rotate_left(count)
}

fn round(acc: u32, input: u32) -> u32 {
    acc.wrapping_add(input.wrapping_mul(PRIME2))
        .rotate_left(13)
        .wrapping_mul(PRIME1)
}

/// xxHash32 with an explicit seed, used by LZ4 frame checksums.
pub fn xxhash32(data: &[u8], seed: u32) -> u32 {
    let len = data.len();
    let mut pos = 0usize;
    let mut hash = if len >= 16 {
        let mut v1 = seed.wrapping_add(PRIME1).wrapping_add(PRIME2);
        let mut v2 = seed.wrapping_add(PRIME2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(PRIME1);
        while pos + 16 <= len {
            v1 = round(
                v1,
                u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()),
            );
            v2 = round(
                v2,
                u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()),
            );
            v3 = round(
                v3,
                u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap()),
            );
            v4 = round(
                v4,
                u32::from_le_bytes(data[pos + 12..pos + 16].try_into().unwrap()),
            );
            pos += 16;
        }
        rotl(v1, 1)
            .wrapping_add(rotl(v2, 7))
            .wrapping_add(rotl(v3, 12))
            .wrapping_add(rotl(v4, 18))
    } else {
        seed.wrapping_add(PRIME5)
    };
    hash = hash.wrapping_add(len as u32);
    while pos + 4 <= len {
        let value = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        hash = hash
            .wrapping_add(value.wrapping_mul(PRIME3))
            .rotate_left(17)
            .wrapping_mul(PRIME4);
        pos += 4;
    }
    while pos < len {
        hash = hash
            .wrapping_add(u32::from(data[pos]).wrapping_mul(PRIME5))
            .rotate_left(11)
            .wrapping_mul(PRIME1);
        pos += 1;
    }
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(PRIME2);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(PRIME3);
    hash ^ (hash >> 16)
}

fn block_max_size(bd: u8) -> Result<usize, Lz4Error> {
    match (bd >> 4) & 0x07 {
        4 => Ok(64 * 1024),
        5 => Ok(256 * 1024),
        6 => Ok(1024 * 1024),
        7 => Ok(4 * 1024 * 1024),
        _ => Err(Lz4Error::InvalidHeader("reserved block maximum size")),
    }
}

fn append_limited(output: &mut Vec<u8>, bytes: &[u8], max_output: u64) -> Result<(), Lz4Error> {
    let next = (output.len() as u64).saturating_add(bytes.len() as u64);
    if next > max_output {
        return Err(Lz4Error::OutputLimitExceeded {
            limit: max_output,
            produced: output.len() as u64,
        });
    }
    output.extend_from_slice(bytes);
    Ok(())
}

fn decode_block(
    block: &[u8],
    output: &mut Vec<u8>,
    history_start: usize,
    block_start: usize,
    max_block: usize,
    max_output: u64,
) -> Result<(), Lz4Error> {
    let mut pos = 0usize;
    while pos < block.len() {
        let token = block[pos];
        pos += 1;
        let mut literal_len = usize::from(token >> 4);
        if literal_len == 15 {
            loop {
                let byte = *block
                    .get(pos)
                    .ok_or(Lz4Error::InvalidBlock("literal length is truncated"))?;
                pos += 1;
                literal_len = literal_len
                    .checked_add(usize::from(byte))
                    .ok_or(Lz4Error::InvalidBlock("literal length overflows"))?;
                if byte != 255 {
                    break;
                }
            }
        }
        let literal_end = pos
            .checked_add(literal_len)
            .ok_or(Lz4Error::InvalidBlock("literal length overflows"))?;
        let literals = block
            .get(pos..literal_end)
            .ok_or(Lz4Error::InvalidBlock("literal bytes are truncated"))?;
        if output.len() - block_start + literal_len > max_block {
            return Err(Lz4Error::InvalidBlock(
                "decoded block exceeds maximum block size",
            ));
        }
        append_limited(output, literals, max_output)?;
        pos = literal_end;
        if pos == block.len() {
            return Ok(());
        }
        let offset = u16::from_le_bytes([
            *block
                .get(pos)
                .ok_or(Lz4Error::InvalidBlock("match offset is truncated"))?,
            *block
                .get(pos + 1)
                .ok_or(Lz4Error::InvalidBlock("match offset is truncated"))?,
        ]);
        pos += 2;
        let offset = usize::from(offset);
        if offset == 0 || offset > output.len() - history_start {
            return Err(Lz4Error::InvalidBlock(
                "match offset is outside the available history",
            ));
        }
        let mut match_len = usize::from(token & 0x0F) + 4;
        if token & 0x0F == 15 {
            loop {
                let byte = *block
                    .get(pos)
                    .ok_or(Lz4Error::InvalidBlock("match length is truncated"))?;
                pos += 1;
                match_len = match_len
                    .checked_add(usize::from(byte))
                    .ok_or(Lz4Error::InvalidBlock("match length overflows"))?;
                if byte != 255 {
                    break;
                }
            }
        }
        if output.len() - block_start + match_len > max_block {
            return Err(Lz4Error::InvalidBlock(
                "decoded block exceeds maximum block size",
            ));
        }
        let next = (output.len() as u64).saturating_add(match_len as u64);
        if next > max_output {
            return Err(Lz4Error::OutputLimitExceeded {
                limit: max_output,
                produced: output.len() as u64,
            });
        }
        output
            .try_reserve(match_len)
            .map_err(|_| Lz4Error::Allocation)?;
        for _ in 0..match_len {
            let byte = output[output.len() - offset];
            output.push(byte);
        }
    }
    Ok(())
}

/// Decode one or more concatenated LZ4 frames into a bounded output buffer.
pub fn decompress_lz4(input: &[u8], max_output: u64) -> Result<Vec<u8>, Lz4Error> {
    let mut pos = 0usize;
    let mut output = Vec::new();
    let mut frames = 0usize;
    while pos < input.len() {
        let magic = read_u32(input, &mut pos)?;
        if (SKIPPABLE_MIN..=SKIPPABLE_MAX).contains(&magic) {
            let size = read_u32(input, &mut pos)? as usize;
            let end = pos.checked_add(size).ok_or(Lz4Error::Truncated)?;
            input.get(pos..end).ok_or(Lz4Error::Truncated)?;
            pos = end;
            continue;
        }
        if magic != FRAME_MAGIC {
            return Err(Lz4Error::InvalidHeader("frame magic mismatch"));
        }
        frames += 1;
        let header_start = pos;
        let flg = read_u8(input, &mut pos)?;
        let bd = read_u8(input, &mut pos)?;
        if (flg >> 6) & 0x03 != 1 || flg & 0x02 != 0 {
            return Err(Lz4Error::InvalidHeader(
                "unsupported frame version or reserved flag",
            ));
        }
        if bd & 0x8F != 0 {
            return Err(Lz4Error::InvalidHeader(
                "reserved block descriptor bits are set",
            ));
        }
        let independent = flg & 0x20 != 0;
        let block_checksum = flg & 0x10 != 0;
        let has_content_size = flg & 0x08 != 0;
        let content_checksum = flg & 0x04 != 0;
        if flg & 0x01 != 0 {
            return Err(Lz4Error::UnsupportedDictionary);
        }
        let max_block = block_max_size(bd)?;
        let content_size = if has_content_size {
            Some(read_u64(input, &mut pos)?)
        } else {
            None
        };
        let header_end = pos;
        let header_checksum = read_u8(input, &mut pos)?;
        let actual_header = (xxhash32(&input[header_start..header_end], 0) >> 8) as u8;
        if actual_header != header_checksum {
            return Err(Lz4Error::ChecksumMismatch {
                kind: "header",
                expected: u32::from(header_checksum),
                actual: u32::from(actual_header),
            });
        }
        let frame_start = output.len();
        loop {
            let raw_size = read_u32(input, &mut pos)?;
            if raw_size == 0 {
                break;
            }
            let uncompressed = raw_size & 0x8000_0000 != 0;
            let size = (raw_size & 0x7FFF_FFFF) as usize;
            if size > max_block {
                return Err(Lz4Error::InvalidBlock("block exceeds maximum block size"));
            }
            let end = pos.checked_add(size).ok_or(Lz4Error::Truncated)?;
            let block = input.get(pos..end).ok_or(Lz4Error::Truncated)?;
            pos = end;
            if block_checksum {
                let expected = read_u32(input, &mut pos)?;
                let actual = xxhash32(block, 0);
                if expected != actual {
                    return Err(Lz4Error::ChecksumMismatch {
                        kind: "block",
                        expected,
                        actual,
                    });
                }
            }
            let block_start = output.len();
            if uncompressed {
                if block.len() > max_block {
                    return Err(Lz4Error::InvalidBlock(
                        "stored block exceeds maximum block size",
                    ));
                }
                append_limited(&mut output, block, max_output)?;
            } else {
                let history_start = if independent {
                    block_start
                } else {
                    frame_start
                };
                decode_block(
                    block,
                    &mut output,
                    history_start,
                    block_start,
                    max_block,
                    max_output,
                )?;
            }
        }
        let frame_len = output.len() - frame_start;
        if let Some(expected_size) = content_size {
            if expected_size != frame_len as u64 {
                return Err(Lz4Error::InvalidBlock(
                    "decoded size disagrees with frame content size",
                ));
            }
        }
        if content_checksum {
            let expected = read_u32(input, &mut pos)?;
            let actual = xxhash32(&output[frame_start..], 0);
            if expected != actual {
                return Err(Lz4Error::ChecksumMismatch {
                    kind: "content",
                    expected,
                    actual,
                });
            }
        }
    }
    if frames == 0 {
        return Err(Lz4Error::InvalidHeader("no LZ4 frame found"));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxhash_matches_published_vectors() {
        assert_eq!(xxhash32(b"", 0), 0x02CC_5D05);
        assert_eq!(xxhash32(b"a", 0), 0x550D_7456);
        assert_eq!(xxhash32(b"abc", 0), 0x32D1_53FF);
        assert_eq!(xxhash32(b"123456789", 0), 0x937B_AD67);
    }
}
