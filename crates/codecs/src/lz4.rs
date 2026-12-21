//! Pure LZ4 frame decoder (RFC 1036 style frame format, magic `04 22 4D 18`).
//!
//! Supports independent and linked blocks, optional block/content checksums,
//! concatenated frames and skippable frames. Dictionary IDs are rejected
//! explicitly because Arcty does not accept external preset dictionaries.

use std::fmt;

const FRAME_MAGIC: u32 = 0x184D_2204;
const LEGACY_MAGIC: u32 = 0x184C_2102;
const LEGACY_MAX_BLOCK: usize = 8 * 1024 * 1024;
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
    Sink(String),
    Io(String),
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
            Self::Sink(message) => write!(f, "LZ4 output sink failed: {message}"),
            Self::Io(message) => write!(f, "LZ4 input read failed: {message}"),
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
        let old_len = output.len();
        output
            .try_reserve(match_len)
            .map_err(|_| Lz4Error::Allocation)?;
        output.resize(old_len + match_len, 0);
        if offset >= match_len {
            output.copy_within(old_len - offset..old_len - offset + match_len, old_len);
        } else {
            // Overlapping match: repeat the original `offset`-byte pattern.
            // The pattern lies strictly before `old_len`, so it is not
            // overwritten by the destination copies.
            let pattern_start = old_len - offset;
            let mut filled = 0usize;
            while filled < match_len {
                let chunk = (match_len - filled).min(offset);
                output.copy_within(pattern_start..pattern_start + chunk, old_len + filled);
                filled += chunk;
            }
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
        if magic == LEGACY_MAGIC {
            frames += 1;
            let frame_start = output.len();
            loop {
                if pos == input.len() {
                    break;
                }
                let size = read_u32(input, &mut pos)? as usize;
                if size == 0 {
                    break;
                }
                let end = pos.checked_add(size).ok_or(Lz4Error::Truncated)?;
                let block = input.get(pos..end).ok_or(Lz4Error::Truncated)?;
                pos = end;
                let block_start = output.len();
                decode_block(
                    block,
                    &mut output,
                    frame_start,
                    block_start,
                    LEGACY_MAX_BLOCK,
                    max_output,
                )?;
            }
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

struct Xxh32State {
    seed: u32,
    total_len: u64,
    v1: u32,
    v2: u32,
    v3: u32,
    v4: u32,
    mem: [u8; 16],
    mem_size: usize,
}

impl Xxh32State {
    fn new(seed: u32) -> Self {
        Self {
            seed,
            total_len: 0,
            v1: seed.wrapping_add(PRIME1).wrapping_add(PRIME2),
            v2: seed.wrapping_add(PRIME2),
            v3: seed,
            v4: seed.wrapping_sub(PRIME1),
            mem: [0; 16],
            mem_size: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.mem_size + data.len() < 16 {
            self.mem[self.mem_size..self.mem_size + data.len()].copy_from_slice(data);
            self.mem_size += data.len();
            return;
        }
        if self.mem_size > 0 {
            let take = 16 - self.mem_size;
            self.mem[self.mem_size..].copy_from_slice(&data[..take]);
            data = &data[take..];
            let stripe = self.mem;
            self.process_stripe(&stripe);
            self.mem_size = 0;
        }
        while data.len() >= 16 {
            self.process_stripe(&data[..16]);
            data = &data[16..];
        }
        self.mem[..data.len()].copy_from_slice(data);
        self.mem_size = data.len();
    }

    fn process_stripe(&mut self, stripe: &[u8]) {
        self.v1 = round(
            self.v1,
            u32::from_le_bytes(stripe[0..4].try_into().unwrap()),
        );
        self.v2 = round(
            self.v2,
            u32::from_le_bytes(stripe[4..8].try_into().unwrap()),
        );
        self.v3 = round(
            self.v3,
            u32::from_le_bytes(stripe[8..12].try_into().unwrap()),
        );
        self.v4 = round(
            self.v4,
            u32::from_le_bytes(stripe[12..16].try_into().unwrap()),
        );
    }

    fn digest(&self) -> u32 {
        let mut hash = if self.total_len >= 16 {
            rotl(self.v1, 1)
                .wrapping_add(rotl(self.v2, 7))
                .wrapping_add(rotl(self.v3, 12))
                .wrapping_add(rotl(self.v4, 18))
        } else {
            self.seed.wrapping_add(PRIME5)
        };
        hash = hash.wrapping_add(self.total_len as u32);
        let mut pos = 0usize;
        while pos + 4 <= self.mem_size {
            let value = u32::from_le_bytes(self.mem[pos..pos + 4].try_into().unwrap());
            hash = hash
                .wrapping_add(value.wrapping_mul(PRIME3))
                .rotate_left(17)
                .wrapping_mul(PRIME4);
            pos += 4;
        }
        while pos < self.mem_size {
            hash = hash
                .wrapping_add(u32::from(self.mem[pos]).wrapping_mul(PRIME5))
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
}

struct StreamOutput<'a> {
    sink: &'a mut dyn FnMut(&[u8]) -> Result<(), String>,
    window: Vec<u8>,
    window_pos: usize,
    window_len: usize,
    pending: Vec<u8>,
    total: u64,
    frame_len: u64,
    block_produced: u64,
    max_output: u64,
    content_hash: Xxh32State,
}

impl<'a> StreamOutput<'a> {
    fn new(sink: &'a mut dyn FnMut(&[u8]) -> Result<(), String>, max_output: u64) -> Self {
        Self {
            sink,
            window: vec![0u8; 65_536],
            window_pos: 0,
            window_len: 0,
            pending: Vec::with_capacity(65_536),
            total: 0,
            frame_len: 0,
            block_produced: 0,
            max_output,
            content_hash: Xxh32State::new(0),
        }
    }

    fn start_frame(&mut self) {
        self.window_pos = 0;
        self.window_len = 0;
        self.frame_len = 0;
        self.block_produced = 0;
        self.content_hash = Xxh32State::new(0);
    }

    fn flush(&mut self) -> Result<(), Lz4Error> {
        if !self.pending.is_empty() {
            self.content_hash.update(&self.pending);
            (self.sink)(&self.pending).map_err(Lz4Error::Sink)?;
            self.pending.clear();
        }
        Ok(())
    }

    fn push_byte(&mut self, byte: u8) -> Result<(), Lz4Error> {
        let next = self.total.saturating_add(1);
        if next > self.max_output {
            return Err(Lz4Error::OutputLimitExceeded {
                limit: self.max_output,
                produced: self.total,
            });
        }
        self.window[self.window_pos] = byte;
        self.window_pos = (self.window_pos + 1) % self.window.len();
        if self.window_len < self.window.len() {
            self.window_len += 1;
        }
        self.pending.push(byte);
        self.total = next;
        self.frame_len += 1;
        if self.pending.len() >= 65_536 {
            self.flush()?;
        }
        Ok(())
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), Lz4Error> {
        for &byte in bytes {
            self.push_byte(byte)?;
        }
        Ok(())
    }

    fn copy_match(&mut self, distance: usize, length: usize) -> Result<(), Lz4Error> {
        if distance == 0 || distance > self.window_len {
            return Err(Lz4Error::InvalidBlock(
                "match offset is outside the available history",
            ));
        }
        let next_total = self
            .total
            .checked_add(length as u64)
            .filter(|&value| value <= self.max_output)
            .ok_or(Lz4Error::OutputLimitExceeded {
                limit: self.max_output,
                produced: self.total,
            })?;
        let pattern_len = distance.min(length);
        let start = (self.window_pos + self.window.len() - distance) % self.window.len();
        let first = pattern_len.min(self.window.len() - start);
        let pending_start = self.pending.len();
        self.pending
            .extend_from_slice(&self.window[start..start + first]);
        if first < pattern_len {
            self.pending
                .extend_from_slice(&self.window[..pattern_len - first]);
        }
        let mut filled = pattern_len;
        while filled < length {
            let chunk = (length - filled).min(distance);
            let pattern_start = pending_start;
            self.pending
                .extend_from_within(pattern_start..pattern_start + chunk);
            filled += chunk;
        }
        // Append the newly produced bytes to the 64 KiB history ring.
        let mut appended = pending_start;
        while appended < self.pending.len() {
            let space = self.window.len() - self.window_pos;
            let chunk = space.min(self.pending.len() - appended);
            self.window[self.window_pos..self.window_pos + chunk]
                .copy_from_slice(&self.pending[appended..appended + chunk]);
            self.window_pos = (self.window_pos + chunk) % self.window.len();
            appended += chunk;
        }
        self.window_len = (self.window_len + length).min(self.window.len());
        self.total = next_total;
        self.frame_len += length as u64;
        if self.pending.len() >= 65_536 {
            self.flush()?;
        }
        Ok(())
    }
}

fn decode_block_stream(
    block: &[u8],
    output: &mut StreamOutput<'_>,
    independent: bool,
    max_block: usize,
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
        if output.block_produced as usize + literal_len > max_block {
            return Err(Lz4Error::InvalidBlock(
                "decoded block exceeds maximum block size",
            ));
        }
        output.push_bytes(literals)?;
        output.block_produced += literal_len as u64;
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
        let history_limit = if independent {
            output.block_produced.min(output.window_len as u64) as usize
        } else {
            output.window_len
        };
        if offset == 0 || offset > history_limit {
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
        if output.block_produced as usize + match_len > max_block {
            return Err(Lz4Error::InvalidBlock(
                "decoded block exceeds maximum block size",
            ));
        }
        output.copy_match(offset, match_len)?;
        output.block_produced += match_len as u64;
    }
    Ok(())
}

fn read_exact_stream<R: std::io::Read>(reader: &mut R, buffer: &mut [u8]) -> Result<(), Lz4Error> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => return Err(Lz4Error::Truncated),
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Lz4Error::Io(error.to_string())),
        }
    }
    Ok(())
}

fn read_some_stream<R: std::io::Read>(
    reader: &mut R,
    buffer: &mut [u8],
) -> Result<usize, Lz4Error> {
    loop {
        match reader.read(buffer) {
            Ok(count) => return Ok(count),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Lz4Error::Io(error.to_string())),
        }
    }
}

fn read_u32_stream<R: std::io::Read>(reader: &mut R) -> Result<u32, Lz4Error> {
    let mut bytes = [0u8; 4];
    read_exact_stream(reader, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_stream<R: std::io::Read>(reader: &mut R) -> Result<u64, Lz4Error> {
    let mut bytes = [0u8; 8];
    read_exact_stream(reader, &mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

/// Decode LZ4 frames from a `Read` source without retaining compressed input.
/// Frame and block checksums, content sizes and output limits match the
/// slice-based sink decoder. Legacy linked blocks and skippable frames are
/// supported as well.
pub fn decompress_lz4_reader_to_sink<R: std::io::Read>(
    mut reader: R,
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, Lz4Error> {
    let mut output = StreamOutput::new(sink, max_output);
    let mut frames = 0usize;
    loop {
        let mut magic_bytes = [0u8; 4];
        let mut_count = read_some_stream(&mut reader, &mut magic_bytes)?;
        if mut_count == 0 {
            if frames == 0 {
                return Err(Lz4Error::InvalidHeader("no LZ4 frame found"));
            }
            return Ok(output.total);
        }
        if mut_count < 4 {
            read_exact_stream(&mut reader, &mut magic_bytes[mut_count..])?;
        }
        let magic = u32::from_le_bytes(magic_bytes);
        if (SKIPPABLE_MIN..=SKIPPABLE_MAX).contains(&magic) {
            let size = read_u32_stream(&mut reader)? as usize;
            let mut remaining = size;
            let mut skip = [0u8; 8192];
            while remaining > 0 {
                let chunk = remaining.min(skip.len());
                read_exact_stream(&mut reader, &mut skip[..chunk])?;
                remaining -= chunk;
            }
            continue;
        }
        if magic == LEGACY_MAGIC {
            frames += 1;
            output.start_frame();
            loop {
                let mut size_bytes = [0u8; 4];
                let count = read_some_stream(&mut reader, &mut size_bytes)?;
                if count == 0 {
                    break;
                }
                if count < 4 {
                    read_exact_stream(&mut reader, &mut size_bytes[count..])?;
                }
                let size = u32::from_le_bytes(size_bytes) as usize;
                if size == 0 {
                    break;
                }
                let mut block = vec![0u8; size];
                read_exact_stream(&mut reader, &mut block)?;
                output.block_produced = 0;
                decode_block_stream(&block, &mut output, false, LEGACY_MAX_BLOCK)?;
            }
            output.flush()?;
            continue;
        }
        if magic != FRAME_MAGIC {
            return Err(Lz4Error::InvalidHeader("frame magic mismatch"));
        }
        frames += 1;
        let mut flg_bd = [0u8; 2];
        read_exact_stream(&mut reader, &mut flg_bd)?;
        let flg = flg_bd[0];
        let bd = flg_bd[1];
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
        let mut header = vec![flg, bd];
        let content_size = if has_content_size {
            let size = read_u64_stream(&mut reader)?;
            header.extend_from_slice(&size.to_le_bytes());
            Some(size)
        } else {
            None
        };
        let mut header_checksum = [0u8; 1];
        read_exact_stream(&mut reader, &mut header_checksum)?;
        let actual_header = (xxhash32(&header, 0) >> 8) as u8;
        if actual_header != header_checksum[0] {
            return Err(Lz4Error::ChecksumMismatch {
                kind: "header",
                expected: u32::from(header_checksum[0]),
                actual: u32::from(actual_header),
            });
        }
        output.start_frame();
        loop {
            let raw_size = read_u32_stream(&mut reader)?;
            if raw_size == 0 {
                break;
            }
            let uncompressed = raw_size & 0x8000_0000 != 0;
            let size = (raw_size & 0x7FFF_FFFF) as usize;
            if size > max_block {
                return Err(Lz4Error::InvalidBlock("block exceeds maximum block size"));
            }
            let mut block = vec![0u8; size];
            read_exact_stream(&mut reader, &mut block)?;
            if block_checksum {
                let expected = read_u32_stream(&mut reader)?;
                let actual = xxhash32(&block, 0);
                if expected != actual {
                    return Err(Lz4Error::ChecksumMismatch {
                        kind: "block",
                        expected,
                        actual,
                    });
                }
            }
            output.block_produced = 0;
            if uncompressed {
                if block.len() > max_block {
                    return Err(Lz4Error::InvalidBlock(
                        "stored block exceeds maximum block size",
                    ));
                }
                output.push_bytes(&block)?;
                output.block_produced = block.len() as u64;
            } else {
                decode_block_stream(&block, &mut output, independent, max_block)?;
            }
        }
        output.flush()?;
        if let Some(expected_size) = content_size {
            if expected_size != output.frame_len {
                return Err(Lz4Error::InvalidBlock(
                    "decoded size disagrees with frame content size",
                ));
            }
        }
        if content_checksum {
            let expected = read_u32_stream(&mut reader)?;
            let actual = output.content_hash.digest();
            if expected != actual {
                return Err(Lz4Error::ChecksumMismatch {
                    kind: "content",
                    expected,
                    actual,
                });
            }
        }
    }
}

/// Decode LZ4 frames into a caller-provided sink without retaining the decoded
/// payload in memory. A 64 KiB ring retains only the history needed for
/// overlapping and linked-block back-references.
pub fn decompress_lz4_to_sink(
    input: &[u8],
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, Lz4Error> {
    let mut pos = 0usize;
    let mut frames = 0usize;
    let mut output = StreamOutput::new(sink, max_output);
    while pos < input.len() {
        let magic = read_u32(input, &mut pos)?;
        if (SKIPPABLE_MIN..=SKIPPABLE_MAX).contains(&magic) {
            let size = read_u32(input, &mut pos)? as usize;
            let end = pos.checked_add(size).ok_or(Lz4Error::Truncated)?;
            input.get(pos..end).ok_or(Lz4Error::Truncated)?;
            pos = end;
            continue;
        }
        if magic == LEGACY_MAGIC {
            frames += 1;
            output.start_frame();
            loop {
                if pos == input.len() {
                    break;
                }
                let size = read_u32(input, &mut pos)? as usize;
                if size == 0 {
                    break;
                }
                let end = pos.checked_add(size).ok_or(Lz4Error::Truncated)?;
                let block = input.get(pos..end).ok_or(Lz4Error::Truncated)?;
                pos = end;
                output.block_produced = 0;
                decode_block_stream(block, &mut output, false, LEGACY_MAX_BLOCK)?;
            }
            output.flush()?;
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
        output.start_frame();
        if independent {
            let mut jobs: Vec<(bool, &[u8])> = Vec::new();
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
                jobs.push((uncompressed, block));
            }
            let decode_one = |job: &(bool, &[u8])| -> Result<Vec<u8>, Lz4Error> {
                let (uncompressed, block) = *job;
                if uncompressed {
                    if block.len() > max_block {
                        return Err(Lz4Error::InvalidBlock(
                            "stored block exceeds maximum block size",
                        ));
                    }
                    Ok(block.to_vec())
                } else {
                    let mut decoded = Vec::new();
                    decode_block(block, &mut decoded, 0, 0, max_block, max_block as u64)?;
                    Ok(decoded)
                }
            };
            let decoded_blocks: Vec<Vec<u8>> = if jobs.len() > 1 {
                let workers = std::thread::available_parallelism()
                    .map(|count| count.get())
                    .unwrap_or(1)
                    .min(jobs.len());
                if workers > 1 {
                    type Slot = std::sync::Mutex<Option<Result<Vec<u8>, Lz4Error>>>;
                    let results: Vec<Slot> = (0..jobs.len())
                        .map(|_| std::sync::Mutex::new(None))
                        .collect();
                    let next = std::sync::atomic::AtomicUsize::new(0);
                    std::thread::scope(|scope| {
                        for _ in 0..workers {
                            scope.spawn(|| loop {
                                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                if index >= jobs.len() {
                                    break;
                                }
                                let result = decode_one(&jobs[index]);
                                *results[index].lock().unwrap() = Some(result);
                            });
                        }
                    });
                    let mut decoded = Vec::with_capacity(jobs.len());
                    for slot in results {
                        let result = slot
                            .into_inner()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .ok_or(Lz4Error::InvalidBlock(
                                "LZ4 block worker produced no result",
                            ))?;
                        decoded.push(result?);
                    }
                    decoded
                } else {
                    let mut decoded = Vec::with_capacity(jobs.len());
                    for job in &jobs {
                        decoded.push(decode_one(job)?);
                    }
                    decoded
                }
            } else {
                let mut decoded = Vec::with_capacity(jobs.len());
                for job in &jobs {
                    decoded.push(decode_one(job)?);
                }
                decoded
            };
            for block in decoded_blocks {
                output.block_produced = block.len() as u64;
                output.push_bytes(&block)?;
            }
        } else {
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
                output.block_produced = 0;
                if uncompressed {
                    if block.len() > max_block {
                        return Err(Lz4Error::InvalidBlock(
                            "stored block exceeds maximum block size",
                        ));
                    }
                    output.push_bytes(block)?;
                    output.block_produced = block.len() as u64;
                } else {
                    decode_block_stream(block, &mut output, independent, max_block)?;
                }
            }
        }
        output.flush()?;
        if let Some(expected_size) = content_size {
            if expected_size != output.frame_len {
                return Err(Lz4Error::InvalidBlock(
                    "decoded size disagrees with frame content size",
                ));
            }
        }
        if content_checksum {
            let expected = read_u32(input, &mut pos)?;
            let actual = output.content_hash.digest();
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
    Ok(output.total)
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
