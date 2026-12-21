//! Pure bzip2 stream decoder (single and multi-block streams).
//!
//! Implements bzip2 Huffman groups, the MTF/RLE2 symbol stream, inverse
//! Burrows-Wheeler transform, RLE1 expansion, block CRC and combined stream
//! CRC. Randomized blocks and trailing garbage are rejected.

use std::fmt;

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const END_MAGIC: u64 = 0x1772_4538_5090;
const MAX_BLOCK_SIZE: usize = 900_000;
const CRC_POLY: u32 = 0x04C1_1DB7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bz2Error {
    Truncated,
    InvalidHeader(&'static str),
    InvalidData(&'static str),
    UnsupportedRandomized,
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
}

impl fmt::Display for Bz2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("bzip2 stream is truncated"),
            Self::InvalidHeader(reason) => write!(f, "invalid bzip2 header: {reason}"),
            Self::InvalidData(reason) => write!(f, "invalid bzip2 data: {reason}"),
            Self::UnsupportedRandomized => f.write_str("bzip2 randomized blocks are not supported"),
            Self::ChecksumMismatch {
                kind,
                expected,
                actual,
            } => write!(
                f,
                "bzip2 {kind} CRC mismatch: expected {expected:08x}, actual {actual:08x}"
            ),
            Self::OutputLimitExceeded { limit, produced } => write!(
                f,
                "bzip2 output limit {limit} exceeded (already produced {produced})"
            ),
            Self::Sink(message) => write!(f, "bzip2 output sink failed: {message}"),
            Self::Io(message) => write!(f, "bzip2 input read failed: {message}"),
        }
    }
}

impl std::error::Error for Bz2Error {}

enum BitSource<'a> {
    Slice(&'a [u8]),
    Reader {
        reader: Box<dyn std::io::Read + 'a>,
        buffer: Vec<u8>,
        pos: usize,
        eof: bool,
    },
}

struct Bits<'a> {
    source: BitSource<'a>,
    byte: usize,
    bit: u8,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            source: BitSource::Slice(data),
            byte: 0,
            bit: 0,
        }
    }

    fn new_reader(reader: Box<dyn std::io::Read + 'a>) -> Self {
        Self {
            source: BitSource::Reader {
                reader,
                buffer: Vec::new(),
                pos: 0,
                eof: false,
            },
            byte: 0,
            bit: 0,
        }
    }

    fn read_bit(&mut self) -> Result<u32, Bz2Error> {
        let byte = match &mut self.source {
            BitSource::Slice(data) => *data.get(self.byte).ok_or(Bz2Error::Truncated)?,
            BitSource::Reader {
                reader,
                buffer,
                pos,
                eof,
            } => {
                if self.bit == 0 {
                    if *pos >= buffer.len() {
                        if *eof {
                            return Err(Bz2Error::Truncated);
                        }
                        let mut chunk = [0u8; 65_536];
                        let count = loop {
                            match reader.read(&mut chunk) {
                                Ok(count) => break count,
                                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                                Err(error) => return Err(Bz2Error::Io(error.to_string())),
                            }
                        };
                        if count == 0 {
                            *eof = true;
                            return Err(Bz2Error::Truncated);
                        }
                        buffer.clear();
                        buffer.extend_from_slice(&chunk[..count]);
                        *pos = 0;
                    }
                    let value = buffer[*pos];
                    *pos += 1;
                    value
                } else {
                    buffer[*pos - 1]
                }
            }
        };
        let value = u32::from((byte >> (7 - self.bit)) & 1);
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.byte += 1;
        }
        Ok(value)
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, Bz2Error> {
        let mut value = 0u32;
        for _ in 0..count {
            value = (value << 1) | self.read_bit()?;
        }
        Ok(value)
    }

    fn read_u48(&mut self) -> Result<u64, Bz2Error> {
        let mut value = 0u64;
        for _ in 0..6 {
            value = (value << 8) | u64::from(self.read_bits(8)?);
        }
        Ok(value)
    }
}

fn crc32_bzip2(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ CRC_POLY
            } else {
                crc << 1
            };
        }
    }
    !crc
}

struct Huffman {
    codes: Vec<Vec<(u32, u16)>>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self, Bz2Error> {
        let mut counts = [0u32; 22];
        for &length in lengths {
            if length == 0 || usize::from(length) > 20 {
                return Err(Bz2Error::InvalidData("invalid Huffman code length"));
            }
            counts[usize::from(length)] += 1;
        }
        let mut next = [0u32; 22];
        let mut code = 0u32;
        for length in 1..=20 {
            code = (code + counts[length - 1]) << 1;
            next[length] = code;
        }
        let mut codes: Vec<Vec<(u32, u16)>> = (0..=20).map(|_| Vec::new()).collect();
        for (symbol, &length) in lengths.iter().enumerate() {
            let length = usize::from(length);
            codes[length].push((next[length], symbol as u16));
            next[length] += 1;
        }
        Ok(Self { codes })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16, Bz2Error> {
        let mut code = 0u32;
        for length in 1..=20 {
            code = (code << 1) | bits.read_bit()?;
            for &(candidate, symbol) in &self.codes[length] {
                if candidate == code {
                    return Ok(symbol);
                }
            }
        }
        Err(Bz2Error::InvalidData("invalid Huffman code"))
    }
}

fn decode_symbol(
    bits: &mut Bits<'_>,
    tables: &[Huffman],
    selectors: &[u8],
    selector_index: &mut usize,
    group_remaining: &mut usize,
    current_group: &mut usize,
) -> Result<u16, Bz2Error> {
    if *group_remaining == 0 {
        if *selector_index >= selectors.len() {
            return Err(Bz2Error::InvalidData("selector list exhausted"));
        }
        *current_group = usize::from(selectors[*selector_index]);
        *selector_index += 1;
        *group_remaining = 50;
    }
    *group_remaining -= 1;
    tables[*current_group].decode(bits)
}

fn decode_block(
    bits: &mut Bits<'_>,
    block_crc: u32,
    orig_ptr: usize,
    in_use_16: u32,
) -> Result<Vec<u8>, Bz2Error> {
    let mut seq_to_unseq = Vec::new();
    for group in 0..16 {
        if in_use_16 & (1 << (15 - group)) != 0 {
            let mask = bits.read_bits(16)?;
            for bit in 0..16 {
                if mask & (1 << (15 - bit)) != 0 {
                    seq_to_unseq.push((group * 16 + bit) as u8);
                }
            }
        }
    }
    if seq_to_unseq.is_empty() {
        return Err(Bz2Error::InvalidData("empty used-byte alphabet"));
    }
    let n_in_use = seq_to_unseq.len();
    let n_groups = bits.read_bits(3)? as usize;
    if !(2..=6).contains(&n_groups) {
        return Err(Bz2Error::InvalidData("invalid Huffman group count"));
    }
    let n_selectors = bits.read_bits(15)? as usize;
    if n_selectors == 0 || n_selectors > 18_002 {
        return Err(Bz2Error::InvalidData("invalid selector count"));
    }
    let mut selector_mtf: Vec<u8> = (0..n_groups as u8).collect();
    let mut selectors = Vec::with_capacity(n_selectors);
    for _ in 0..n_selectors {
        let mut index = 0usize;
        while bits.read_bit()? == 1 {
            index += 1;
            if index >= n_groups {
                return Err(Bz2Error::InvalidData("selector MTF index is out of range"));
            }
        }
        let selected = selector_mtf.remove(index);
        selector_mtf.insert(0, selected);
        selectors.push(selected);
    }
    let alpha_size = n_in_use + 2;
    let mut tables = Vec::with_capacity(n_groups);
    for _ in 0..n_groups {
        let mut lengths = Vec::with_capacity(alpha_size);
        let mut current = bits.read_bits(5)? as i32;
        for _ in 0..alpha_size {
            while bits.read_bit()? == 1 {
                if bits.read_bit()? == 0 {
                    current += 1;
                } else {
                    current -= 1;
                }
                if !(1..=20).contains(&current) {
                    return Err(Bz2Error::InvalidData("Huffman length out of range"));
                }
            }
            lengths.push(current as u8);
        }
        tables.push(Huffman::new(&lengths)?);
    }
    let mut mtf = seq_to_unseq.clone();
    let mut block = Vec::new();
    let mut selector_index = 0usize;
    let mut group_remaining = 0usize;
    let mut current_group = 0usize;
    let eob = (n_in_use + 1) as u16;
    let mut next = decode_symbol(
        bits,
        &tables,
        &selectors,
        &mut selector_index,
        &mut group_remaining,
        &mut current_group,
    )?;
    loop {
        if next == eob {
            break;
        }
        if next == 0 || next == 1 {
            let mut run = -1i64;
            let mut weight = 1i64;
            let mut symbol = next;
            loop {
                if symbol == 0 {
                    run += weight;
                } else if symbol == 1 {
                    run += weight * 2;
                } else {
                    break;
                }
                weight *= 2;
                if weight > (1i64 << 30) {
                    return Err(Bz2Error::InvalidData("RLE2 run length overflows"));
                }
                symbol = decode_symbol(
                    bits,
                    &tables,
                    &selectors,
                    &mut selector_index,
                    &mut group_remaining,
                    &mut current_group,
                )?;
            }
            run += 1;
            if run < 0 || block.len() + run as usize > MAX_BLOCK_SIZE {
                return Err(Bz2Error::InvalidData("block size exceeds bzip2 limit"));
            }
            let byte = mtf[0];
            block.extend(std::iter::repeat_n(byte, run as usize));
            next = symbol;
            continue;
        }
        let index = usize::from(next - 1);
        if index >= mtf.len() {
            return Err(Bz2Error::InvalidData("MTF index is out of range"));
        }
        let byte = mtf.remove(index);
        mtf.insert(0, byte);
        block.push(byte);
        if block.len() > MAX_BLOCK_SIZE {
            return Err(Bz2Error::InvalidData("block size exceeds bzip2 limit"));
        }
        next = decode_symbol(
            bits,
            &tables,
            &selectors,
            &mut selector_index,
            &mut group_remaining,
            &mut current_group,
        )?;
    }
    let nblock = block.len();
    if orig_ptr >= nblock {
        return Err(Bz2Error::InvalidData(
            "BWT original pointer is out of range",
        ));
    }
    let mut counts = [0u32; 256];
    for &byte in &block {
        counts[usize::from(byte)] += 1;
    }
    let mut cumulative = [0u32; 256];
    let mut sum = 0u32;
    for index in 0..256 {
        cumulative[index] = sum;
        sum += counts[index];
    }
    let mut tt = vec![0u32; nblock];
    for (index, &byte) in block.iter().enumerate() {
        let slot = usize::from(byte);
        tt[cumulative[slot] as usize] = index as u32;
        cumulative[slot] += 1;
    }
    // Inverse BWT, followed by RLE1 expansion. A run of four equal bytes is
    // followed by a count byte describing extra copies.
    let mut output = Vec::with_capacity(nblock);
    let mut t_pos = tt[orig_ptr] as usize;
    let mut last = 0u8;
    let mut run = 0u32;
    for _ in 0..nblock {
        let byte = block[t_pos];
        t_pos = tt[t_pos] as usize;
        if run == 4 {
            let extra = usize::from(byte);
            output.extend(std::iter::repeat_n(last, extra));
            run = 0;
            continue;
        }
        output.push(byte);
        if run > 0 && byte == last {
            run += 1;
        } else {
            last = byte;
            run = 1;
        }
    }
    let actual_crc = crc32_bzip2(&output);
    if actual_crc != block_crc {
        return Err(Bz2Error::ChecksumMismatch {
            kind: "block",
            expected: block_crc,
            actual: actual_crc,
        });
    }
    Ok(output)
}

/// Decode one or more concatenated bzip2 streams into a bounded sink.
fn decode_bzip2_streams(
    bits: &mut Bits<'_>,
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, Bz2Error> {
    let mut total_output = 0u64;
    let mut streams = 0usize;
    loop {
        let b = match bits.read_bits(8) {
            Ok(value) => value,
            Err(Bz2Error::Truncated) if streams > 0 && bits.bit == 0 => return Ok(total_output),
            Err(Bz2Error::Truncated) if streams == 0 => return Err(Bz2Error::Truncated),
            Err(error) => return Err(error),
        };
        let z = bits.read_bits(8)?;
        let h = bits.read_bits(8)?;
        let level = bits.read_bits(8)?;
        if b != u32::from(b'B') || z != u32::from(b'Z') || h != u32::from(b'h') {
            return Err(Bz2Error::InvalidHeader("magic mismatch"));
        }
        if !(u32::from(b'1')..=u32::from(b'9')).contains(&level) {
            return Err(Bz2Error::InvalidHeader("invalid block size level"));
        }
        streams += 1;
        let mut combined_crc = 0u32;
        loop {
            let magic = bits.read_u48()?;
            if magic == END_MAGIC {
                let expected = bits.read_bits(32)?;
                if expected != combined_crc {
                    return Err(Bz2Error::ChecksumMismatch {
                        kind: "combined",
                        expected,
                        actual: combined_crc,
                    });
                }
                break;
            }
            if magic != BLOCK_MAGIC {
                return Err(Bz2Error::InvalidData("block magic mismatch"));
            }
            let block_crc = bits.read_bits(32)?;
            if bits.read_bit()? != 0 {
                return Err(Bz2Error::UnsupportedRandomized);
            }
            let orig_ptr = bits.read_bits(24)? as usize;
            let in_use_16 = bits.read_bits(16)?;
            let output = decode_block(bits, block_crc, orig_ptr, in_use_16)?;
            combined_crc = combined_crc.rotate_left(1) ^ block_crc;
            let next_total = total_output
                .checked_add(output.len() as u64)
                .filter(|&end| end <= max_output)
                .ok_or(Bz2Error::OutputLimitExceeded {
                    limit: max_output,
                    produced: total_output,
                })?;
            for chunk in output.chunks(65_536) {
                sink(chunk).map_err(Bz2Error::Sink)?;
            }
            total_output = next_total;
        }
        if bits.bit != 0 {
            while bits.bit != 0 {
                if bits.read_bit()? != 0 {
                    return Err(Bz2Error::InvalidData("non-zero padding bits"));
                }
            }
        }
        // Another stream starts on the next byte boundary; loop to validate
        // its BZh header and combined CRC before emitting its blocks.
    }
}

/// Decode one or more concatenated bzip2 streams from a slice into a sink.
pub fn decompress_bzip2_to_sink(
    input: &[u8],
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, Bz2Error> {
    let mut bits = Bits::new(input);
    decode_bzip2_streams(&mut bits, max_output, sink)
}

/// Decode bzip2 streams from a `Read` source without retaining compressed input.
pub fn decompress_bzip2_reader_to_sink<R: std::io::Read>(
    reader: R,
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, Bz2Error> {
    let mut bits = Bits::new_reader(Box::new(reader));
    decode_bzip2_streams(&mut bits, max_output, sink)
}

/// Decode a bzip2 stream into memory (bounded by `max_output`).
pub fn decompress_bzip2(input: &[u8], max_output: u64) -> Result<Vec<u8>, Bz2Error> {
    let mut output = Vec::new();
    decompress_bzip2_to_sink(input, max_output, &mut |chunk| {
        output.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(output)
}
