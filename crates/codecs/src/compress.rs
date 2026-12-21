//! Unix `compress` (`.Z`) LZW stream decoder.
//!
//! The stream begins with `1F 9D` and a flag byte: low five bits hold the
//! maximum code width (9..=16), bit 7 selects block mode (CLEAR code 256).
//! Codes are packed LSB-first in chunks of `n_bits` bytes (eight codes); the
//! reader reloads at a new chunk boundary when the code width grows or a CLEAR
//! code resets the dictionary.

use std::fmt;

const MAGIC: [u8; 2] = [0x1F, 0x9D];
const CLEAR: u32 = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompressError {
    Truncated,
    InvalidHeader(&'static str),
    InvalidData(&'static str),
    OutputLimitExceeded { limit: u64, produced: u64 },
    Sink(String),
    Io(String),
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("Unix compress stream is truncated"),
            Self::InvalidHeader(reason) => write!(f, "invalid Unix compress header: {reason}"),
            Self::InvalidData(reason) => write!(f, "invalid Unix compress data: {reason}"),
            Self::OutputLimitExceeded { limit, produced } => write!(
                f,
                "Unix compress output limit {limit} exceeded (already produced {produced})"
            ),
            Self::Sink(message) => write!(f, "Unix compress output sink failed: {message}"),
            Self::Io(message) => write!(f, "Unix compress input read failed: {message}"),
        }
    }
}

impl std::error::Error for CompressError {}

enum ChunkSource<'a> {
    Slice {
        data: &'a [u8],
        pos: usize,
    },
    Reader {
        reader: Box<dyn std::io::Read + 'a>,
        eof: bool,
    },
}

struct ChunkReader<'a> {
    source: ChunkSource<'a>,
    chunk: [u8; 16],
    chunk_bits: u32,
    offset: u32,
}

impl<'a> ChunkReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            source: ChunkSource::Slice { data, pos: 0 },
            chunk: [0; 16],
            chunk_bits: 0,
            offset: 0,
        }
    }

    fn new_reader(reader: Box<dyn std::io::Read + 'a>) -> Self {
        Self {
            source: ChunkSource::Reader { reader, eof: false },
            chunk: [0; 16],
            chunk_bits: 0,
            offset: 0,
        }
    }

    fn load(&mut self, width: u32) -> Result<bool, CompressError> {
        match &mut self.source {
            ChunkSource::Slice { data, pos } => {
                let count = (width as usize).min(data.len().saturating_sub(*pos));
                if count == 0 {
                    return Ok(false);
                }
                self.chunk[..count].copy_from_slice(&data[*pos..*pos + count]);
                *pos += count;
                self.chunk_bits = (count as u32) * 8;
                self.offset = 0;
                Ok(true)
            }
            ChunkSource::Reader { reader, eof } => {
                if *eof {
                    return Ok(false);
                }
                let want = width as usize;
                let mut count = 0usize;
                while count < want {
                    match reader.read(&mut self.chunk[count..want]) {
                        Ok(0) => {
                            *eof = true;
                            break;
                        }
                        Ok(read) => count += read,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(CompressError::Io(error.to_string())),
                    }
                }
                if count == 0 {
                    return Ok(false);
                }
                self.chunk_bits = (count as u32) * 8;
                self.offset = 0;
                Ok(true)
            }
        }
    }

    fn read_byte(&mut self) -> Result<Option<u8>, CompressError> {
        match &mut self.source {
            ChunkSource::Slice { data, pos } => {
                if *pos >= data.len() {
                    return Ok(None);
                }
                let byte = data[*pos];
                *pos += 1;
                Ok(Some(byte))
            }
            ChunkSource::Reader { reader, eof } => {
                let mut byte = [0u8; 1];
                loop {
                    match reader.read(&mut byte) {
                        Ok(0) => {
                            *eof = true;
                            return Ok(None);
                        }
                        Ok(_) => return Ok(Some(byte[0])),
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(CompressError::Io(error.to_string())),
                    }
                }
            }
        }
    }

    fn exhausted(&self, width: u32) -> bool {
        self.offset + width > self.chunk_bits
    }

    fn read(&mut self, width: u32) -> u32 {
        let mut code = 0u32;
        for bit in 0..width {
            let index = self.offset + bit;
            let value = (self.chunk[(index / 8) as usize] >> (index % 8)) & 1;
            code |= u32::from(value) << bit;
        }
        self.offset += width;
        code
    }
}

/// Decode a single Unix compress stream into a bounded sink.
fn decode_compress_stream(
    reader: &mut ChunkReader<'_>,
    flags: u8,
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, CompressError> {
    let block_mode = flags & 0x80 != 0;
    let max_bits = u32::from(flags & 0x1F);
    if !(9..=16).contains(&max_bits) {
        return Err(CompressError::InvalidHeader("invalid maximum code width"));
    }
    let first = if block_mode { 257 } else { 256 };
    let max_max_code = 1u32 << max_bits;
    let mut free_ent = first;
    let mut n_bits = 9u32;
    let mut max_code = (1u32 << n_bits) - 1;
    if !reader.load(n_bits)? {
        return Ok(0);
    }
    let mut prefix = vec![0u32; max_max_code as usize];
    let mut suffix = vec![0u8; max_max_code as usize];
    for (index, value) in suffix.iter_mut().take(256).enumerate() {
        *value = index as u8;
    }
    let mut stack = Vec::with_capacity(4096);
    let mut out = Vec::with_capacity(65_536);
    let mut total = 0u64;
    let mut old_code: Option<u32> = None;
    let mut fin_char = 0u8;
    let mut clear_pending = false;

    let flush = |out: &mut Vec<u8>,
                 total: &mut u64,
                 sink: &mut dyn FnMut(&[u8]) -> Result<(), String>|
     -> Result<(), CompressError> {
        if !out.is_empty() {
            *total += out.len() as u64;
            sink(out).map_err(CompressError::Sink)?;
            out.clear();
        }
        Ok(())
    };

    loop {
        if clear_pending {
            n_bits = 9;
            max_code = (1u32 << n_bits) - 1;
            clear_pending = false;
            if !reader.load(n_bits)? {
                break;
            }
        }
        if free_ent > max_code && n_bits < max_bits {
            n_bits += 1;
            max_code = if n_bits == max_bits {
                max_max_code
            } else {
                (1u32 << n_bits) - 1
            };
            if !reader.load(n_bits)? {
                break;
            }
        }
        if reader.exhausted(n_bits) {
            if !reader.load(n_bits)? {
                break;
            }
            if reader.exhausted(n_bits) {
                break;
            }
        }
        let code = reader.read(n_bits);
        if code == CLEAR && block_mode {
            free_ent = first;
            old_code = None;
            clear_pending = true;
            continue;
        }
        if old_code.is_none() {
            if code >= 256 {
                return Err(CompressError::InvalidData("first code is not a literal"));
            }
            fin_char = code as u8;
            out.push(fin_char);
            old_code = Some(code);
            if out.len() >= 65_536 {
                flush(&mut out, &mut total, sink)?;
            }
            continue;
        }
        let incoming = code;
        let mut current = code;
        stack.clear();
        if current >= free_ent {
            if current > free_ent {
                return Err(CompressError::InvalidData("code exceeds the dictionary"));
            }
            stack.push(fin_char);
            current = old_code.unwrap();
        }
        let mut steps = 0usize;
        while current >= 256 {
            if current >= free_ent || steps > max_max_code as usize {
                return Err(CompressError::InvalidData("invalid LZW prefix chain"));
            }
            stack.push(suffix[current as usize]);
            current = prefix[current as usize];
            steps += 1;
        }
        fin_char = suffix[current as usize];
        stack.push(fin_char);
        let next_total = total
            .checked_add(out.len() as u64)
            .and_then(|value| value.checked_add(stack.len() as u64))
            .ok_or(CompressError::OutputLimitExceeded {
                limit: max_output,
                produced: total,
            })?;
        if next_total > max_output {
            return Err(CompressError::OutputLimitExceeded {
                limit: max_output,
                produced: total + out.len() as u64,
            });
        }
        for &byte in stack.iter().rev() {
            out.push(byte);
        }
        if free_ent < max_max_code {
            prefix[free_ent as usize] = old_code.unwrap();
            suffix[free_ent as usize] = fin_char;
            free_ent += 1;
        }
        old_code = Some(incoming);
        if out.len() >= 65_536 {
            flush(&mut out, &mut total, sink)?;
        }
    }
    flush(&mut out, &mut total, sink)?;
    Ok(total)
}

/// Decode a single Unix compress stream from a slice into a bounded sink.
pub fn decompress_compress_to_sink(
    input: &[u8],
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, CompressError> {
    if input.len() < 3 {
        return Err(CompressError::Truncated);
    }
    if input[..2] != MAGIC {
        return Err(CompressError::InvalidHeader("magic mismatch"));
    }
    let flags = input[2];
    let mut reader = ChunkReader::new(&input[3..]);
    decode_compress_stream(&mut reader, flags, max_output, sink)
}

/// Decode a single Unix compress stream from a `Read` source.
pub fn decompress_compress_reader_to_sink<R: std::io::Read>(
    reader: R,
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, CompressError> {
    let mut source = ChunkReader::new_reader(Box::new(reader));
    let mut header = [0u8; 3];
    let mut filled = 0usize;
    while filled < 3 {
        match source.read_byte()? {
            Some(byte) => {
                header[filled] = byte;
                filled += 1;
            }
            None => return Err(CompressError::Truncated),
        }
    }
    if header[..2] != MAGIC {
        return Err(CompressError::InvalidHeader("magic mismatch"));
    }
    decode_compress_stream(&mut source, header[2], max_output, sink)
}

/// Decode a Unix compress stream into memory (bounded by `max_output`).
pub fn decompress_compress(input: &[u8], max_output: u64) -> Result<Vec<u8>, CompressError> {
    let mut output = Vec::new();
    decompress_compress_to_sink(input, max_output, &mut |chunk| {
        output.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(output)
}
