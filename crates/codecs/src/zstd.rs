//! Zstandard (`.zst`) decoding backed by the pure Rust `ruzstd` crate.
//!
//! Frames are streamed through a bounded output sink. The decoder window is
//! capped at 64 MiB to avoid unbounded dictionary allocations; unsupported or
//! malformed frames are reported as errors.

use std::fmt;
use std::io::Read;

pub const MAX_ZSTD_WINDOW: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZstdError {
    Decode(String),
    OutputLimitExceeded { limit: u64, produced: u64 },
    Sink(String),
}

impl fmt::Display for ZstdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(message) => write!(f, "invalid Zstandard stream: {message}"),
            Self::OutputLimitExceeded { limit, produced } => write!(
                f,
                "Zstandard output limit {limit} exceeded (already produced {produced})"
            ),
            Self::Sink(message) => write!(f, "Zstandard output sink failed: {message}"),
        }
    }
}

impl std::error::Error for ZstdError {}

fn frame_ranges(input: &[u8]) -> Result<Vec<(usize, usize)>, ZstdError> {
    let mut ranges = Vec::new();
    let mut pos = 0usize;
    let read_u32 = |data: &[u8], offset: usize| -> Result<u32, ZstdError> {
        data.get(offset..offset + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| ZstdError::Decode("truncated Zstandard frame".to_owned()))
    };
    while pos < input.len() {
        let start = pos;
        let magic = read_u32(input, pos)?;
        pos += 4;
        if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
            let size = read_u32(input, pos)? as usize;
            pos += 4;
            let end = pos
                .checked_add(size)
                .filter(|&end| end <= input.len())
                .ok_or_else(|| ZstdError::Decode("truncated skippable frame".to_owned()))?;
            pos = end;
            ranges.push((start, pos));
            continue;
        }
        if magic != 0xFD2F_B528 {
            return Err(ZstdError::Decode(
                "Zstandard frame magic mismatch".to_owned(),
            ));
        }
        let descriptor = *input
            .get(pos)
            .ok_or_else(|| ZstdError::Decode("truncated Zstandard frame descriptor".to_owned()))?;
        pos += 1;
        if descriptor & 0x08 != 0 {
            return Err(ZstdError::Decode(
                "reserved Zstandard frame bit is set".to_owned(),
            ));
        }
        let content_size_flag = descriptor >> 6;
        let single_segment = descriptor & 0x20 != 0;
        let checksum = descriptor & 0x04 != 0;
        let dict_id_flag = descriptor & 0x03;
        if !single_segment {
            pos += 1;
            if pos > input.len() {
                return Err(ZstdError::Decode(
                    "truncated Zstandard window descriptor".to_owned(),
                ));
            }
        }
        let dict_size = match dict_id_flag {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        pos += dict_size;
        let content_size = match content_size_flag {
            0 => usize::from(single_segment),
            1 => 2,
            2 => 4,
            _ => 8,
        };
        pos += content_size;
        if pos > input.len() {
            return Err(ZstdError::Decode(
                "truncated Zstandard frame header".to_owned(),
            ));
        }
        loop {
            let header = input
                .get(pos..pos + 3)
                .ok_or_else(|| ZstdError::Decode("truncated Zstandard block header".to_owned()))?;
            let value =
                u32::from(header[0]) | (u32::from(header[1]) << 8) | (u32::from(header[2]) << 16);
            let last = value & 1 != 0;
            let block_type = (value >> 1) & 3;
            let size = (value >> 3) as usize;
            if block_type == 3 {
                return Err(ZstdError::Decode(
                    "reserved Zstandard block type".to_owned(),
                ));
            }
            pos += 3;
            let payload = if block_type == 1 { 1 } else { size };
            pos = pos
                .checked_add(payload)
                .filter(|&end| end <= input.len())
                .ok_or_else(|| ZstdError::Decode("truncated Zstandard block".to_owned()))?;
            if last {
                break;
            }
        }
        if checksum {
            pos += 4;
            if pos > input.len() {
                return Err(ZstdError::Decode("truncated Zstandard checksum".to_owned()));
            }
        }
        ranges.push((start, pos));
    }
    Ok(ranges)
}

/// Decode one or more concatenated Zstandard frames into a bounded sink.
pub fn decompress_zstd_to_sink(
    input: &[u8],
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, ZstdError> {
    decompress_zstd_with_dictionary_to_sink(input, max_output, None, sink)
}

struct RawRleBlock {
    rle_byte: Option<u8>,
    offset: usize,
    length: usize,
}

struct RawRlePlan {
    blocks: Vec<RawRleBlock>,
    checksum: Option<u32>,
    total: u64,
}

/// Recognize a single Zstandard frame made only of Raw/RLE blocks. Such
/// blocks do not reference previous history, so they can be produced in
/// parallel. Frames with compressed blocks return `None` and use the normal
/// sequential ruzstd path.
fn parse_raw_rle_frame(frame: &[u8]) -> Result<Option<RawRlePlan>, ZstdError> {
    if frame.len() < 6 || frame[..4] != [0x28, 0xB5, 0x2F, 0xFD] {
        return Ok(None);
    }
    let mut pos = 4usize;
    let descriptor = *frame
        .get(pos)
        .ok_or_else(|| ZstdError::Decode("truncated Zstandard frame descriptor".to_owned()))?;
    pos += 1;
    if descriptor & 0x08 != 0 {
        return Err(ZstdError::Decode(
            "reserved Zstandard frame bit is set".to_owned(),
        ));
    }
    let content_size_flag = descriptor >> 6;
    let single_segment = descriptor & 0x20 != 0;
    let checksum = descriptor & 0x04 != 0;
    let dict_id_flag = descriptor & 0x03;
    if !single_segment {
        pos += 1;
        if pos > frame.len() {
            return Err(ZstdError::Decode(
                "truncated Zstandard window descriptor".to_owned(),
            ));
        }
    }
    let dict_size = match dict_id_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    pos += dict_size;
    let content_size = match content_size_flag {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    pos += content_size;
    if pos > frame.len() {
        return Err(ZstdError::Decode(
            "truncated Zstandard frame header".to_owned(),
        ));
    }
    let mut blocks = Vec::new();
    let mut total = 0u64;
    loop {
        let header = frame
            .get(pos..pos + 3)
            .ok_or_else(|| ZstdError::Decode("truncated Zstandard block header".to_owned()))?;
        let value =
            u32::from(header[0]) | (u32::from(header[1]) << 8) | (u32::from(header[2]) << 16);
        let last = value & 1 != 0;
        let block_type = (value >> 1) & 3;
        let size = (value >> 3) as usize;
        pos += 3;
        if block_type == 3 {
            return Err(ZstdError::Decode(
                "reserved Zstandard block type".to_owned(),
            ));
        }
        if block_type == 2 {
            return Ok(None);
        }
        if block_type == 0 {
            let end = pos
                .checked_add(size)
                .filter(|&end| end <= frame.len())
                .ok_or_else(|| ZstdError::Decode("truncated Zstandard block".to_owned()))?;
            blocks.push(RawRleBlock {
                rle_byte: None,
                offset: pos,
                length: size,
            });
            total = total.saturating_add(size as u64);
            pos = end;
        } else {
            let byte = *frame
                .get(pos)
                .ok_or_else(|| ZstdError::Decode("truncated Zstandard RLE block".to_owned()))?;
            blocks.push(RawRleBlock {
                rle_byte: Some(byte),
                offset: pos,
                length: size,
            });
            total = total.saturating_add(size as u64);
            pos += 1;
        }
        if last {
            break;
        }
    }
    let checksum = if checksum {
        let bytes = frame
            .get(pos..pos + 4)
            .ok_or_else(|| ZstdError::Decode("truncated Zstandard checksum".to_owned()))?;
        pos += 4;
        Some(u32::from_le_bytes(bytes.try_into().unwrap()))
    } else {
        None
    };
    if pos != frame.len() {
        return Ok(None);
    }
    Ok(Some(RawRlePlan {
        blocks,
        checksum,
        total,
    }))
}

fn decode_raw_rle_parallel(
    frame: &[u8],
    plan: &RawRlePlan,
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, ZstdError> {
    if plan.total > max_output {
        return Err(ZstdError::OutputLimitExceeded {
            limit: max_output,
            produced: 0,
        });
    }
    let workers = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .min(plan.blocks.len().max(1));
    type Slot = std::sync::Mutex<Option<Vec<u8>>>;
    let results: Vec<Slot> = plan
        .blocks
        .iter()
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if index >= plan.blocks.len() {
                    break;
                }
                let block = &plan.blocks[index];
                let output = match block.rle_byte {
                    Some(byte) => vec![byte; block.length],
                    None => frame[block.offset..block.offset + block.length].to_vec(),
                };
                *results[index].lock().unwrap() = Some(output);
            });
        }
    });
    let mut total = 0u64;
    let mut checksum_hasher = plan.checksum.map(|_| {
        let mut hasher = twox_hash::XxHash64::with_seed(0);
        // Ensure the Hasher trait is in scope.
        let _ = &mut hasher as &mut dyn std::hash::Hasher;
        hasher
    });
    for slot in results {
        let output = slot
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .ok_or_else(|| {
                ZstdError::Decode("Zstandard block worker produced no result".to_owned())
            })?;
        if let Some(hasher) = checksum_hasher.as_mut() {
            use std::hash::Hasher as _;
            hasher.write(&output);
        }
        if !output.is_empty() {
            sink(&output).map_err(ZstdError::Sink)?;
        }
        total = total.saturating_add(output.len() as u64);
    }
    if let (Some(expected), Some(hasher)) = (plan.checksum, checksum_hasher) {
        use std::hash::Hasher as _;
        let actual = hasher.finish() as u32;
        if actual != expected {
            return Err(ZstdError::Decode(
                "Zstandard content checksum mismatch".to_owned(),
            ));
        }
    }
    Ok(total)
}

/// Decode Zstandard frames with an optional dictionary. Bytes beginning with
/// the standard dictionary magic `0xEC30A437` are parsed as a formatted
/// dictionary; any other bytes are used as a raw content dictionary.
pub fn decompress_zstd_with_dictionary_to_sink(
    input: &[u8],
    max_output: u64,
    dictionary: Option<&[u8]>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, ZstdError> {
    if input.is_empty() {
        return Err(ZstdError::Decode("empty input".to_owned()));
    }
    let ranges = frame_ranges(input)?;
    if ranges.len() == 1 {
        let (start, end) = ranges[0];
        let frame = &input[start..end];
        if let Some(plan) = parse_raw_rle_frame(frame)? {
            if plan.blocks.len() > 1 {
                return decode_raw_rle_parallel(frame, &plan, max_output, sink);
            }
        }
    }
    if ranges.len() > 1 {
        let workers = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
            .min(ranges.len());
        if workers > 1 {
            type Slot = std::sync::Mutex<Option<Result<Vec<u8>, ZstdError>>>;
            let results: Vec<Slot> = (0..ranges.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            let next = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if index >= ranges.len() {
                            break;
                        }
                        let (start, end) = ranges[index];
                        let result = match dictionary {
                            Some(dict) => decompress_zstd_with_dictionary(
                                &input[start..end],
                                max_output,
                                dict,
                            ),
                            None => decompress_zstd(&input[start..end], max_output),
                        };
                        *results[index].lock().unwrap() = Some(result);
                    });
                }
            });
            let mut total = 0u64;
            for slot in results {
                let result = slot
                    .into_inner()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .ok_or_else(|| {
                        ZstdError::Decode("Zstandard frame worker produced no result".to_owned())
                    })??;
                let next_total = total
                    .checked_add(result.len() as u64)
                    .filter(|&end| end <= max_output)
                    .ok_or(ZstdError::OutputLimitExceeded {
                        limit: max_output,
                        produced: total,
                    })?;
                if !result.is_empty() {
                    sink(&result).map_err(ZstdError::Sink)?;
                }
                total = next_total;
            }
            return Ok(total);
        }
    }
    let mut remaining = input;
    let mut total = 0u64;
    while !remaining.is_empty() {
        let mut frame = ruzstd::decoding::FrameDecoder::new();
        frame.set_max_window_size(MAX_ZSTD_WINDOW);
        if let Some(raw) = dictionary {
            let dict = build_dictionary(raw)?;
            frame
                .add_dict(dict)
                .map_err(|error| ZstdError::Decode(format!("dictionary: {error}")))?;
        }
        let mut decoder =
            ruzstd::decoding::StreamingDecoder::new_with_decoder(remaining, &mut frame)
                .map_err(|error| ZstdError::Decode(error.to_string()))?;
        let mut buffer = [0u8; 65_536];
        loop {
            let read = decoder
                .read(&mut buffer)
                .map_err(|error| ZstdError::Decode(error.to_string()))?;
            if read == 0 {
                break;
            }
            let next = total
                .checked_add(read as u64)
                .filter(|&end| end <= max_output)
                .ok_or(ZstdError::OutputLimitExceeded {
                    limit: max_output,
                    produced: total,
                })?;
            sink(&buffer[..read]).map_err(ZstdError::Sink)?;
            total = next;
        }
        let (rest, _decoder) = decoder.into_parts();
        if rest.len() >= remaining.len() {
            return Err(ZstdError::Decode(
                "Zstandard decoder made no progress on concatenated frames".to_owned(),
            ));
        }
        remaining = rest;
    }
    Ok(total)
}

struct PeekReader<R: Read> {
    prefix: Vec<u8>,
    prefix_pos: usize,
    reader: R,
}

impl<R: Read> PeekReader<R> {
    fn new(reader: R) -> Self {
        Self {
            prefix: Vec::new(),
            prefix_pos: 0,
            reader,
        }
    }

    fn push_back(&mut self, byte: u8) {
        self.prefix.clear();
        self.prefix.push(byte);
        self.prefix_pos = 0;
    }
}

impl<R: Read> Read for PeekReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.prefix_pos < self.prefix.len() {
            let available = self.prefix.len() - self.prefix_pos;
            let count = available.min(buf.len());
            buf[..count].copy_from_slice(&self.prefix[self.prefix_pos..self.prefix_pos + count]);
            self.prefix_pos += count;
            return Ok(count);
        }
        self.reader.read(buf)
    }
}

/// Decode Zstandard frames from a `Read` source without retaining the
/// compressed input. Frame boundaries, dictionary handling and the output
/// limit match the slice-based decoder.
pub fn decompress_zstd_reader_to_sink<R: Read>(
    reader: R,
    max_output: u64,
    dictionary: Option<&[u8]>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, ZstdError> {
    let mut source = PeekReader::new(reader);
    let mut total = 0u64;
    let mut frames = 0usize;
    loop {
        let mut first = [0u8; 1];
        let count = loop {
            match source.read(&mut first) {
                Ok(count) => break count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(ZstdError::Decode(error.to_string())),
            }
        };
        if count == 0 {
            if frames == 0 {
                return Err(ZstdError::Decode("empty input".to_owned()));
            }
            return Ok(total);
        }
        source.push_back(first[0]);
        let mut frame = ruzstd::decoding::FrameDecoder::new();
        frame.set_max_window_size(MAX_ZSTD_WINDOW);
        if let Some(raw) = dictionary {
            let dict = build_dictionary(raw)?;
            frame
                .add_dict(dict)
                .map_err(|error| ZstdError::Decode(format!("dictionary: {error}")))?;
        }
        let mut decoder =
            ruzstd::decoding::StreamingDecoder::new_with_decoder(&mut source, &mut frame)
                .map_err(|error| ZstdError::Decode(error.to_string()))?;
        let mut buffer = [0u8; 65_536];
        loop {
            let read = decoder
                .read(&mut buffer)
                .map_err(|error| ZstdError::Decode(error.to_string()))?;
            if read == 0 {
                break;
            }
            let next = total
                .checked_add(read as u64)
                .filter(|&end| end <= max_output)
                .ok_or(ZstdError::OutputLimitExceeded {
                    limit: max_output,
                    produced: total,
                })?;
            sink(&buffer[..read]).map_err(ZstdError::Sink)?;
            total = next;
        }
        frames += 1;
    }
}

fn build_dictionary(raw: &[u8]) -> Result<ruzstd::decoding::Dictionary, ZstdError> {
    if raw.starts_with(&[0x37, 0xA4, 0x30, 0xEC]) {
        ruzstd::decoding::Dictionary::decode_dict(raw)
            .map_err(|error| ZstdError::Decode(format!("dictionary: {error}")))
    } else {
        Ok(ruzstd::decoding::Dictionary::from_raw_content(raw.to_vec()))
    }
}

/// Decode Zstandard data into memory, bounded by `max_output`.
pub fn decompress_zstd(input: &[u8], max_output: u64) -> Result<Vec<u8>, ZstdError> {
    let mut output = Vec::new();
    decompress_zstd_to_sink(input, max_output, &mut |chunk| {
        output.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(output)
}

/// Decode Zstandard data with a dictionary into memory.
pub fn decompress_zstd_with_dictionary(
    input: &[u8],
    max_output: u64,
    dictionary: &[u8],
) -> Result<Vec<u8>, ZstdError> {
    let mut output = Vec::new();
    decompress_zstd_with_dictionary_to_sink(input, max_output, Some(dictionary), &mut |chunk| {
        output.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(output)
}
