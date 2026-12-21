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

/// Decode one or more concatenated Zstandard frames into a bounded sink.
pub fn decompress_zstd_to_sink(
    input: &[u8],
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, ZstdError> {
    decompress_zstd_with_dictionary_to_sink(input, max_output, None, sink)
}

/// Decode Zstandard frames with an optional dictionary. Dictionaries must use
/// the standard Zstandard dictionary format (magic 0xEC30A437).
pub fn decompress_zstd_with_dictionary_to_sink(
    input: &[u8],
    max_output: u64,
    dictionary: Option<&[u8]>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, ZstdError> {
    if input.is_empty() {
        return Err(ZstdError::Decode("empty input".to_owned()));
    }
    let mut remaining = input;
    let mut total = 0u64;
    while !remaining.is_empty() {
        let mut frame = ruzstd::decoding::FrameDecoder::new();
        frame.set_max_window_size(MAX_ZSTD_WINDOW);
        if let Some(raw) = dictionary {
            let dict = ruzstd::decoding::Dictionary::decode_dict(raw)
                .map_err(|error| ZstdError::Decode(format!("dictionary: {error}")))?;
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
