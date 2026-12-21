//! XZ stream container reader (LZMA2 filter only).
//!
//! Supports single-stream `.xz` files with one or more LZMA2 blocks, the
//! None/CRC32/CRC64 integrity checks, and the stream header/footer/index
//! structure. BCJ/Delta filters, SHA-256 checks, concatenated streams and
//! legacy `.lzma` files are rejected explicitly.

use std::fmt;

use crate::crc32::crc32;
use crate::error::CodecError;
use crate::lzma::{decompress_lzma2, LzmaLimits};

const XZ_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const FOOTER_MAGIC: [u8; 2] = *b"YZ";
const FILTER_LZMA2: u64 = 0x21;
const CRC64_POLY: u64 = 0xC96C_5795_D787_0F42;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XzError {
    Truncated,
    InvalidHeader(&'static str),
    UnsupportedCheck(u8),
    UnsupportedFilter(u64),
    InvalidData(&'static str),
    ChecksumMismatch {
        kind: &'static str,
        expected: u64,
        actual: u64,
    },
    OutputLimitExceeded {
        limit: u64,
        produced: u64,
    },
    Lzma(CodecError),
    Sink(String),
}

impl fmt::Display for XzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("XZ stream is truncated"),
            Self::InvalidHeader(reason) => write!(f, "invalid XZ header: {reason}"),
            Self::UnsupportedCheck(check) => write!(f, "unsupported XZ check type {check:#04x}"),
            Self::UnsupportedFilter(id) => write!(f, "unsupported XZ filter id {id:#x}"),
            Self::InvalidData(reason) => write!(f, "invalid XZ data: {reason}"),
            Self::ChecksumMismatch {
                kind,
                expected,
                actual,
            } => write!(
                f,
                "XZ {kind} checksum mismatch: expected {expected:#x}, actual {actual:#x}"
            ),
            Self::OutputLimitExceeded { limit, produced } => write!(
                f,
                "XZ output limit {limit} exceeded (already produced {produced})"
            ),
            Self::Lzma(error) => write!(f, "invalid XZ LZMA2 stream: {error}"),
            Self::Sink(message) => write!(f, "XZ output sink failed: {message}"),
        }
    }
}

impl std::error::Error for XzError {}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32, XzError> {
    let end = pos.checked_add(4).ok_or(XzError::Truncated)?;
    let slice = data.get(*pos..end).ok_or(XzError::Truncated)?;
    *pos = end;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64, XzError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for index in 0..9 {
        let byte = *data.get(*pos).ok_or(XzError::Truncated)?;
        *pos += 1;
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            if index > 0 && byte == 0 {
                return Err(XzError::InvalidData("non-minimal XZ vint"));
            }
            return Ok(value);
        }
        shift += 7;
    }
    Err(XzError::InvalidData("XZ vint is too long"))
}

fn crc64(bytes: &[u8]) -> u64 {
    let mut crc = u64::MAX;
    for &byte in bytes {
        crc ^= u64::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC64_POLY
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn check_size(check_type: u8) -> Result<usize, XzError> {
    match check_type {
        0x00 => Ok(0),
        0x01 => Ok(4),
        0x04 => Ok(8),
        other => Err(XzError::UnsupportedCheck(other)),
    }
}

fn verify_check(check_type: u8, expected_bytes: &[u8], decoded: &[u8]) -> Result<(), XzError> {
    match check_type {
        0x00 => Ok(()),
        0x01 => {
            let expected = u32::from_le_bytes(expected_bytes.try_into().unwrap()) as u64;
            let actual = u64::from(crc32(decoded));
            if expected != actual {
                Err(XzError::ChecksumMismatch {
                    kind: "CRC32",
                    expected,
                    actual,
                })
            } else {
                Ok(())
            }
        }
        0x04 => {
            let expected = u64::from_le_bytes(expected_bytes.try_into().unwrap());
            let actual = crc64(decoded);
            if expected != actual {
                Err(XzError::ChecksumMismatch {
                    kind: "CRC64",
                    expected,
                    actual,
                })
            } else {
                Ok(())
            }
        }
        other => Err(XzError::UnsupportedCheck(other)),
    }
}

/// Decode a single XZ stream into a caller-provided sink. Each LZMA2 block is
/// decoded to one bounded vector, checked, then written to the sink.
pub fn decompress_xz_to_sink(
    input: &[u8],
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, XzError> {
    if input.len() < 12 + 12 {
        return Err(XzError::Truncated);
    }
    if input[..6] != XZ_MAGIC {
        return Err(XzError::InvalidHeader("magic mismatch"));
    }
    let header_flags = [input[6], input[7]];
    if header_flags[0] != 0 {
        return Err(XzError::InvalidHeader("reserved stream flag is set"));
    }
    let check_type = header_flags[1];
    let check_len = check_size(check_type)?;
    let header_crc = u32::from_le_bytes(input[8..12].try_into().unwrap());
    if crc32(&header_flags) != header_crc {
        return Err(XzError::ChecksumMismatch {
            kind: "stream header",
            expected: u64::from(header_crc),
            actual: u64::from(crc32(&header_flags)),
        });
    }

    let footer_start = input.len() - 12;
    let mut footer_pos = footer_start;
    let footer_crc = read_u32(input, &mut footer_pos)?;
    let backward = read_u32(input, &mut footer_pos)?;
    let footer_flags = [input[footer_pos], input[footer_pos + 1]];
    if input[footer_pos + 2..footer_pos + 4] != FOOTER_MAGIC {
        return Err(XzError::InvalidHeader("footer magic mismatch"));
    }
    if footer_flags != header_flags {
        return Err(XzError::InvalidHeader("header/footer flags disagree"));
    }
    let footer_crc_input = &input[footer_start + 4..footer_start + 10];
    if crc32(footer_crc_input) != footer_crc {
        return Err(XzError::ChecksumMismatch {
            kind: "stream footer",
            expected: u64::from(footer_crc),
            actual: u64::from(crc32(footer_crc_input)),
        });
    }
    let index_size = (u64::from(backward) + 1)
        .checked_mul(4)
        .ok_or(XzError::InvalidData("index size overflows"))?;
    let index_size = usize::try_from(index_size).map_err(|_| XzError::Truncated)?;
    if index_size < 8 || index_size > footer_start {
        return Err(XzError::InvalidData("invalid index size"));
    }
    let index_start = footer_start - index_size;
    let index = &input[index_start..footer_start];
    let mut index_pos = 0usize;
    if index[index_pos] != 0x00 {
        return Err(XzError::InvalidData("missing index indicator"));
    }
    index_pos += 1;
    let records = read_vint(index, &mut index_pos)?;
    let mut blocks = Vec::new();
    for _ in 0..records {
        let unpadded = read_vint(index, &mut index_pos)?;
        let uncompressed = read_vint(index, &mut index_pos)?;
        blocks.push((unpadded, uncompressed));
    }
    while index_pos < index.len() - 4 {
        if index[index_pos] != 0 {
            return Err(XzError::InvalidData("non-zero index padding"));
        }
        index_pos += 1;
    }
    let expected_index_crc = u32::from_le_bytes(index[index.len() - 4..].try_into().unwrap());
    let actual_index_crc = crc32(&index[..index.len() - 4]);
    if expected_index_crc != actual_index_crc {
        return Err(XzError::ChecksumMismatch {
            kind: "index",
            expected: u64::from(expected_index_crc),
            actual: u64::from(actual_index_crc),
        });
    }
    // Compute the first block offset by walking the index records and headers.
    let mut block_start = 12usize;
    let mut produced_total = 0u64;
    for &(unpadded, uncompressed) in &blocks {
        if unpadded < 8 {
            return Err(XzError::InvalidData("block unpadded size is too small"));
        }
        if block_start + 2 > index_start {
            return Err(XzError::Truncated);
        }
        let header_size = (usize::from(input[block_start]) + 1) * 4;
        if !(8..=1024).contains(&header_size) || block_start + header_size > index_start {
            return Err(XzError::InvalidData("invalid block header size"));
        }
        let header = &input[block_start..block_start + header_size];
        let flags = header[1];
        if flags & 0x3C != 0 {
            return Err(XzError::InvalidData("reserved block flag is set"));
        }
        let filter_count = usize::from(flags & 0x03) + 1;
        if filter_count != 1 {
            return Err(XzError::UnsupportedFilter(0));
        }
        let mut pos = 2usize;
        let header_compressed = if flags & 0x40 != 0 {
            Some(read_vint(header, &mut pos)?)
        } else {
            None
        };
        let header_uncompressed = if flags & 0x80 != 0 {
            Some(read_vint(header, &mut pos)?)
        } else {
            None
        };
        let filter_id = read_vint(header, &mut pos)?;
        if filter_id != FILTER_LZMA2 {
            return Err(XzError::UnsupportedFilter(filter_id));
        }
        let props_len = read_vint(header, &mut pos)?;
        if props_len != 1 {
            return Err(XzError::InvalidData(
                "LZMA2 filter must have one property byte",
            ));
        }
        let property = *header.get(pos).ok_or(XzError::Truncated)?;
        pos += 1;
        while pos < header.len() - 4 {
            if header[pos] != 0 {
                return Err(XzError::InvalidData("non-zero block header padding"));
            }
            pos += 1;
        }
        let expected_header_crc =
            u32::from_le_bytes(header[header.len() - 4..].try_into().unwrap());
        let actual_header_crc = crc32(&header[..header.len() - 4]);
        if expected_header_crc != actual_header_crc {
            return Err(XzError::ChecksumMismatch {
                kind: "block header",
                expected: u64::from(expected_header_crc),
                actual: u64::from(actual_header_crc),
            });
        }
        let check_len_u64 = check_len as u64;
        let compressed_size = match header_compressed {
            Some(size) => size,
            None => unpadded
                .checked_sub(header_size as u64)
                .and_then(|value| value.checked_sub(check_len_u64))
                .ok_or(XzError::InvalidData("block sizes are inconsistent"))?,
        };
        let expected_unpadded = (header_size as u64)
            .checked_add(compressed_size)
            .and_then(|value| value.checked_add(check_len_u64))
            .ok_or(XzError::InvalidData("block sizes overflow"))?;
        if expected_unpadded != unpadded {
            return Err(XzError::InvalidData(
                "block unpadded size disagrees with header",
            ));
        }
        if let Some(expected) = header_uncompressed {
            if expected != uncompressed {
                return Err(XzError::InvalidData(
                    "block uncompressed size disagrees with index",
                ));
            }
        }
        let data_start = block_start + header_size;
        let compressed_end = data_start
            .checked_add(usize::try_from(compressed_size).map_err(|_| XzError::Truncated)?)
            .ok_or(XzError::Truncated)?;
        let compressed = input
            .get(data_start..compressed_end)
            .ok_or(XzError::Truncated)?;
        let padding = (4 - ((header_size as u64 + compressed_size) % 4) as usize) % 4;
        let check_start = compressed_end + padding;
        let check_end = check_start + check_len;
        if check_end > index_start {
            return Err(XzError::Truncated);
        }
        if input[compressed_end..check_start]
            .iter()
            .any(|&byte| byte != 0)
        {
            return Err(XzError::InvalidData("non-zero block padding"));
        }
        let next_total = produced_total
            .checked_add(uncompressed)
            .filter(|&end| end <= max_output)
            .ok_or(XzError::OutputLimitExceeded {
                limit: max_output,
                produced: produced_total,
            })?;
        let limits = LzmaLimits {
            max_output_size: max_output,
            ..LzmaLimits::default()
        };
        let decoded =
            decompress_lzma2(compressed, property, uncompressed, limits).map_err(XzError::Lzma)?;
        verify_check(check_type, &input[check_start..check_end], &decoded)?;
        sink(&decoded).map_err(XzError::Sink)?;
        produced_total = next_total;
        block_start = check_end;
    }
    if block_start != index_start {
        return Err(XzError::InvalidData("blocks do not end at the index"));
    }
    Ok(produced_total)
}

/// Decode a single XZ stream into memory (convenience wrapper for tests and
/// callers that already bounded the output size).
pub fn decompress_xz(input: &[u8], max_output: u64) -> Result<Vec<u8>, XzError> {
    let mut output = Vec::new();
    decompress_xz_to_sink(input, max_output, &mut |chunk| {
        output.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(output)
}
