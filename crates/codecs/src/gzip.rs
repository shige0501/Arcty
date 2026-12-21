//! GZIP (RFC 1952) member decoder built on Arcty's raw DEFLATE decoder.
//!
//! The decoder handles a single member or a concatenation of members. Every
//! header field is validated, the payload is decoded with the configured
//! output limit, and the CRC-32 and ISIZE trailer values are checked before
//! any output is returned. No filesystem or platform API is used.

use std::fmt;

use crate::crc32::{crc32, Crc32};
use crate::deflate::{DecodeStatus, DeflateDecoder};
use crate::error::CodecError;

const ID1: u8 = 0x1F;
const ID2: u8 = 0x8B;
const METHOD_DEFLATE: u8 = 8;
// FLG bit 0 (FTEXT) is an informational hint and is intentionally ignored.
const FHCRC: u8 = 0x02;
const FEXTRA: u8 = 0x04;
const FNAME: u8 = 0x08;
const FCOMMENT: u8 = 0x10;
const RESERVED_FLAGS: u8 = 0xE0;
const FIXED_HEADER_LEN: usize = 10;
const TRAILER_LEN: usize = 8;
const INPUT_CHUNK: usize = 32 * 1024;
const OUTPUT_CHUNK: usize = 8 * 1024;

/// Which part of a GZIP member ended before the input did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GzipPhase {
    /// The fixed header or one of its optional fields was incomplete.
    Header,
    /// The eight-byte CRC-32/ISIZE trailer was incomplete.
    Trailer,
}

/// Why a GZIP member or member sequence could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GzipError {
    /// The fixed header or an optional header field is malformed.
    InvalidHeader {
        /// Byte offset in the input where the problem was found.
        offset: usize,
        reason: &'static str,
    },
    /// The compression method byte is not 8 (DEFLATE).
    UnsupportedMethod {
        /// Byte offset of the compression method byte.
        offset: usize,
        method: u8,
    },
    /// The optional FHCRC value does not match the low 16 bits of the header
    /// CRC-32.
    HeaderCrcMismatch {
        /// Byte offset of the stored FHCRC field.
        offset: usize,
        /// The CRC-16 stored in the header.
        expected: u16,
        /// The CRC-16 computed from the header bytes.
        actual: u16,
    },
    /// The input ended in the middle of a header or trailer.
    UnexpectedEof {
        /// Offset where more input was required (the input length).
        offset: usize,
        /// The part that was incomplete.
        phase: GzipPhase,
    },
    /// The raw DEFLATE payload was invalid or incomplete.
    Deflate {
        /// Byte offset where the raw DEFLATE stream starts.
        offset: usize,
        /// The underlying decoder failure.
        source: CodecError,
    },
    /// Decoding would produce more bytes than `output_limit`.
    OutputLimitExceeded {
        /// The total limit supplied by the caller.
        limit: u64,
        /// Total bytes already emitted for earlier members and earlier parts of
        /// the current member.
        produced: u64,
        /// Size of the next literal, match, or stored block that was rejected.
        requested: u64,
    },
    /// The CRC-32 trailer disagrees with the decoded member bytes.
    CrcMismatch {
        /// Zero-based index of the failing member.
        member: usize,
        /// CRC-32 stored in the trailer.
        expected: u32,
        /// CRC-32 computed from the decoded bytes.
        actual: u32,
    },
    /// The ISIZE trailer disagrees with the decoded member length modulo
    /// 2^32.
    SizeMismatch {
        /// Zero-based index of the failing member.
        member: usize,
        /// ISIZE stored in the trailer.
        expected: u32,
        /// Decoded length truncated to its low 32 bits.
        actual: u32,
    },
    /// Bytes follow a complete member but do not begin another GZIP header.
    TrailingData {
        /// Byte offset of the first trailing byte.
        offset: usize,
    },
    /// The output sink failed while accepting decoded bytes.
    Sink(String),
    /// Reading from the compressed input stream failed.
    Io(String),
}

impl fmt::Display for GzipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader { offset, reason } => {
                write!(f, "invalid GZIP header at offset {offset}: {reason}")
            }
            Self::UnsupportedMethod { offset, method } => {
                write!(f, "unsupported GZIP compression method {method} at offset {offset}")
            }
            Self::HeaderCrcMismatch {
                offset,
                expected,
                actual,
            } => write!(
                f,
                "GZIP header CRC-16 mismatch at offset {offset}: stored {expected:#06x}, computed {actual:#06x}"
            ),
            Self::UnexpectedEof { offset, phase } => match phase {
                GzipPhase::Header => write!(f, "truncated GZIP header at offset {offset}"),
                GzipPhase::Trailer => write!(f, "truncated GZIP trailer at offset {offset}"),
            },
            Self::Deflate { offset, source } => {
                write!(f, "invalid DEFLATE stream starting at offset {offset}: {source}")
            }
            Self::OutputLimitExceeded {
                limit,
                produced,
                requested,
            } => write!(
                f,
                "GZIP output limit {limit} exceeded (already produced {produced}, next request {requested})"
            ),
            Self::CrcMismatch {
                member,
                expected,
                actual,
            } => write!(
                f,
                "GZIP member {member} CRC-32 mismatch: stored {expected:#010x}, computed {actual:#010x}"
            ),
            Self::SizeMismatch {
                member,
                expected,
                actual,
            } => write!(
                f,
                "GZIP member {member} size mismatch: stored {expected}, decoded {actual}"
            ),
            Self::TrailingData { offset } => {
                write!(f, "trailing data after the last GZIP member at offset {offset}")
            }
            Self::Sink(message) => write!(f, "GZIP output sink failed: {message}"),
            Self::Io(message) => write!(f, "GZIP input read failed: {message}"),
        }
    }
}

impl std::error::Error for GzipError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Deflate { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Decoded GZIP members and the metadata collected from the first member.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GzipOutput {
    /// Concatenated decoded payloads of all members.
    pub data: Vec<u8>,
    /// Number of complete members decoded.
    pub members: usize,
    /// Raw FNAME bytes of the first member, when that member carries FNAME.
    /// The bytes are not interpreted or normalized.
    pub first_name: Option<Vec<u8>>,
}

/// Decode all GZIP members in `input`, returning only their concatenated data.
///
/// `output_limit` bounds the total decoded bytes across every member and is
/// checked before output storage grows. No output is returned on any error.
pub fn gunzip(input: &[u8], output_limit: u64) -> Result<Vec<u8>, GzipError> {
    Ok(gunzip_with_info(input, output_limit)?.data)
}

/// Decode all GZIP members in `input` and report member count and first name.
///
/// MTIME, XFL, OS, and FTEXT are accepted and ignored. Reserved FLG bits,
/// a non-DEFLATE method, bad FHCRC, trailing garbage, incomplete headers or
/// trailers, CRC-32 or ISIZE mismatches, and DEFLATE failures are rejected.
pub fn gunzip_with_info(input: &[u8], output_limit: u64) -> Result<GzipOutput, GzipError> {
    let mut output = GzipOutput::default();
    let mut position = 0usize;

    loop {
        if position == input.len() {
            if output.members == 0 {
                return Err(GzipError::UnexpectedEof {
                    offset: position,
                    phase: GzipPhase::Header,
                });
            }
            return Ok(output);
        }

        let member = output.members;
        let deflate_start = parse_header(input, position, member == 0, &mut output.first_name)?;
        let remaining_input = &input[deflate_start..];
        let produced_before_member = output.data.len() as u64;
        let remaining_limit = output_limit.checked_sub(produced_before_member).ok_or(
            GzipError::OutputLimitExceeded {
                limit: output_limit,
                produced: produced_before_member,
                requested: 1,
            },
        )?;

        let mut decoder = DeflateDecoder::with_output_limit(remaining_limit);
        let mut buffer = [0u8; OUTPUT_CHUNK];
        let mut fed = 0usize;
        let mut member_crc = Crc32::new();
        let mut member_size = 0u64;

        let consumed = loop {
            let chunk = if fed < remaining_input.len() {
                let end = fed.saturating_add(INPUT_CHUNK).min(remaining_input.len());
                let chunk = &remaining_input[fed..end];
                fed = end;
                chunk
            } else {
                &[]
            };
            let outcome = decoder.decode(chunk, &mut buffer).map_err(|error| {
                map_deflate_error(error, produced_before_member, output_limit, deflate_start)
            })?;
            let produced = &buffer[..outcome.produced_output];
            if !produced.is_empty() {
                // The decoder already enforces `remaining_limit`; this check is
                // repeated before growing the output vector so the total limit
                // also holds across member boundaries and future decoder edits.
                (output.data.len() as u64)
                    .checked_add(produced.len() as u64)
                    .filter(|&end| end <= output_limit)
                    .ok_or(GzipError::OutputLimitExceeded {
                        limit: output_limit,
                        produced: output.data.len() as u64,
                        requested: produced.len() as u64,
                    })?;
                output.data.extend_from_slice(produced);
                member_crc.update(produced);
                member_size =
                    member_size
                        .checked_add(produced.len() as u64)
                        .ok_or(GzipError::Deflate {
                            offset: deflate_start,
                            source: CodecError::TrailingData,
                        })?;
            }
            match outcome.status {
                DecodeStatus::NeedInput => {
                    if fed >= remaining_input.len() {
                        return Err(GzipError::Deflate {
                            offset: deflate_start,
                            source: CodecError::UnexpectedEof,
                        });
                    }
                }
                DecodeStatus::NeedOutput => {}
                DecodeStatus::Finished => break decoder.stream_bytes_consumed(),
            }
        };

        if consumed > remaining_input.len() as u64 {
            return Err(GzipError::Deflate {
                offset: deflate_start,
                source: CodecError::TrailingData,
            });
        }
        // `consumed` is at most the remaining input length, so the conversion
        // and addition cannot overflow on any supported target.
        let trailer_start = deflate_start + consumed as usize;
        let trailer_end = trailer_start
            .checked_add(TRAILER_LEN)
            .filter(|&end| end <= input.len())
            .ok_or(GzipError::UnexpectedEof {
                offset: input.len(),
                phase: GzipPhase::Trailer,
            })?;
        let trailer = &input[trailer_start..trailer_end];
        let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expected_size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);

        let actual_crc = member_crc.finalize();
        if actual_crc != expected_crc {
            return Err(GzipError::CrcMismatch {
                member,
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        let actual_size = (member_size & 0xFFFF_FFFF) as u32;
        if actual_size != expected_size {
            return Err(GzipError::SizeMismatch {
                member,
                expected: expected_size,
                actual: actual_size,
            });
        }

        output.members += 1;
        position = trailer_end;
    }
}

/// Metadata reported by [`gunzip_with_sink`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GzipSinkInfo {
    pub members: usize,
    pub first_name: Option<Vec<u8>>,
}

/// Decode all GZIP members into a caller-provided sink without buffering the
/// decoded payload. The sink receives validated chunks in output order; the
/// function returns only after every member CRC/ISIZE trailer is checked.
pub fn gunzip_with_sink(
    input: &[u8],
    output_limit: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<GzipSinkInfo, GzipError> {
    let mut info = GzipSinkInfo::default();
    let mut position = 0usize;
    let mut total_produced = 0u64;
    loop {
        if position == input.len() {
            if info.members == 0 {
                return Err(GzipError::UnexpectedEof {
                    offset: position,
                    phase: GzipPhase::Header,
                });
            }
            return Ok(info);
        }
        let member = info.members;
        let deflate_start = parse_header(input, position, member == 0, &mut info.first_name)?;
        let remaining_input = &input[deflate_start..];
        let remaining_limit =
            output_limit
                .checked_sub(total_produced)
                .ok_or(GzipError::OutputLimitExceeded {
                    limit: output_limit,
                    produced: total_produced,
                    requested: 1,
                })?;
        let mut decoder = DeflateDecoder::with_output_limit(remaining_limit);
        let mut buffer = [0u8; OUTPUT_CHUNK];
        let mut fed = 0usize;
        let mut member_crc = Crc32::new();
        let mut member_size = 0u64;
        let consumed = loop {
            let chunk = if fed < remaining_input.len() {
                let end = fed.saturating_add(INPUT_CHUNK).min(remaining_input.len());
                let chunk = &remaining_input[fed..end];
                fed = end;
                chunk
            } else {
                &[]
            };
            let outcome = decoder.decode(chunk, &mut buffer).map_err(|error| {
                map_deflate_error(error, total_produced, output_limit, deflate_start)
            })?;
            let produced = &buffer[..outcome.produced_output];
            if !produced.is_empty() {
                total_produced = total_produced
                    .checked_add(produced.len() as u64)
                    .filter(|&end| end <= output_limit)
                    .ok_or(GzipError::OutputLimitExceeded {
                        limit: output_limit,
                        produced: total_produced,
                        requested: produced.len() as u64,
                    })?;
                member_crc.update(produced);
                member_size =
                    member_size
                        .checked_add(produced.len() as u64)
                        .ok_or(GzipError::Deflate {
                            offset: deflate_start,
                            source: CodecError::TrailingData,
                        })?;
                sink(produced).map_err(GzipError::Sink)?;
            }
            match outcome.status {
                DecodeStatus::NeedInput => {
                    if fed >= remaining_input.len() {
                        return Err(GzipError::Deflate {
                            offset: deflate_start,
                            source: CodecError::UnexpectedEof,
                        });
                    }
                }
                DecodeStatus::NeedOutput => {}
                DecodeStatus::Finished => break decoder.stream_bytes_consumed(),
            }
        };
        if consumed > remaining_input.len() as u64 {
            return Err(GzipError::Deflate {
                offset: deflate_start,
                source: CodecError::TrailingData,
            });
        }
        let trailer_start = deflate_start + consumed as usize;
        let trailer_end = trailer_start
            .checked_add(TRAILER_LEN)
            .filter(|&end| end <= input.len())
            .ok_or(GzipError::UnexpectedEof {
                offset: input.len(),
                phase: GzipPhase::Trailer,
            })?;
        let trailer = &input[trailer_start..trailer_end];
        let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expected_size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        let actual_crc = member_crc.finalize();
        if actual_crc != expected_crc {
            return Err(GzipError::CrcMismatch {
                member,
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        let actual_size = (member_size & 0xFFFF_FFFF) as u32;
        if actual_size != expected_size {
            return Err(GzipError::SizeMismatch {
                member,
                expected: expected_size,
                actual: actual_size,
            });
        }
        info.members += 1;
        position = trailer_end;
    }
}

fn read_stream_chunk<R: std::io::Read>(
    reader: &mut R,
    buffer: &mut [u8],
) -> Result<usize, GzipError> {
    loop {
        match reader.read(buffer) {
            Ok(count) => return Ok(count),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(GzipError::Io(error.to_string())),
        }
    }
}

/// Decode GZIP from a `Read` source without retaining the compressed input.
/// The DEFLATE payload is streamed through the same bounded decoder as the
/// slice-based API; only the current member buffer is kept in memory.
pub fn gunzip_reader_to_sink<R: std::io::Read>(
    mut reader: R,
    output_limit: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<GzipSinkInfo, GzipError> {
    let mut info = GzipSinkInfo::default();
    let mut total_produced = 0u64;
    let mut carry: Vec<u8> = Vec::new();
    let mut member = 0usize;
    let mut input_offset = 0usize;
    loop {
        if carry.is_empty() {
            let mut tmp = [0u8; 8192];
            let count = read_stream_chunk(&mut reader, &mut tmp)?;
            if count == 0 {
                if info.members == 0 {
                    return Err(GzipError::UnexpectedEof {
                        offset: 0,
                        phase: GzipPhase::Header,
                    });
                }
                return Ok(info);
            }
            carry.extend_from_slice(&tmp[..count]);
        }
        let deflate_start = loop {
            match parse_header(&carry, 0, member == 0, &mut info.first_name) {
                Ok(start) => break start,
                Err(GzipError::UnexpectedEof {
                    phase: GzipPhase::Header,
                    ..
                }) => {
                    let mut tmp = [0u8; 4096];
                    let count = read_stream_chunk(&mut reader, &mut tmp)?;
                    if count == 0 {
                        return Err(GzipError::UnexpectedEof {
                            offset: input_offset + carry.len(),
                            phase: GzipPhase::Header,
                        });
                    }
                    carry.extend_from_slice(&tmp[..count]);
                    if carry.len() > 64 * 1024 * 1024 {
                        return Err(GzipError::InvalidHeader {
                            offset: input_offset,
                            reason: "GZIP header exceeds the supported size",
                        });
                    }
                }
                Err(error) => return Err(error),
            }
        };
        input_offset += deflate_start;
        let mut member_buf = carry.split_off(deflate_start);
        carry.clear();
        let remaining_limit =
            output_limit
                .checked_sub(total_produced)
                .ok_or(GzipError::OutputLimitExceeded {
                    limit: output_limit,
                    produced: total_produced,
                    requested: 1,
                })?;
        let mut decoder = DeflateDecoder::with_output_limit(remaining_limit);
        let mut buffer = [0u8; OUTPUT_CHUNK];
        let mut fed = 0usize;
        let mut eof = false;
        let mut member_crc = Crc32::new();
        let mut member_size = 0u64;
        let consumed = loop {
            if fed == member_buf.len() && !eof {
                let mut tmp = [0u8; INPUT_CHUNK];
                let count = read_stream_chunk(&mut reader, &mut tmp)?;
                if count == 0 {
                    eof = true;
                } else {
                    member_buf.extend_from_slice(&tmp[..count]);
                }
            }
            let chunk = &member_buf[fed..];
            fed = member_buf.len();
            let outcome = decoder.decode(chunk, &mut buffer).map_err(|error| {
                map_deflate_error(error, total_produced, output_limit, input_offset)
            })?;
            let produced = &buffer[..outcome.produced_output];
            if !produced.is_empty() {
                total_produced = total_produced
                    .checked_add(produced.len() as u64)
                    .filter(|&end| end <= output_limit)
                    .ok_or(GzipError::OutputLimitExceeded {
                        limit: output_limit,
                        produced: total_produced,
                        requested: produced.len() as u64,
                    })?;
                member_crc.update(produced);
                member_size =
                    member_size
                        .checked_add(produced.len() as u64)
                        .ok_or(GzipError::Deflate {
                            offset: input_offset,
                            source: CodecError::TrailingData,
                        })?;
                sink(produced).map_err(GzipError::Sink)?;
            }
            match outcome.status {
                DecodeStatus::NeedInput => {
                    if eof && fed == member_buf.len() {
                        return Err(GzipError::Deflate {
                            offset: input_offset,
                            source: CodecError::UnexpectedEof,
                        });
                    }
                }
                DecodeStatus::NeedOutput => {}
                DecodeStatus::Finished => break decoder.stream_bytes_consumed(),
            }
        };
        if consumed > member_buf.len() as u64 {
            return Err(GzipError::Deflate {
                offset: input_offset,
                source: CodecError::TrailingData,
            });
        }
        let trailer_start = consumed as usize;
        while member_buf.len() < trailer_start + TRAILER_LEN && !eof {
            let mut tmp = [0u8; 4096];
            let count = read_stream_chunk(&mut reader, &mut tmp)?;
            if count == 0 {
                eof = true;
            } else {
                member_buf.extend_from_slice(&tmp[..count]);
            }
        }
        if member_buf.len() < trailer_start + TRAILER_LEN {
            return Err(GzipError::UnexpectedEof {
                offset: input_offset + member_buf.len(),
                phase: GzipPhase::Trailer,
            });
        }
        let trailer = &member_buf[trailer_start..trailer_start + TRAILER_LEN];
        let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expected_size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        let actual_crc = member_crc.finalize();
        if actual_crc != expected_crc {
            return Err(GzipError::CrcMismatch {
                member,
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        let actual_size = (member_size & 0xFFFF_FFFF) as u32;
        if actual_size != expected_size {
            return Err(GzipError::SizeMismatch {
                member,
                expected: expected_size,
                actual: actual_size,
            });
        }
        input_offset += trailer_start + TRAILER_LEN;
        carry = member_buf[trailer_start + TRAILER_LEN..].to_vec();
        info.members += 1;
        member += 1;
    }
}

/// Parse the fixed and optional header fields at `member_start`.
fn parse_header(
    input: &[u8],
    member_start: usize,
    first_member: bool,
    first_name: &mut Option<Vec<u8>>,
) -> Result<usize, GzipError> {
    let available = input.len() - member_start;
    if input[member_start] != ID1 {
        return Err(if first_member {
            GzipError::InvalidHeader {
                offset: member_start,
                reason: "invalid GZIP magic",
            }
        } else {
            GzipError::TrailingData {
                offset: member_start,
            }
        });
    }
    if available < 2 {
        return Err(GzipError::UnexpectedEof {
            offset: input.len(),
            phase: GzipPhase::Header,
        });
    }
    if input[member_start + 1] != ID2 {
        return Err(if first_member {
            GzipError::InvalidHeader {
                offset: member_start,
                reason: "invalid GZIP magic",
            }
        } else {
            GzipError::TrailingData {
                offset: member_start,
            }
        });
    }
    if available < FIXED_HEADER_LEN {
        return Err(GzipError::UnexpectedEof {
            offset: input.len(),
            phase: GzipPhase::Header,
        });
    }

    let method = input[member_start + 2];
    if method != METHOD_DEFLATE {
        return Err(GzipError::UnsupportedMethod {
            offset: member_start + 2,
            method,
        });
    }
    let flags = input[member_start + 3];
    if flags & RESERVED_FLAGS != 0 {
        return Err(GzipError::InvalidHeader {
            offset: member_start + 3,
            reason: "reserved GZIP flag bits are set",
        });
    }
    // MTIME, XFL, OS, and FTEXT are deliberately ignored.

    let mut cursor = member_start + FIXED_HEADER_LEN;
    if flags & FEXTRA != 0 {
        if input.len() - cursor < 2 {
            return Err(GzipError::UnexpectedEof {
                offset: input.len(),
                phase: GzipPhase::Header,
            });
        }
        let extra_len = usize::from(u16::from_le_bytes([input[cursor], input[cursor + 1]]));
        cursor += 2;
        if input.len() - cursor < extra_len {
            return Err(GzipError::UnexpectedEof {
                offset: input.len(),
                phase: GzipPhase::Header,
            });
        }
        cursor += extra_len;
    }
    if flags & FNAME != 0 {
        let Some(terminator) = input[cursor..].iter().position(|&byte| byte == 0) else {
            return Err(GzipError::UnexpectedEof {
                offset: input.len(),
                phase: GzipPhase::Header,
            });
        };
        if first_member {
            *first_name = Some(input[cursor..cursor + terminator].to_vec());
        }
        cursor += terminator + 1;
    }
    if flags & FCOMMENT != 0 {
        let Some(terminator) = input[cursor..].iter().position(|&byte| byte == 0) else {
            return Err(GzipError::UnexpectedEof {
                offset: input.len(),
                phase: GzipPhase::Header,
            });
        };
        cursor += terminator + 1;
    }
    if flags & FHCRC != 0 {
        let actual = (crc32(&input[member_start..cursor]) & 0xFFFF) as u16;
        if input.len() - cursor < 2 {
            return Err(GzipError::UnexpectedEof {
                offset: input.len(),
                phase: GzipPhase::Header,
            });
        }
        let expected = u16::from_le_bytes([input[cursor], input[cursor + 1]]);
        if expected != actual {
            return Err(GzipError::HeaderCrcMismatch {
                offset: cursor,
                expected,
                actual,
            });
        }
        cursor += 2;
    }
    Ok(cursor)
}

fn map_deflate_error(
    error: CodecError,
    produced_before_member: u64,
    output_limit: u64,
    deflate_start: usize,
) -> GzipError {
    match error {
        CodecError::OutputLimitExceeded {
            produced,
            requested,
            ..
        } => GzipError::OutputLimitExceeded {
            limit: output_limit,
            produced: produced_before_member.saturating_add(produced),
            requested,
        },
        other => GzipError::Deflate {
            offset: deflate_start,
            source: other,
        },
    }
}
