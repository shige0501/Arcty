//! CPIO `newc` (070701) and `crc` (070702) archive parser.
//!
//! Handles SVR4 new ASCII headers, 4-byte name/data alignment, regular files,
//! directories and symlinks, and the `TRAILER!!!` marker. Old binary/odc CPIO
//! variants are identified only by their magic and rejected explicitly.

use crate::error::{FormatError, FormatErrorKind};
use crate::input::ArchiveInput;
use crate::model::{EntryId, EntryKind};
use crate::range::ByteRange;

const HEADER_LEN: usize = 110;
const TRAILER: &[u8] = b"TRAILER!!!";

/// Resource limits for [`CpioArchive::parse`].
#[derive(Debug, Clone)]
pub struct CpioLimits {
    pub max_entries: usize,
    pub max_metadata_bytes: u64,
    pub max_name_bytes: usize,
}

impl Default for CpioLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_metadata_bytes: 16 * 1024 * 1024,
            max_name_bytes: 4096,
        }
    }
}

/// CPIO checksum flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioFormat {
    Newc,
    Crc,
    /// POSIX portable ASCII "odc" format (magic 070707).
    Odc,
    /// Old binary CPIO format (magic 070707 stored as a 16-bit word).
    Binary,
}

/// One parsed CPIO member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    pub id: EntryId,
    pub raw_name: Vec<u8>,
    pub data_range: ByteRange,
    pub size: u64,
    pub mode: u32,
    pub kind: EntryKind,
    pub checksum: Option<u32>,
}

/// Parsed CPIO archive index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioArchive {
    format: CpioFormat,
    entries: Vec<CpioEntry>,
}

impl CpioArchive {
    pub fn entries(&self) -> &[CpioEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn format(&self) -> CpioFormat {
        self.format
    }

    /// Parse a newc/crc CPIO archive from a repeatable input adapter.
    pub fn parse(input: &dyn ArchiveInput, limits: &CpioLimits) -> Result<Self, FormatError> {
        let file_len = input.len();
        if file_len < 6 {
            return Err(invalid("CPIO archive is shorter than its magic", 0, None));
        }
        let mut magic = [0u8; 6];
        read_exact(input, 0, &mut magic)?;
        if &magic == b"070707" {
            return parse_odc(input, limits);
        }
        if magic[..2] == [0xc7, 0x71] {
            return parse_binary(input, limits, true);
        }
        if magic[..2] == [0x71, 0xc7] {
            return parse_binary(input, limits, false);
        }
        let format = match &magic {
            b"070701" => CpioFormat::Newc,
            b"070702" => CpioFormat::Crc,
            _ => return Err(invalid("CPIO magic mismatch", 0, None)),
        };
        let mut pos = 0u64;
        let mut metadata_used = 0u64;
        let mut entries = Vec::new();
        loop {
            if file_len - pos < HEADER_LEN as u64 {
                return Err(invalid("truncated CPIO header", pos, None));
            }
            let mut header = [0u8; HEADER_LEN];
            read_exact(input, pos, &mut header)?;
            if &header[..6] != magic.as_slice() {
                return Err(invalid("CPIO member magic mismatch", pos, None));
            }
            let mode = parse_hex(&header[14..22], pos, "mode")?;
            let file_size = parse_hex(&header[54..62], pos, "file size")?;
            let name_size = parse_hex(&header[94..102], pos, "name size")?;
            let check = parse_hex(&header[102..110], pos, "checksum")?;
            if name_size == 0 || name_size > (limits.max_name_bytes + 1) as u64 {
                if name_size > (limits.max_name_bytes + 1) as u64 {
                    return Err(limit("name", limits.max_name_bytes as u64, pos));
                }
                return Err(invalid("CPIO name size is zero", pos, None));
            }
            let name_start = pos + HEADER_LEN as u64;
            let name_end = name_start
                .checked_add(name_size)
                .ok_or_else(|| invalid("CPIO name size overflows", pos, None))?;
            if name_end > file_len {
                return Err(invalid("CPIO name extends past input", pos, None));
            }
            let name_len = usize::try_from(name_size)
                .map_err(|_| invalid("CPIO name is too large", pos, None))?;
            let mut name_bytes = vec![0u8; name_len];
            read_exact(input, name_start, &mut name_bytes)?;
            if name_bytes.last() != Some(&0) {
                return Err(invalid("CPIO name is not NUL terminated", name_start, None));
            }
            let raw_name = name_bytes[..name_len - 1].to_vec();
            if raw_name.is_empty() {
                return Err(invalid("CPIO member name is empty", pos, None));
            }
            let data_start = align4(name_end)?;
            let data_end = data_start
                .checked_add(file_size)
                .ok_or_else(|| invalid("CPIO data size overflows", pos, None))?;
            if data_end > file_len {
                return Err(invalid("CPIO data extends past input", pos, None));
            }
            if raw_name == TRAILER {
                if file_size != 0 {
                    return Err(invalid("CPIO trailer has data", pos, None));
                }
                break;
            }
            metadata_used = metadata_used
                .checked_add(HEADER_LEN as u64 + name_size)
                .ok_or_else(|| limit("metadata", limits.max_metadata_bytes, pos))?;
            if metadata_used > limits.max_metadata_bytes {
                return Err(limit("metadata", limits.max_metadata_bytes, pos));
            }
            if entries.len() >= limits.max_entries {
                return Err(limit("entries", limits.max_entries as u64, pos));
            }
            let id = EntryId(entries.len() as u32);
            let checksum = if format == CpioFormat::Crc {
                let actual = sum_bytes(input, data_start, file_size)?;
                if actual != check {
                    return Err(FormatError::new(
                        FormatErrorKind::ChecksumMismatch {
                            expected: check as u32,
                            actual: actual as u32,
                        },
                        Some(data_start),
                        Some(id),
                    ));
                }
                Some(check as u32)
            } else {
                None
            };
            let kind = match mode & 0o170000 {
                0o100000 => EntryKind::File,
                0o040000 => EntryKind::Directory,
                0o120000 => EntryKind::Symlink,
                _ => EntryKind::Special,
            };
            let data_range = ByteRange::new(data_start, file_size)
                .ok_or_else(|| invalid("CPIO data range overflows", pos, Some(id)))?;
            entries.push(CpioEntry {
                id,
                raw_name,
                data_range,
                size: file_size,
                mode: u32::try_from(mode).unwrap_or(0),
                kind,
                checksum,
            });
            pos = align4(data_end)?;
        }
        Ok(Self { format, entries })
    }
}

fn parse_binary(
    input: &dyn ArchiveInput,
    limits: &CpioLimits,
    little_endian: bool,
) -> Result<CpioArchive, FormatError> {
    let file_len = input.len();
    let mut pos = 0u64;
    let mut metadata_used = 0u64;
    let mut entries = Vec::new();
    let word = |bytes: &[u8], offset: usize| -> u16 {
        let pair = [bytes[offset], bytes[offset + 1]];
        if little_endian {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    };
    loop {
        if file_len - pos < 26 {
            return Err(invalid("truncated binary CPIO header", pos, None));
        }
        let mut header = [0u8; 26];
        read_exact(input, pos, &mut header)?;
        let magic = word(&header, 0);
        if magic != 0o70707 {
            return Err(invalid("binary CPIO member magic mismatch", pos, None));
        }
        let mode = u64::from(word(&header, 6));
        let name_size = u64::from(word(&header, 20));
        let file_size = (u64::from(word(&header, 22)) << 16) | u64::from(word(&header, 24));
        if name_size == 0 || name_size > (limits.max_name_bytes + 1) as u64 {
            if name_size > (limits.max_name_bytes + 1) as u64 {
                return Err(limit("name", limits.max_name_bytes as u64, pos));
            }
            return Err(invalid("binary CPIO name size is zero", pos, None));
        }
        let name_start = pos + 26;
        let name_end = name_start
            .checked_add(name_size)
            .ok_or_else(|| invalid("binary CPIO name size overflows", pos, None))?;
        if name_end > file_len {
            return Err(invalid("binary CPIO name extends past input", pos, None));
        }
        let name_len = usize::try_from(name_size)
            .map_err(|_| invalid("binary CPIO name is too large", pos, None))?;
        let mut name_bytes = vec![0u8; name_len];
        read_exact(input, name_start, &mut name_bytes)?;
        if name_bytes.last() != Some(&0) {
            return Err(invalid(
                "binary CPIO name is not NUL terminated",
                name_start,
                None,
            ));
        }
        let raw_name = name_bytes[..name_len - 1].to_vec();
        if raw_name.is_empty() {
            return Err(invalid("binary CPIO member name is empty", pos, None));
        }
        let data_start = name_end + (name_end & 1);
        let data_end = data_start
            .checked_add(file_size)
            .ok_or_else(|| invalid("binary CPIO data size overflows", pos, None))?;
        if data_end > file_len {
            return Err(invalid("binary CPIO data extends past input", pos, None));
        }
        if raw_name == TRAILER {
            if file_size != 0 {
                return Err(invalid("binary CPIO trailer has data", pos, None));
            }
            break;
        }
        metadata_used = metadata_used
            .checked_add(26 + name_size)
            .ok_or_else(|| limit("metadata", limits.max_metadata_bytes, pos))?;
        if metadata_used > limits.max_metadata_bytes {
            return Err(limit("metadata", limits.max_metadata_bytes, pos));
        }
        if entries.len() >= limits.max_entries {
            return Err(limit("entries", limits.max_entries as u64, pos));
        }
        let id = EntryId(entries.len() as u32);
        let kind = match mode & 0o170000 {
            0o100000 => EntryKind::File,
            0o040000 => EntryKind::Directory,
            0o120000 => EntryKind::Symlink,
            _ => EntryKind::Special,
        };
        let data_range = ByteRange::new(data_start, file_size)
            .ok_or_else(|| invalid("binary CPIO data range overflows", pos, Some(id)))?;
        entries.push(CpioEntry {
            id,
            raw_name,
            data_range,
            size: file_size,
            mode: u32::try_from(mode).unwrap_or(0),
            kind,
            checksum: None,
        });
        pos = data_end + (data_end & 1);
    }
    Ok(CpioArchive {
        format: CpioFormat::Binary,
        entries,
    })
}

fn parse_odc(input: &dyn ArchiveInput, limits: &CpioLimits) -> Result<CpioArchive, FormatError> {
    let file_len = input.len();
    let mut pos = 0u64;
    let mut metadata_used = 0u64;
    let mut entries = Vec::new();
    loop {
        if file_len - pos < 76 {
            return Err(invalid("truncated odc CPIO header", pos, None));
        }
        let mut header = [0u8; 76];
        read_exact(input, pos, &mut header)?;
        if &header[..6] != b"070707" {
            return Err(invalid("odc CPIO member magic mismatch", pos, None));
        }
        let mode = parse_octal(&header[18..24], pos, "mode")?;
        let file_size = parse_octal(&header[65..76], pos, "file size")?;
        let name_size = parse_octal(&header[59..65], pos, "name size")?;
        if name_size == 0 || name_size > (limits.max_name_bytes + 1) as u64 {
            if name_size > (limits.max_name_bytes + 1) as u64 {
                return Err(limit("name", limits.max_name_bytes as u64, pos));
            }
            return Err(invalid("odc CPIO name size is zero", pos, None));
        }
        let name_start = pos + 76;
        let name_end = name_start
            .checked_add(name_size)
            .ok_or_else(|| invalid("odc CPIO name size overflows", pos, None))?;
        if name_end > file_len {
            return Err(invalid("odc CPIO name extends past input", pos, None));
        }
        let name_len = usize::try_from(name_size)
            .map_err(|_| invalid("odc CPIO name is too large", pos, None))?;
        let mut name_bytes = vec![0u8; name_len];
        read_exact(input, name_start, &mut name_bytes)?;
        if name_bytes.last() != Some(&0) {
            return Err(invalid(
                "odc CPIO name is not NUL terminated",
                name_start,
                None,
            ));
        }
        let raw_name = name_bytes[..name_len - 1].to_vec();
        if raw_name.is_empty() {
            return Err(invalid("odc CPIO member name is empty", pos, None));
        }
        let data_start = name_end;
        let data_end = data_start
            .checked_add(file_size)
            .ok_or_else(|| invalid("odc CPIO data size overflows", pos, None))?;
        if data_end > file_len {
            return Err(invalid("odc CPIO data extends past input", pos, None));
        }
        if raw_name == TRAILER {
            if file_size != 0 {
                return Err(invalid("odc CPIO trailer has data", pos, None));
            }
            break;
        }
        metadata_used = metadata_used
            .checked_add(76 + name_size)
            .ok_or_else(|| limit("metadata", limits.max_metadata_bytes, pos))?;
        if metadata_used > limits.max_metadata_bytes {
            return Err(limit("metadata", limits.max_metadata_bytes, pos));
        }
        if entries.len() >= limits.max_entries {
            return Err(limit("entries", limits.max_entries as u64, pos));
        }
        let id = EntryId(entries.len() as u32);
        let kind = match mode & 0o170000 {
            0o100000 => EntryKind::File,
            0o040000 => EntryKind::Directory,
            0o120000 => EntryKind::Symlink,
            _ => EntryKind::Special,
        };
        let data_range = ByteRange::new(data_start, file_size)
            .ok_or_else(|| invalid("odc CPIO data range overflows", pos, Some(id)))?;
        entries.push(CpioEntry {
            id,
            raw_name,
            data_range,
            size: file_size,
            mode: u32::try_from(mode).unwrap_or(0),
            kind,
            checksum: None,
        });
        pos = data_end;
    }
    Ok(CpioArchive {
        format: CpioFormat::Odc,
        entries,
    })
}

fn parse_octal(bytes: &[u8], offset: u64, _label: &'static str) -> Result<u64, FormatError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid("CPIO octal field is not ASCII", offset, None))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|_| invalid("invalid CPIO octal field", offset, None))
}

fn align4(value: u64) -> Result<u64, FormatError> {
    value
        .checked_add(3)
        .map(|rounded| rounded & !3)
        .ok_or_else(|| invalid("CPIO alignment overflows", value, None))
}

fn parse_hex(bytes: &[u8], offset: u64, _label: &'static str) -> Result<u64, FormatError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid("CPIO hex field is not ASCII", offset, None))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(invalid("CPIO hex field is empty", offset, None));
    }
    u64::from_str_radix(trimmed, 16).map_err(|_| invalid("invalid CPIO hex field", offset, None))
}

fn sum_bytes(
    input: &dyn ArchiveInput,
    mut offset: u64,
    mut remaining: u64,
) -> Result<u64, FormatError> {
    let mut sum = 0u64;
    let mut buffer = [0u8; 8192];
    while remaining > 0 {
        let take = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        read_exact(input, offset, &mut buffer[..take])?;
        for &byte in &buffer[..take] {
            sum = sum.wrapping_add(u64::from(byte));
        }
        offset += take as u64;
        remaining -= take as u64;
    }
    Ok(sum)
}

fn invalid(reason: &'static str, offset: u64, entry: Option<EntryId>) -> FormatError {
    FormatError::new(FormatErrorKind::InvalidHeader(reason), Some(offset), entry)
}

fn limit(resource: &'static str, limit: u64, offset: u64) -> FormatError {
    FormatError::new(
        FormatErrorKind::LimitExceeded { resource, limit },
        Some(offset),
        None,
    )
}

fn read_exact(input: &dyn ArchiveInput, offset: u64, buffer: &mut [u8]) -> Result<(), FormatError> {
    input.read_exact_at(offset, buffer).map_err(|error| {
        FormatError::new(
            FormatErrorKind::Io {
                offset: error.offset,
                message: error.message,
            },
            Some(offset),
            None,
        )
    })
}
