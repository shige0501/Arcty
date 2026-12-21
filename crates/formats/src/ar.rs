//! Unix `ar` archive parser (also used by `.deb` and static libraries `.a`).
//!
//! Supports the SysV/GNU member header layout, GNU `//` long-name table,
//! GNU `/offset` names, BSD `#1/length` names, and the Debian ar container.
//! Symbol tables (`/`, `/SYM64/`) and the string table (`//`) are metadata and
//! are skipped; every other member is exposed as a stored file range.

use crate::error::{FormatError, FormatErrorKind};
use crate::input::ArchiveInput;
use crate::model::EntryId;
use crate::range::ByteRange;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_LEN: usize = 60;

/// Resource limits for [`ArArchive::parse`].
#[derive(Debug, Clone)]
pub struct ArLimits {
    pub max_entries: usize,
    pub max_metadata_bytes: u64,
    pub max_name_bytes: usize,
    pub max_string_table_bytes: usize,
}

impl Default for ArLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_metadata_bytes: 16 * 1024 * 1024,
            max_name_bytes: 4096,
            max_string_table_bytes: 4 * 1024 * 1024,
        }
    }
}

/// One regular ar member with a checked byte range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArEntry {
    pub id: EntryId,
    pub raw_name: Vec<u8>,
    pub data_range: ByteRange,
    pub size: u64,
    pub mtime: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// Parsed ar archive index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArArchive {
    entries: Vec<ArEntry>,
}

impl ArArchive {
    pub fn entries(&self) -> &[ArEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Parse and validate an ar archive from a repeatable input adapter.
    pub fn parse(input: &dyn ArchiveInput, limits: &ArLimits) -> Result<Self, FormatError> {
        let file_len = input.len();
        if file_len < AR_MAGIC.len() as u64 {
            return Err(invalid("ar archive is shorter than its magic", 0, None));
        }
        let mut magic = [0u8; 8];
        read_exact(input, 0, &mut magic)?;
        if &magic != AR_MAGIC {
            return Err(invalid("ar archive magic mismatch", 0, None));
        }
        let mut pos = AR_MAGIC.len() as u64;
        let mut metadata_used = 0u64;
        let mut string_table: Option<Vec<u8>> = None;
        let mut entries = Vec::new();
        while pos < file_len {
            if file_len - pos < AR_HEADER_LEN as u64 {
                return Err(invalid("truncated ar member header", pos, None));
            }
            let mut header = [0u8; AR_HEADER_LEN];
            read_exact(input, pos, &mut header)?;
            if &header[58..60] != b"`\n" {
                return Err(invalid("ar member header terminator mismatch", pos, None));
            }
            let data_start = pos + AR_HEADER_LEN as u64;
            let size = parse_number(&header[48..58], 10, pos, "size")?;
            let data_end = data_start
                .checked_add(size)
                .ok_or_else(|| invalid("ar member size overflows", pos, None))?;
            if data_end > file_len {
                return Err(invalid("ar member data extends past input", pos, None));
            }
            let raw_field = trim_field(&header[0..16]);
            let (raw_name, data_offset, data_size) =
                if let Some(rest) = raw_field.strip_prefix(b"#1/") {
                    let name_len = parse_ascii_number(rest, 10, pos, "BSD name length")?;
                    let name_len = usize::try_from(name_len)
                        .map_err(|_| invalid("BSD name length is not addressable", pos, None))?;
                    if name_len as u64 > size {
                        return Err(invalid("BSD name length exceeds member size", pos, None));
                    }
                    if name_len > limits.max_name_bytes {
                        return Err(limit("name", limits.max_name_bytes as u64, pos));
                    }
                    let mut name = vec![0u8; name_len];
                    read_exact(input, data_start, &mut name)?;
                    while name.last() == Some(&0) {
                        name.pop();
                    }
                    (name, data_start + name_len as u64, size - name_len as u64)
                } else {
                    (raw_field.to_vec(), data_start, size)
                };
            let next_pos = data_end + (size & 1);
            if next_pos > file_len {
                return Err(invalid(
                    "ar member padding extends past input",
                    data_end,
                    None,
                ));
            }
            metadata_used = metadata_used
                .checked_add(AR_HEADER_LEN as u64)
                .ok_or_else(|| limit("metadata", limits.max_metadata_bytes, pos))?;
            if raw_field == b"//" {
                let table_len = usize::try_from(data_size).map_err(|_| {
                    limit("string_table", limits.max_string_table_bytes as u64, pos)
                })?;
                if table_len > limits.max_string_table_bytes {
                    return Err(limit(
                        "string_table",
                        limits.max_string_table_bytes as u64,
                        pos,
                    ));
                }
                let mut table = vec![0u8; table_len];
                read_exact(input, data_offset, &mut table)?;
                string_table = Some(table);
                pos = next_pos;
                continue;
            }
            if raw_field == b"/" || raw_field == b"/SYM64/" {
                pos = next_pos;
                continue;
            }
            let name = if let Some(offset) = raw_field.strip_prefix(b"/") {
                if !offset.is_empty() && offset.iter().all(|byte| byte.is_ascii_digit()) {
                    let offset = parse_ascii_number(offset, 10, pos, "string table offset")?;
                    let offset = usize::try_from(offset).map_err(|_| {
                        invalid("ar string table offset is not addressable", pos, None)
                    })?;
                    let table = string_table.as_deref().ok_or_else(|| {
                        invalid("ar long name used before string table", pos, None)
                    })?;
                    let tail = table.get(offset..).ok_or_else(|| {
                        invalid("ar string table offset is out of range", pos, None)
                    })?;
                    let end = tail
                        .iter()
                        .position(|&byte| byte == b'/' || byte == b'\n' || byte == 0)
                        .unwrap_or(tail.len());
                    tail[..end].to_vec()
                } else {
                    strip_trailing_slash(raw_field).to_vec()
                }
            } else {
                strip_trailing_slash(&raw_name).to_vec()
            };
            if name.is_empty() {
                return Err(invalid("ar member name is empty", pos, None));
            }
            // BSD/macOS static libraries store their ranlib index as an
            // ordinary `#1/` member named `__.SYMDEF` (or `__.SYMDEF SORTED`).
            if name.starts_with(b"__.SYMDEF") {
                pos = next_pos;
                continue;
            }
            if name.len() > limits.max_name_bytes {
                return Err(limit("name", limits.max_name_bytes as u64, pos));
            }
            if entries.len() >= limits.max_entries {
                return Err(limit("entries", limits.max_entries as u64, pos));
            }
            metadata_used = metadata_used
                .checked_add(name.len() as u64)
                .ok_or_else(|| limit("metadata", limits.max_metadata_bytes, pos))?;
            if metadata_used > limits.max_metadata_bytes {
                return Err(limit("metadata", limits.max_metadata_bytes, pos));
            }
            let mtime = parse_number(&header[16..28], 10, pos, "mtime")?;
            let uid = parse_number(&header[28..34], 10, pos, "uid")?;
            let gid = parse_number(&header[34..40], 10, pos, "gid")?;
            let mode = parse_number(&header[40..48], 8, pos, "mode")?;
            let id = EntryId(entries.len() as u32);
            let data_range = ByteRange::new(data_offset, data_size)
                .ok_or_else(|| invalid("ar member range overflows", pos, Some(id)))?;
            entries.push(ArEntry {
                id,
                raw_name: name,
                data_range,
                size: data_size,
                mtime,
                uid: u32::try_from(uid).unwrap_or(u32::MAX),
                gid: u32::try_from(gid).unwrap_or(u32::MAX),
                mode: u32::try_from(mode).unwrap_or(u32::MAX),
            });
            pos = next_pos;
        }
        Ok(Self { entries })
    }
}

fn trim_field(field: &[u8]) -> &[u8] {
    let mut end = field.len();
    while end > 0 && matches!(field[end - 1], b' ' | 0) {
        end -= 1;
    }
    &field[..end]
}

fn strip_trailing_slash(name: &[u8]) -> &[u8] {
    let mut end = name.len();
    while end > 0 && name[end - 1] == b'/' {
        end -= 1;
    }
    &name[..end]
}

fn parse_ascii_number(
    bytes: &[u8],
    radix: u32,
    offset: u64,
    _label: &'static str,
) -> Result<u64, FormatError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid("non-ASCII ar numeric field", offset, None))?;
    let trimmed = text.trim_matches(|ch: char| ch == ' ' || ch == '\0' || ch == '\n' || ch == '\r');
    if trimmed.is_empty() {
        return Err(invalid("empty ar numeric field", offset, None));
    }
    u64::from_str_radix(trimmed, radix)
        .map_err(|_| invalid("invalid ar numeric field", offset, None))
}

fn parse_number(
    field: &[u8],
    radix: u32,
    offset: u64,
    _label: &'static str,
) -> Result<u64, FormatError> {
    parse_ascii_number(trim_field(field), radix, offset, _label)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::BytesInput;

    fn member(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = vec![b' '; AR_HEADER_LEN];
        let name_bytes = format!("{name}/").into_bytes();
        out[..name_bytes.len()].copy_from_slice(&name_bytes);
        out[16..28].copy_from_slice(format!("{:<12}", 1).as_bytes());
        out[28..34].copy_from_slice(format!("{:<6}", 0).as_bytes());
        out[34..40].copy_from_slice(format!("{:<6}", 0).as_bytes());
        out[40..48].copy_from_slice(format!("{:<8o}", 0o100_644).as_bytes());
        out[48..58].copy_from_slice(format!("{:<10}", data.len()).as_bytes());
        out[58..60].copy_from_slice(b"`\n");
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    #[test]
    fn parses_members_and_skips_padding() {
        let mut bytes = AR_MAGIC.to_vec();
        bytes.extend_from_slice(&member("hello.txt", b"hello"));
        bytes.extend_from_slice(&member("odd", b"x"));
        let archive = ArArchive::parse(&BytesInput::new(bytes), &ArLimits::default()).unwrap();
        assert_eq!(archive.len(), 2);
        assert_eq!(archive.entries()[0].raw_name, b"hello.txt");
        assert_eq!(archive.entries()[0].data_range.len(), 5);
        assert_eq!(archive.entries()[1].raw_name, b"odd");
        assert_eq!(archive.entries()[1].data_range.len(), 1);
    }
}
