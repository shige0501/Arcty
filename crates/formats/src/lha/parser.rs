//! Parsing and decoding helpers for the parent format module.

use super::*;

/// State collected from extended headers (and, for level 2, the only source
/// of the name).
pub(super) struct ExtraState {
    pub(super) filename: Option<Vec<u8>>,
    pub(super) dirname: Option<Vec<u8>>,
    pub(super) timestamp: Option<LhaTimestamp>,
    pub(super) unix_permissions: Option<u16>,
    pub(super) unix_uid: Option<u16>,
    pub(super) unix_gid: Option<u16>,
    pub(super) compressed_size_override: Option<u64>,
    pub(super) original_size_override: Option<u64>,
    /// `(offset of CRC field inside the header, stored CRC)`.
    common_crc: Option<(usize, u16)>,
}

impl ExtraState {
    pub(super) fn new() -> Self {
        Self {
            filename: None,
            dirname: None,
            timestamp: None,
            unix_permissions: None,
            unix_uid: None,
            unix_gid: None,
            compressed_size_override: None,
            original_size_override: None,
            common_crc: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_extra_header(
    kind: u8,
    payload: &[u8],
    payload_header_offset: usize,
    state: &mut ExtraState,
    limits: &LhaLimits,
    cursor: u64,
    id: Option<EntryId>,
) -> Result<(), LhaError> {
    let invalid = |reason: &'static str| LhaError::invalid(reason, cursor, id);
    match kind {
        0x00 => {
            if payload.len() < 2 {
                return Err(invalid(
                    "common header CRC payload is shorter than two bytes",
                ));
            }
            if state.common_crc.is_some() {
                return Err(invalid("duplicate common header CRC extended header"));
            }
            state.common_crc = Some((payload_header_offset, read_u16(payload, 0)));
        }
        0x01 => {
            if payload.len() > limits.max_name_bytes {
                return Err(LhaError::limit(
                    "name",
                    limits.max_name_bytes as u64,
                    cursor,
                    id,
                ));
            }
            state.filename = Some(copy_bytes(payload, cursor, id)?);
        }
        0x02 => {
            if payload.len() > limits.max_name_bytes {
                return Err(LhaError::limit(
                    "name",
                    limits.max_name_bytes as u64,
                    cursor,
                    id,
                ));
            }
            state.dirname = Some(copy_bytes(payload, cursor, id)?);
        }
        0x42 => {
            if payload.len() < 16 {
                return Err(invalid(
                    "64-bit size header payload is shorter than 16 bytes",
                ));
            }
            state.compressed_size_override = Some(read_u64(payload, 0));
            state.original_size_override = Some(read_u64(payload, 8));
        }
        0x50 => {
            if payload.len() < 2 {
                return Err(invalid(
                    "Unix permission header payload is shorter than two bytes",
                ));
            }
            state.unix_permissions = Some(read_u16(payload, 0));
        }
        0x51 => {
            if payload.len() < 4 {
                return Err(invalid(
                    "Unix UID/GID header payload is shorter than four bytes",
                ));
            }
            state.unix_gid = Some(read_u16(payload, 0));
            state.unix_uid = Some(read_u16(payload, 2));
        }
        0x54 => {
            if payload.len() < 4 {
                return Err(invalid(
                    "Unix timestamp header payload is shorter than four bytes",
                ));
            }
            state.timestamp = Some(LhaTimestamp::Unix(read_u32(payload, 0)));
        }
        // Comments, names of users/groups, Windows timestamps, DOS
        // attributes and unknown/vendor headers are skipped with bounds; the
        // block itself remains visible in `extended_headers`.
        _ => {}
    }
    Ok(())
}

pub(super) fn validate_common_crc(
    header: &[u8],
    extra: &ExtraState,
    cursor: u64,
    id: Option<EntryId>,
) -> Result<Option<u16>, LhaError> {
    let Some((crc_offset, stored)) = extra.common_crc else {
        return Ok(None);
    };
    let Some(end) = crc_offset.checked_add(2) else {
        return Err(LhaError::invalid("header CRC offset overflows", cursor, id));
    };
    if end > header.len() {
        return Err(LhaError::invalid(
            "common header CRC field lies outside the header",
            cursor,
            id,
        ));
    }
    let mut state = Crc16::new();
    state.update(&header[..crc_offset]);
    state.update(&[0u8, 0u8]);
    state.update(&header[end..]);
    let computed = state.finalize();
    if computed != stored {
        return Err(LhaError::new(
            LhaErrorKind::HeaderCrcMismatch { stored, computed },
            Some(cursor + crc_offset as u64),
            id,
        ));
    }
    Ok(Some(stored))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_name(
    level: u8,
    base_name: Vec<u8>,
    filename: Option<Vec<u8>>,
    dirname: Option<Vec<u8>>,
    limits: &LhaLimits,
    cursor: u64,
    id: EntryId,
) -> Result<Vec<u8>, LhaError> {
    let mut name = if level == 2 {
        filename.unwrap_or_default()
    } else {
        // Level 1 extended filename/path blocks override the base pathname
        // when present; otherwise the base pathname is kept as stored.
        filename.unwrap_or(base_name)
    };
    if let Some(dir) = dirname {
        let needed = dir
            .len()
            .checked_add(1)
            .and_then(|value| value.checked_add(name.len()))
            .ok_or_else(|| {
                LhaError::limit("name", limits.max_name_bytes as u64, cursor, Some(id))
            })?;
        let max_needed = limits.max_name_bytes.checked_add(1).ok_or_else(|| {
            LhaError::limit("name", limits.max_name_bytes as u64, cursor, Some(id))
        })?;
        if needed > max_needed {
            return Err(LhaError::limit(
                "name",
                limits.max_name_bytes as u64,
                cursor,
                Some(id),
            ));
        }
        let mut combined = Vec::new();
        combined
            .try_reserve_exact(needed)
            .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
        combined.extend_from_slice(&dir);
        for byte in &mut combined {
            if *byte == 0xFF {
                *byte = b'/';
            }
        }
        if !combined.is_empty() && !combined.ends_with(b"/") {
            combined.push(b'/');
        }
        combined.extend_from_slice(&name);
        name = combined;
    }
    if name.len() > limits.max_name_bytes {
        return Err(LhaError::limit(
            "name",
            limits.max_name_bytes as u64,
            cursor,
            Some(id),
        ));
    }
    Ok(name)
}

pub(super) fn classify_entry(
    method: LhaMethod,
    raw_name: &[u8],
    unix_permissions: Option<u16>,
) -> EntryKind {
    let file_type = unix_permissions.unwrap_or(0) & 0o170000;
    if method == LhaMethod::Directory {
        return if file_type == 0o120000 {
            EntryKind::Symlink
        } else {
            EntryKind::Directory
        };
    }
    match file_type {
        0o120000 => EntryKind::Symlink,
        0o040000 => EntryKind::Directory,
        0 | 0o100000 => {
            if raw_name.ends_with(b"/") || raw_name.ends_with(b"\\") {
                EntryKind::Directory
            } else {
                EntryKind::File
            }
        }
        _ => EntryKind::Special,
    }
}

pub(super) fn copy_bytes(
    bytes: &[u8],
    cursor: u64,
    id: Option<EntryId>,
) -> Result<Vec<u8>, LhaError> {
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(bytes.len())
        .map_err(|_| LhaError::allocation(cursor, id))?;
    owned.extend_from_slice(bytes);
    Ok(owned)
}

pub(super) fn strip_trailing_nul(
    bytes: &[u8],
    cursor: u64,
    id: EntryId,
) -> Result<Vec<u8>, LhaError> {
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    copy_bytes(bytes, cursor, Some(id))
}

pub(super) fn method_id(header: &[u8]) -> [u8; LHA_METHOD_ID_LEN] {
    let mut id = [0u8; LHA_METHOD_ID_LEN];
    id.copy_from_slice(&header[2..7]);
    id
}

pub(super) fn read_exact(
    input: &dyn ArchiveInput,
    offset: u64,
    buffer: &mut [u8],
    id: Option<EntryId>,
) -> Result<(), LhaError> {
    input.read_exact_at(offset, buffer).map_err(|error| {
        LhaError::new(
            LhaErrorKind::Io {
                offset: error.offset,
                message: error.message,
            },
            Some(offset),
            id,
        )
    })
}

pub(super) fn remaining_is_zero(
    input: &dyn ArchiveInput,
    start: u64,
    file_len: u64,
) -> Result<bool, LhaError> {
    let mut offset = start;
    let mut buffer = [0u8; 4096];
    while offset < file_len {
        let take = usize::try_from((file_len - offset).min(buffer.len() as u64)).map_err(|_| {
            LhaError::new(
                LhaErrorKind::InvalidDataRange("trailing range is not addressable"),
                Some(offset),
                None,
            )
        })?;
        read_exact(input, offset, &mut buffer[..take], None)?;
        if buffer[..take].iter().any(|&byte| byte != 0) {
            return Ok(false);
        }
        offset += take as u64;
    }
    Ok(true)
}

pub(super) fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

pub(super) fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

pub(super) fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}
