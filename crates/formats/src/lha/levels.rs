//! Header-level 0/1 and level-2 parsers.

use super::parser::*;
use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_level0_or_1(
    input: &dyn ArchiveInput,
    fixed: &[u8; COMMON_FIXED_READ],
    level: u8,
    cursor: u64,
    file_len: u64,
    id: EntryId,
    limits: &LhaLimits,
    metadata_used: u64,
) -> Result<(LhaEntry, usize), LhaError> {
    let header_size = usize::from(fixed[0]);
    let name_len = usize::from(fixed[21]);
    let min_header_size = match level {
        0 => LEVEL_0_MIN_FIXED + name_len,
        _ => LEVEL_1_MIN_FIXED + name_len,
    };
    if header_size < min_header_size {
        return Err(LhaError::invalid(
            "header size is too small for its level and name length",
            cursor,
            Some(id),
        ));
    }
    let base_total = header_size + 2;
    debug_assert!(base_total <= MAX_HEADER_LEVEL_0_1);
    if base_total > limits.max_header_bytes {
        return Err(LhaError::limit(
            "header",
            limits.max_header_bytes as u64,
            cursor,
            Some(id),
        ));
    }
    if metadata_used
        .checked_add(base_total as u64)
        .is_none_or(|used| used > limits.max_metadata_bytes)
    {
        return Err(LhaError::limit(
            "metadata",
            limits.max_metadata_bytes,
            cursor,
            Some(id),
        ));
    }
    let base_end = cursor
        .checked_add(base_total as u64)
        .ok_or_else(|| LhaError::invalid("header offset overflows", cursor, Some(id)))?;
    if base_end > file_len {
        return Err(LhaError::truncated(
            "header ends past the input",
            cursor,
            Some(id),
        ));
    }
    let mut header = Vec::new();
    header
        .try_reserve_exact(base_total)
        .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
    header.extend_from_slice(fixed);
    header.resize(base_total, 0);
    read_exact(
        input,
        cursor + COMMON_FIXED_READ as u64,
        &mut header[COMMON_FIXED_READ..],
        Some(id),
    )?;

    let stored_sum = header[1];
    let computed_sum = header[2..base_total]
        .iter()
        .fold(0u8, |sum, &byte| sum.wrapping_add(byte));
    if stored_sum != computed_sum {
        return Err(LhaError::new(
            LhaErrorKind::HeaderChecksumMismatch {
                stored: stored_sum,
                computed: computed_sum,
            },
            Some(cursor),
            Some(id),
        ));
    }

    let method_id = method_id(&header);
    let header_compressed_size = read_u32(&header, 7);
    let header_original_size = read_u32(&header, 11);
    let header_timestamp = read_u32(&header, 15);
    let attribute = header[19];
    let file_crc16 = read_u16(&header, 22 + name_len);
    let base_name = strip_trailing_nul(&header[22..22 + name_len], cursor, id)?;
    if base_name.len() > limits.max_name_bytes {
        return Err(LhaError::limit(
            "name",
            limits.max_name_bytes as u64,
            cursor,
            Some(id),
        ));
    }

    let mut os_type = None;
    let mut timestamp = LhaTimestamp::Dos(header_timestamp);
    let mut unix_permissions = None;
    let mut unix_uid = None;
    let mut unix_gid = None;
    let mut extended_headers: Vec<LhaExtraHeader> = Vec::new();
    let mut extra = ExtraState::new();
    let mut compressed_size = u64::from(header_compressed_size);

    if level == 0 {
        // Bytes after the fixed part and CRC are a tool-specific extended
        // area. Unix and OS-9/68k share the layout parsed by Lhasa and LHa.
        let area = &header[24 + name_len..base_total];
        if area.len() >= 12 && area[1] == 0 && (area[0] == b'U' || area[0] == b'K') {
            os_type = Some(area[0]);
            timestamp = LhaTimestamp::Unix(read_u32(area, 2));
            let len = area.len();
            unix_permissions = Some(read_u16(area, len - 6));
            unix_uid = Some(read_u16(area, len - 4));
            unix_gid = Some(read_u16(area, len - 2));
        }
    } else {
        os_type = Some(header[24 + name_len]);
        let mut ext_total: u64 = 0;
        let mut ext_cursor = base_total;
        let mut next_size = read_u16(&header, base_total - 2);
        loop {
            if next_size == 0 {
                if ext_cursor != header.len() {
                    return Err(LhaError::invalid(
                        "extended header chain ends before the header end",
                        cursor,
                        Some(id),
                    ));
                }
                break;
            }
            let block_len = usize::from(next_size);
            if block_len < 3 {
                return Err(LhaError::invalid(
                    "extended header block is shorter than three bytes",
                    cursor,
                    Some(id),
                ));
            }
            if extended_headers.len() >= limits.max_extra_headers {
                return Err(LhaError::limit(
                    "extended headers",
                    limits.max_extra_headers as u64,
                    cursor,
                    Some(id),
                ));
            }
            let block_end = ext_cursor.checked_add(block_len).ok_or_else(|| {
                LhaError::invalid("extended header offset overflows", cursor, Some(id))
            })?;
            if block_end > limits.max_header_bytes {
                return Err(LhaError::limit(
                    "header",
                    limits.max_header_bytes as u64,
                    cursor,
                    Some(id),
                ));
            }
            if metadata_used
                .checked_add(block_end as u64)
                .is_none_or(|used| used > limits.max_metadata_bytes)
            {
                return Err(LhaError::limit(
                    "metadata",
                    limits.max_metadata_bytes,
                    cursor,
                    Some(id),
                ));
            }
            let block_end_abs = cursor
                .checked_add(block_end as u64)
                .ok_or_else(|| LhaError::invalid("header offset overflows", cursor, Some(id)))?;
            if block_end_abs > file_len {
                return Err(LhaError::truncated(
                    "extended header ends past the input",
                    cursor,
                    Some(id),
                ));
            }
            header
                .try_reserve(block_len)
                .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
            let old_len = header.len();
            debug_assert_eq!(old_len, ext_cursor);
            header.resize(block_end, 0);
            read_exact(
                input,
                cursor + old_len as u64,
                &mut header[old_len..block_end],
                Some(id),
            )?;

            // Level-1 block layout: [type][payload...][next size u16].
            let kind = header[ext_cursor];
            let payload_start = ext_cursor + 1;
            let payload_end = block_end - 2;
            let next = read_u16(&header, block_end - 2);
            let data_range = ByteRange::new(
                cursor + payload_start as u64,
                (payload_end - payload_start) as u64,
            )
            .ok_or_else(|| {
                LhaError::invalid("extended header range overflows", cursor, Some(id))
            })?;
            apply_extra_header(
                kind,
                &header[payload_start..payload_end],
                payload_start,
                &mut extra,
                limits,
                cursor,
                Some(id),
            )?;
            extended_headers
                .try_reserve(1)
                .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
            extended_headers.push(LhaExtraHeader { kind, data_range });
            ext_total = ext_total.checked_add(block_len as u64).ok_or_else(|| {
                LhaError::invalid("extended header total overflows", cursor, Some(id))
            })?;
            ext_cursor = block_end;
            next_size = next;
        }
        if compressed_size < ext_total {
            return Err(LhaError::invalid(
                "extended header area exceeds the compressed size field",
                cursor,
                Some(id),
            ));
        }
        compressed_size -= ext_total;
    }

    let header_total = header.len();
    let header_crc16 = validate_common_crc(&header, &extra, cursor, Some(id))?;
    let raw_name = resolve_name(
        level,
        base_name,
        extra.filename,
        extra.dirname,
        limits,
        cursor,
        id,
    )?;
    if let Some(ts) = extra.timestamp {
        timestamp = ts;
    }
    if extra.unix_permissions.is_some() {
        unix_permissions = extra.unix_permissions;
    }
    if extra.unix_uid.is_some() {
        unix_uid = extra.unix_uid;
    }
    if extra.unix_gid.is_some() {
        unix_gid = extra.unix_gid;
    }
    let compressed_size = extra.compressed_size_override.unwrap_or(compressed_size);
    let original_size = extra
        .original_size_override
        .unwrap_or(u64::from(header_original_size));

    let method = LhaMethod::from_id(method_id);
    let kind = classify_entry(method, &raw_name, unix_permissions);
    let header_range = ByteRange::new(cursor, header_total as u64)
        .ok_or_else(|| LhaError::invalid("header range overflows", cursor, Some(id)))?;
    let data_offset = header_range.end();
    let data_range = ByteRange::new(data_offset, compressed_size)
        .ok_or_else(|| LhaError::invalid("compressed data range overflows", cursor, Some(id)))?;
    if data_range.end() > file_len {
        return Err(LhaError::new(
            LhaErrorKind::InvalidDataRange("compressed data range exceeds the input"),
            Some(data_offset),
            Some(id),
        ));
    }
    let entry = LhaEntry {
        id,
        header_level: level,
        method,
        method_id,
        header_range,
        data_range,
        raw_name,
        original_size,
        compressed_size,
        header_compressed_size,
        header_original_size,
        file_crc16,
        header_crc16,
        timestamp,
        header_timestamp,
        attribute,
        os_type,
        unix_permissions,
        unix_uid,
        unix_gid,
        extended_headers,
        kind,
    };
    Ok((entry, header_total))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_level2(
    input: &dyn ArchiveInput,
    fixed: &[u8; COMMON_FIXED_READ],
    cursor: u64,
    file_len: u64,
    id: EntryId,
    limits: &LhaLimits,
    metadata_used: u64,
) -> Result<(LhaEntry, usize), LhaError> {
    let total_header = usize::from(read_u16(fixed, 0));
    if total_header < LEVEL_2_FIXED {
        return Err(LhaError::invalid(
            "level-2 header size is smaller than 26 bytes",
            cursor,
            Some(id),
        ));
    }
    if total_header > limits.max_header_bytes {
        return Err(LhaError::limit(
            "header",
            limits.max_header_bytes as u64,
            cursor,
            Some(id),
        ));
    }
    if metadata_used
        .checked_add(total_header as u64)
        .is_none_or(|used| used > limits.max_metadata_bytes)
    {
        return Err(LhaError::limit(
            "metadata",
            limits.max_metadata_bytes,
            cursor,
            Some(id),
        ));
    }
    let header_end = cursor
        .checked_add(total_header as u64)
        .ok_or_else(|| LhaError::invalid("header offset overflows", cursor, Some(id)))?;
    if header_end > file_len {
        return Err(LhaError::truncated(
            "level-2 header ends past the input",
            cursor,
            Some(id),
        ));
    }
    let mut header = Vec::new();
    header
        .try_reserve_exact(total_header)
        .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
    header.resize(total_header, 0);
    header[..COMMON_FIXED_READ].copy_from_slice(fixed);
    read_exact(
        input,
        cursor + COMMON_FIXED_READ as u64,
        &mut header[COMMON_FIXED_READ..],
        Some(id),
    )?;

    let method_id = method_id(&header);
    let header_compressed_size = read_u32(&header, 7);
    let header_original_size = read_u32(&header, 11);
    let header_timestamp = read_u32(&header, 15);
    let attribute = header[19];
    let file_crc16 = read_u16(&header, 21);
    let os_type = Some(header[23]);

    let mut timestamp = LhaTimestamp::Unix(header_timestamp);
    let mut extended_headers: Vec<LhaExtraHeader> = Vec::new();
    let mut extra = ExtraState::new();

    // Level-2 block layout: [block size u16][type][payload...]. The block
    // size includes the two size bytes and the type byte. A zero size is the
    // chain terminator; only zero padding may follow it inside the header.
    let mut ext_cursor = 24usize;
    loop {
        if ext_cursor + 2 > total_header {
            return Err(LhaError::invalid(
                "level-2 extended header size field is truncated",
                cursor,
                Some(id),
            ));
        }
        let block_len = usize::from(read_u16(&header, ext_cursor));
        if block_len == 0 {
            ext_cursor += 2;
            if header[ext_cursor..].iter().any(|&byte| byte != 0) {
                return Err(LhaError::invalid(
                    "non-zero bytes follow the extended header terminator",
                    cursor,
                    Some(id),
                ));
            }
            break;
        }
        if block_len < 3 {
            return Err(LhaError::invalid(
                "level-2 extended header block is shorter than three bytes",
                cursor,
                Some(id),
            ));
        }
        let block_end = ext_cursor.checked_add(block_len).ok_or_else(|| {
            LhaError::invalid("extended header offset overflows", cursor, Some(id))
        })?;
        if block_end > total_header {
            return Err(LhaError::invalid(
                "extended header block exceeds the declared header size",
                cursor,
                Some(id),
            ));
        }
        if extended_headers.len() >= limits.max_extra_headers {
            return Err(LhaError::limit(
                "extended headers",
                limits.max_extra_headers as u64,
                cursor,
                Some(id),
            ));
        }
        let kind = header[ext_cursor + 2];
        let payload_start = ext_cursor + 3;
        let payload_end = block_end;
        let data_range = ByteRange::new(
            cursor + payload_start as u64,
            (payload_end - payload_start) as u64,
        )
        .ok_or_else(|| LhaError::invalid("extended header range overflows", cursor, Some(id)))?;
        apply_extra_header(
            kind,
            &header[payload_start..payload_end],
            payload_start,
            &mut extra,
            limits,
            cursor,
            Some(id),
        )?;
        extended_headers
            .try_reserve(1)
            .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
        extended_headers.push(LhaExtraHeader { kind, data_range });
        ext_cursor = block_end;
    }

    let header_crc16 = validate_common_crc(&header, &extra, cursor, Some(id))?;
    let raw_name = resolve_name(
        2,
        Vec::new(),
        extra.filename,
        extra.dirname,
        limits,
        cursor,
        id,
    )?;
    if let Some(ts) = extra.timestamp {
        timestamp = ts;
    }
    let unix_permissions = extra.unix_permissions;
    let unix_uid = extra.unix_uid;
    let unix_gid = extra.unix_gid;
    let compressed_size = extra
        .compressed_size_override
        .unwrap_or(u64::from(header_compressed_size));
    let original_size = extra
        .original_size_override
        .unwrap_or(u64::from(header_original_size));

    let method = LhaMethod::from_id(method_id);
    let kind = classify_entry(method, &raw_name, unix_permissions);
    let header_range = ByteRange::new(cursor, total_header as u64)
        .ok_or_else(|| LhaError::invalid("header range overflows", cursor, Some(id)))?;
    let data_offset = header_range.end();
    let data_range = ByteRange::new(data_offset, compressed_size)
        .ok_or_else(|| LhaError::invalid("compressed data range overflows", cursor, Some(id)))?;
    if data_range.end() > file_len {
        return Err(LhaError::new(
            LhaErrorKind::InvalidDataRange("compressed data range exceeds the input"),
            Some(data_offset),
            Some(id),
        ));
    }
    let entry = LhaEntry {
        id,
        header_level: 2,
        method,
        method_id,
        header_range,
        data_range,
        raw_name,
        original_size,
        compressed_size,
        header_compressed_size,
        header_original_size,
        file_crc16,
        header_crc16,
        timestamp,
        header_timestamp,
        attribute,
        os_type,
        unix_permissions,
        unix_uid,
        unix_gid,
        extended_headers,
        kind,
    };
    Ok((entry, total_header))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_level3(
    input: &dyn ArchiveInput,
    fixed: &[u8; COMMON_FIXED_READ],
    cursor: u64,
    file_len: u64,
    id: EntryId,
    limits: &LhaLimits,
    metadata_used: u64,
) -> Result<(LhaEntry, usize), LhaError> {
    if read_u16(fixed, 0) != 4 {
        return Err(LhaError::invalid(
            "level-3 header word size is not four bytes",
            cursor,
            Some(id),
        ));
    }
    let mut prefix = [0u8; LEVEL_3_FIXED];
    prefix[..COMMON_FIXED_READ].copy_from_slice(fixed);
    read_exact(
        input,
        cursor + COMMON_FIXED_READ as u64,
        &mut prefix[COMMON_FIXED_READ..],
        Some(id),
    )?;
    let total_header = read_u32(&prefix, 24) as usize;
    if total_header < LEVEL_3_FIXED {
        return Err(LhaError::invalid(
            "level-3 header size is smaller than 32 bytes",
            cursor,
            Some(id),
        ));
    }
    if total_header > limits.max_header_bytes {
        return Err(LhaError::limit(
            "header",
            limits.max_header_bytes as u64,
            cursor,
            Some(id),
        ));
    }
    if metadata_used
        .checked_add(total_header as u64)
        .is_none_or(|used| used > limits.max_metadata_bytes)
    {
        return Err(LhaError::limit(
            "metadata",
            limits.max_metadata_bytes,
            cursor,
            Some(id),
        ));
    }
    let header_end = cursor
        .checked_add(total_header as u64)
        .ok_or_else(|| LhaError::invalid("header offset overflows", cursor, Some(id)))?;
    if header_end > file_len {
        return Err(LhaError::truncated(
            "level-3 header ends past the input",
            cursor,
            Some(id),
        ));
    }
    let mut header = Vec::new();
    header
        .try_reserve_exact(total_header)
        .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
    header.resize(total_header, 0);
    header[..LEVEL_3_FIXED].copy_from_slice(&prefix);
    if total_header > LEVEL_3_FIXED {
        read_exact(
            input,
            cursor + LEVEL_3_FIXED as u64,
            &mut header[LEVEL_3_FIXED..],
            Some(id),
        )?;
    }

    let method_id = method_id(&header);
    let header_compressed_size = read_u32(&header, 7);
    let header_original_size = read_u32(&header, 11);
    let header_timestamp = read_u32(&header, 15);
    let attribute = header[19];
    let file_crc16 = read_u16(&header, 21);
    let os_type = Some(header[23]);
    let mut timestamp = LhaTimestamp::Unix(header_timestamp);
    let mut extended_headers: Vec<LhaExtraHeader> = Vec::new();
    let mut extra = ExtraState::new();

    let mut next_ext = read_u32(&header, 28) as usize;
    let mut ext_cursor = LEVEL_3_FIXED;
    while next_ext != 0 {
        if next_ext < 5 {
            return Err(LhaError::invalid(
                "level-3 extended header is shorter than five bytes",
                cursor,
                Some(id),
            ));
        }
        let ext_end = ext_cursor.checked_add(next_ext).ok_or_else(|| {
            LhaError::invalid("extended header offset overflows", cursor, Some(id))
        })?;
        if ext_end > total_header {
            return Err(LhaError::invalid(
                "extended header block exceeds the declared header size",
                cursor,
                Some(id),
            ));
        }
        if extended_headers.len() >= limits.max_extra_headers {
            return Err(LhaError::limit(
                "extended headers",
                limits.max_extra_headers as u64,
                cursor,
                Some(id),
            ));
        }
        let kind = header[ext_cursor];
        let payload_start = ext_cursor + 1;
        let payload_end = ext_end - 4;
        let data_range = ByteRange::new(
            cursor + payload_start as u64,
            (payload_end - payload_start) as u64,
        )
        .ok_or_else(|| LhaError::invalid("extended header range overflows", cursor, Some(id)))?;
        apply_extra_header(
            kind,
            &header[payload_start..payload_end],
            payload_start,
            &mut extra,
            limits,
            cursor,
            Some(id),
        )?;
        extended_headers
            .try_reserve(1)
            .map_err(|_| LhaError::allocation(cursor, Some(id)))?;
        extended_headers.push(LhaExtraHeader { kind, data_range });
        next_ext = read_u32(&header, ext_end - 4) as usize;
        ext_cursor = ext_end;
    }

    let header_crc16 = validate_common_crc(&header, &extra, cursor, Some(id))?;
    let raw_name = resolve_name(
        2,
        Vec::new(),
        extra.filename,
        extra.dirname,
        limits,
        cursor,
        id,
    )?;
    if let Some(ts) = extra.timestamp {
        timestamp = ts;
    }
    let unix_permissions = extra.unix_permissions;
    let unix_uid = extra.unix_uid;
    let unix_gid = extra.unix_gid;
    let compressed_size = extra
        .compressed_size_override
        .unwrap_or(u64::from(header_compressed_size));
    let original_size = extra
        .original_size_override
        .unwrap_or(u64::from(header_original_size));
    let method = LhaMethod::from_id(method_id);
    let kind = classify_entry(method, &raw_name, unix_permissions);
    let header_range = ByteRange::new(cursor, total_header as u64)
        .ok_or_else(|| LhaError::invalid("header range overflows", cursor, Some(id)))?;
    let data_offset = header_range.end();
    let data_range = ByteRange::new(data_offset, compressed_size)
        .ok_or_else(|| LhaError::invalid("compressed data range overflows", cursor, Some(id)))?;
    if data_range.end() > file_len {
        return Err(LhaError::new(
            LhaErrorKind::InvalidDataRange("compressed data range exceeds the input"),
            Some(data_offset),
            Some(id),
        ));
    }
    let entry = LhaEntry {
        id,
        header_level: 3,
        method,
        method_id,
        header_range,
        data_range,
        raw_name,
        original_size,
        compressed_size,
        header_compressed_size,
        header_original_size,
        file_crc16,
        header_crc16,
        timestamp,
        header_timestamp,
        attribute,
        os_type,
        unix_permissions,
        unix_uid,
        unix_gid,
        extended_headers,
        kind,
    };
    Ok((entry, total_header))
}
