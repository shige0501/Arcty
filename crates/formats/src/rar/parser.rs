//! Parsing and decoding helpers for the parent format module.

use super::*;

pub(super) struct RawHeader {
    pub(super) body_offset: u64,
    pub(super) body: Vec<u8>,
}

pub(super) fn locate_rar5_start(input: &dyn ArchiveInput, file_len: u64) -> Result<u64, RarError> {
    if file_len < RAR4_SIGNATURE.len() as u64 {
        return Err(RarError::NotRar);
    }
    let prefix_len = file_len.min(RAR5_SIGNATURE.len() as u64) as usize;
    let mut prefix = [0u8; 8];
    read_exact(input, 0, &mut prefix[..prefix_len])?;
    if prefix[..prefix_len].starts_with(&RAR5_SIGNATURE) {
        return Ok(0);
    }
    if prefix[..prefix_len].starts_with(&RAR4_SIGNATURE) {
        return Err(RarError::Unsupported(RarUnsupported::Rar4));
    }

    // Search a bounded window for an SFX prefix. A RAR5 signature may start
    // at any offset up to and including RAR_SFX_MAX_PREFIX.
    let scan_len = file_len.min(RAR_SFX_MAX_PREFIX + RAR5_SIGNATURE.len() as u64);
    let scan_len = usize::try_from(scan_len).map_err(|_| RarError::LimitExceeded {
        resource: "sfx-scan",
        limit: RAR_SFX_MAX_PREFIX + RAR5_SIGNATURE.len() as u64,
        offset: 0,
    })?;
    let mut window = vec![0u8; scan_len];
    read_exact(input, 0, &mut window)?;
    let max_start = window.len().saturating_sub(RAR4_SIGNATURE.len());
    for start in 1..=max_start {
        if start as u64 > RAR_SFX_MAX_PREFIX {
            break;
        }
        if window[start..].starts_with(&RAR5_SIGNATURE) {
            return Err(RarError::Unsupported(RarUnsupported::SfxPrefix {
                offset: start as u64,
                generation: RarGeneration::Rar5,
            }));
        }
        if window[start..].starts_with(&RAR4_SIGNATURE) {
            return Err(RarError::Unsupported(RarUnsupported::SfxPrefix {
                offset: start as u64,
                generation: RarGeneration::Rar4,
            }));
        }
    }
    Err(RarError::NotRar)
}

pub(super) fn read_raw_header(
    input: &dyn ArchiveInput,
    file_len: u64,
    offset: u64,
    limits: &RarLimits,
    metadata_used: &mut u64,
) -> Result<RawHeader, RarError> {
    let crc_end = offset
        .checked_add(HEADER_CRC_SIZE)
        .ok_or_else(|| invalid(offset, None, "header offset overflows"))?;
    if crc_end > file_len {
        return Err(RarError::UnexpectedEof {
            offset,
            needed: HEADER_CRC_SIZE,
        });
    }
    let mut crc_bytes = [0u8; 4];
    read_exact(input, offset, &mut crc_bytes)?;
    let stored_crc = u32::from_le_bytes(crc_bytes);

    let mut size_vint = [0u8; MAX_HEADER_SIZE_VINT_BYTES];
    let mut size_len = 0usize;
    let mut header_size = 0u64;
    loop {
        if size_len == MAX_HEADER_SIZE_VINT_BYTES {
            return Err(invalid(
                offset,
                None,
                "header size field is longer than 3 bytes",
            ));
        }
        let byte_offset = offset
            .checked_add(HEADER_CRC_SIZE + size_len as u64)
            .ok_or_else(|| invalid(offset, None, "header offset overflows"))?;
        if byte_offset >= file_len {
            return Err(RarError::UnexpectedEof {
                offset: byte_offset,
                needed: 1,
            });
        }
        let mut one = [0u8; 1];
        read_exact(input, byte_offset, &mut one)?;
        let byte = one[0];
        size_vint[size_len] = byte;
        header_size |= u64::from(byte & 0x7f) << (7 * size_len);
        size_len += 1;
        if byte & 0x80 == 0 {
            break;
        }
    }
    if header_size < 2 {
        return Err(invalid(offset, None, "header size is too small"));
    }
    let header_limit = limits.max_header_bytes as u64;
    if header_size > header_limit {
        return Err(RarError::LimitExceeded {
            resource: "header",
            limit: header_limit,
            offset,
        });
    }
    let body_offset = offset
        .checked_add(HEADER_CRC_SIZE + size_len as u64)
        .ok_or_else(|| invalid(offset, None, "header offset overflows"))?;
    let body_end = body_offset
        .checked_add(header_size)
        .ok_or_else(|| invalid(offset, None, "header range overflows"))?;
    if body_end > file_len {
        return Err(RarError::UnexpectedEof {
            offset: body_offset,
            needed: header_size,
        });
    }
    let accounted = HEADER_CRC_SIZE
        .checked_add(size_len as u64)
        .and_then(|value| value.checked_add(header_size))
        .ok_or(RarError::LimitExceeded {
            resource: "metadata",
            limit: limits.max_metadata_bytes,
            offset,
        })?;
    let new_metadata_used =
        metadata_used
            .checked_add(accounted)
            .ok_or(RarError::LimitExceeded {
                resource: "metadata",
                limit: limits.max_metadata_bytes,
                offset,
            })?;
    if new_metadata_used > limits.max_metadata_bytes {
        return Err(RarError::LimitExceeded {
            resource: "metadata",
            limit: limits.max_metadata_bytes,
            offset,
        });
    }
    *metadata_used = new_metadata_used;
    let body_len = usize::try_from(header_size)
        .map_err(|_| invalid(offset, None, "header size does not fit memory"))?;
    let mut body = vec![0u8; body_len];
    read_exact(input, body_offset, &mut body)?;
    let mut state = Crc32::new();
    state.update(&size_vint[..size_len]);
    state.update(&body);
    let actual_crc = state.finalize();
    if actual_crc != stored_crc {
        return Err(RarError::HeaderCrcMismatch {
            offset,
            expected: stored_crc,
            actual: actual_crc,
        });
    }
    Ok(RawHeader { body_offset, body })
}

pub(super) struct FileHeaderContext {
    pub(super) header_offset: u64,
    pub(super) header_flags: u64,
    pub(super) fields_end: usize,
    pub(super) extra_start: Option<usize>,
    pub(super) extra_base_offset: Option<u64>,
    pub(super) data_range: Option<ByteRange>,
    pub(super) is_service: bool,
    pub(super) id: RarEntryId,
}

pub(super) fn parse_file_or_service(
    reader: &mut HeaderReader<'_>,
    context: FileHeaderContext,
    body: &[u8],
    limits: &RarLimits,
) -> Result<RarEntry, RarError> {
    let entry = reader.entry;
    let file_flags = reader.read_vint()?;
    if file_flags & !KNOWN_FILE_FLAGS != 0 {
        return Err(RarError::Unsupported(RarUnsupported::UnknownFileFlags(
            file_flags,
        )));
    }
    if context.is_service && file_flags & FHFL_DIRECTORY != 0 {
        return Err(invalid(
            context.header_offset,
            entry,
            "service header has the directory file flag",
        ));
    }
    let unpacked_size = reader.read_vint()?;
    let attributes = reader.read_vint()?;
    let mtime_unix = if file_flags & FHFL_MTIME != 0 {
        Some(reader.read_u32()?)
    } else {
        None
    };
    let crc32 = if file_flags & FHFL_CRC32 != 0 {
        Some(reader.read_u32()?)
    } else {
        None
    };
    let compression = RarCompressionInfo::from_raw(reader.read_vint()?);
    if context.is_service && compression.solid {
        return Err(invalid(
            context.header_offset,
            entry,
            "service header has the solid compression flag",
        ));
    }
    let host_os = RarHostOs::from_raw(reader.read_vint()?);
    let name_len_raw = reader.read_vint()?;
    if name_len_raw > limits.max_name_bytes as u64 {
        return Err(RarError::LimitExceeded {
            resource: "name",
            limit: limits.max_name_bytes as u64,
            offset: reader.offset(),
        });
    }
    let name_len = usize::try_from(name_len_raw)
        .map_err(|_| invalid(context.header_offset, entry, "entry name length overflows"))?;
    let raw_name = reader.read_bytes(name_len)?.to_vec();
    if raw_name.is_empty() {
        return Err(invalid(context.header_offset, entry, "entry name is empty"));
    }
    if raw_name.contains(&0) {
        return Err(invalid(
            context.header_offset,
            entry,
            "entry name contains a NUL byte",
        ));
    }
    let name = std::str::from_utf8(&raw_name)
        .map_err(|_| {
            invalid(
                context.header_offset,
                entry,
                "entry name is not valid UTF-8",
            )
        })?
        .to_owned();
    reader.expect_fields_end(
        context.fields_end,
        context.header_offset,
        "file header fields do not match the declared header and extra sizes",
    )?;

    let mut parsed_extra = ParsedFileExtra::default();
    if let (Some(start), Some(base)) = (context.extra_start, context.extra_base_offset) {
        parse_file_extra(
            &body[start..],
            base,
            context.id,
            context.is_service,
            &mut parsed_extra,
        )?;
    }

    let kind = if context.is_service {
        RarEntryKind::Service
    } else if let Some(redirection) = &parsed_extra.redirection {
        redirection.kind.entry_kind()
    } else if file_flags & FHFL_DIRECTORY != 0 {
        RarEntryKind::Directory
    } else {
        RarEntryKind::File
    };
    let size = if file_flags & FHFL_UNPUNKNOWN != 0 {
        None
    } else {
        Some(unpacked_size)
    };
    Ok(RarEntry {
        id: context.id,
        kind,
        raw_name,
        name,
        method: compression.method,
        compression,
        flags: file_flags,
        header_flags: context.header_flags,
        header_offset: context.header_offset,
        data_range: context.data_range,
        data_size: context.data_range.map_or(0, |range| range.len()),
        size,
        crc32,
        attributes,
        host_os,
        mtime_unix,
        encrypted: parsed_extra.encryption.is_some(),
        encryption: parsed_extra.encryption,
        blake2sp: parsed_extra.blake2sp,
        file_version: parsed_extra.file_version,
        redirection: parsed_extra.redirection,
    })
}

#[derive(Default)]
pub(super) struct ParsedFileExtra {
    encryption: Option<RarEncryption>,
    blake2sp: Option<[u8; 32]>,
    file_version: Option<u64>,
    redirection: Option<RarRedirection>,
    hash_seen: bool,
}

pub(super) fn parse_file_extra(
    bytes: &[u8],
    base_offset: u64,
    id: RarEntryId,
    is_service: bool,
    parsed: &mut ParsedFileExtra,
) -> Result<(), RarError> {
    let entry = Some(id);
    let mut reader = HeaderReader::new(bytes, base_offset, entry);
    while !reader.is_empty() {
        let record_offset = reader.offset();
        let record_size = reader.read_vint()?;
        if record_size == 0 {
            return Err(invalid(record_offset, entry, "extra record size is zero"));
        }
        let record_len = usize::try_from(record_size)
            .map_err(|_| invalid(record_offset, entry, "extra record size overflows"))?;
        if record_len > reader.remaining() {
            return Err(invalid(
                record_offset,
                entry,
                "extra record exceeds the extra area",
            ));
        }
        let record_data_offset = reader.offset();
        let record = reader.read_bytes(record_len)?;
        let mut record_reader = HeaderReader::new(record, record_data_offset, entry);
        let record_type = record_reader.read_vint()?;
        match record_type {
            EXTRA_FILE_ENCRYPTION => {
                if parsed.encryption.is_some() {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "duplicate file encryption record",
                    ));
                }
                let version = record_reader.read_vint()?;
                let flags = record_reader.read_vint()?;
                if flags & !0x0003 != 0 {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "unknown file encryption flags",
                    ));
                }
                let kdf_count = record_reader.read_u8()?;
                let salt = record_reader.read_array::<16>()?;
                let iv = record_reader.read_array::<16>()?;
                if flags & 0x0001 != 0 {
                    let _check = record_reader.read_array::<12>()?;
                }
                record_reader.expect_record_end(record_offset)?;
                parsed.encryption = Some(RarEncryption {
                    version,
                    flags,
                    kdf_count,
                    salt,
                    iv,
                });
            }
            EXTRA_FILE_HASH => {
                if parsed.hash_seen {
                    return Err(invalid(record_offset, entry, "duplicate file hash record"));
                }
                parsed.hash_seen = true;
                let hash_type = record_reader.read_vint()?;
                if hash_type == 0 {
                    let hash = record_reader.read_array::<32>()?;
                    record_reader.expect_record_end(record_offset)?;
                    parsed.blake2sp = Some(hash);
                }
                // Unknown hash types are skipped after the bounds check.
            }
            EXTRA_FILE_TIME => {
                let flags = record_reader.read_vint()?;
                if flags & !0x001f != 0 {
                    return Err(invalid(record_offset, entry, "unknown file time flags"));
                }
                let unix_format = flags & 0x0001 != 0;
                let nanosecond_precision = flags & 0x0010 != 0;
                for present in [0x0002u64, 0x0004, 0x0008] {
                    if flags & present != 0 {
                        if unix_format {
                            let _seconds = record_reader.read_u32()?;
                        } else {
                            let _filetime = record_reader.read_array::<8>()?;
                        }
                    }
                }
                if unix_format && nanosecond_precision {
                    for present in [0x0002u64, 0x0004, 0x0008] {
                        if flags & present != 0 {
                            let nanoseconds = record_reader.read_u32()?;
                            if nanoseconds >= 1_000_000_000 {
                                return Err(invalid(
                                    record_offset,
                                    entry,
                                    "file time nanoseconds are out of range",
                                ));
                            }
                        }
                    }
                }
                record_reader.expect_record_end(record_offset)?;
            }
            EXTRA_FILE_VERSION => {
                if parsed.file_version.is_some() {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "duplicate file version record",
                    ));
                }
                let flags = record_reader.read_vint()?;
                if flags != 0 {
                    return Err(invalid(record_offset, entry, "unknown file version flags"));
                }
                let version = record_reader.read_vint()?;
                record_reader.expect_record_end(record_offset)?;
                parsed.file_version = Some(version);
            }
            EXTRA_REDIRECTION => {
                if parsed.redirection.is_some() {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "duplicate file system redirection record",
                    ));
                }
                let redirection_type = record_reader.read_vint()?;
                let flags = record_reader.read_vint()?;
                if flags & !0x0001 != 0 {
                    return Err(invalid(
                        record_offset,
                        entry,
                        "unknown file system redirection flags",
                    ));
                }
                let target_len_raw = record_reader.read_vint()?;
                let target_len = usize::try_from(target_len_raw)
                    .map_err(|_| invalid(record_offset, entry, "link target length overflows"))?;
                let target_bytes = record_reader.read_bytes(target_len)?;
                record_reader.expect_record_end(record_offset)?;
                let target = std::str::from_utf8(target_bytes)
                    .map_err(|_| {
                        invalid(
                            record_offset,
                            entry,
                            "file system redirection target is not valid UTF-8",
                        )
                    })?
                    .to_owned();
                parsed.redirection = Some(RarRedirection {
                    kind: RarRedirectionType::from_raw(redirection_type),
                    flags,
                    target_is_directory: flags & 0x0001 != 0,
                    target,
                });
            }
            EXTRA_UNIX_OWNER => {
                let flags = record_reader.read_vint()?;
                if flags & !0x000f != 0 {
                    return Err(invalid(record_offset, entry, "unknown Unix owner flags"));
                }
                if flags & 0x0001 != 0 {
                    let length = read_vint_length(&mut record_reader, record_offset, "user name")?;
                    let _user = record_reader.read_bytes(length)?;
                }
                if flags & 0x0002 != 0 {
                    let length = read_vint_length(&mut record_reader, record_offset, "group name")?;
                    let _group = record_reader.read_bytes(length)?;
                }
                if flags & 0x0004 != 0 {
                    let _uid = record_reader.read_vint()?;
                }
                if flags & 0x0008 != 0 {
                    let _gid = record_reader.read_vint()?;
                }
                record_reader.expect_record_end(record_offset)?;
            }
            EXTRA_SERVICE_DATA if !is_service => {
                return Err(invalid(
                    record_offset,
                    entry,
                    "service data record is only valid in a service header",
                ));
            }
            EXTRA_SERVICE_DATA => {
                // Opaque service-specific bytes, already bounded by the record.
            }
            _ => {
                // Unknown extra record types are skipped without interrupting
                // parsing; their bounds were validated above.
            }
        }
    }
    Ok(())
}

pub(super) fn validate_generic_extra(
    bytes: &[u8],
    base_offset: u64,
    entry: Option<RarEntryId>,
) -> Result<(), RarError> {
    let mut reader = HeaderReader::new(bytes, base_offset, entry);
    while !reader.is_empty() {
        let record_offset = reader.offset();
        let record_size = reader.read_vint()?;
        if record_size == 0 {
            return Err(invalid(record_offset, entry, "extra record size is zero"));
        }
        let record_len = usize::try_from(record_size)
            .map_err(|_| invalid(record_offset, entry, "extra record size overflows"))?;
        if record_len > reader.remaining() {
            return Err(invalid(
                record_offset,
                entry,
                "extra record exceeds the extra area",
            ));
        }
        let record_data_offset = reader.offset();
        let record = reader.read_bytes(record_len)?;
        let mut record_reader = HeaderReader::new(record, record_data_offset, entry);
        let _record_type = record_reader.read_vint()?;
    }
    Ok(())
}

pub(super) fn read_vint_length(
    reader: &mut HeaderReader<'_>,
    record_offset: u64,
    what: &'static str,
) -> Result<usize, RarError> {
    let raw = reader.read_vint()?;
    usize::try_from(raw).map_err(|_| {
        invalid(
            record_offset,
            reader.entry,
            match what {
                "user name" => "Unix user name length overflows",
                "group name" => "Unix group name length overflows",
                _ => "length overflows",
            },
        )
    })
}

pub(super) fn tentative_entry_id(index: usize, header_offset: u64) -> Result<RarEntryId, RarError> {
    u32::try_from(index)
        .map(RarEntryId)
        .map_err(|_| RarError::LimitExceeded {
            resource: "entries",
            limit: u64::from(u32::MAX),
            offset: header_offset,
        })
}

pub(super) fn invalid(offset: u64, entry: Option<RarEntryId>, reason: &'static str) -> RarError {
    RarError::InvalidHeader {
        offset,
        entry,
        reason,
    }
}

pub(super) fn read_exact(
    input: &dyn ArchiveInput,
    offset: u64,
    buffer: &mut [u8],
) -> Result<(), RarError> {
    input
        .read_exact_at(offset, buffer)
        .map_err(|error| RarError::Input {
            offset: error.offset,
            message: error.message,
        })
}

pub(super) fn decode_vint(bytes: &[u8], position: &mut usize) -> Result<u64, RarVintIssue> {
    let mut value = 0u64;
    for index in 0..MAX_VINT_BYTES {
        let Some(&byte) = bytes.get(*position) else {
            return Err(RarVintIssue::Truncated);
        };
        *position += 1;
        if index == MAX_VINT_BYTES - 1 {
            if byte & 0x80 != 0 {
                return Err(RarVintIssue::TooLong);
            }
            if byte > 1 {
                return Err(RarVintIssue::Overflow);
            }
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(RarVintIssue::TooLong)
}

pub(super) struct HeaderReader<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) pos: usize,
    pub(super) base: u64,
    pub(super) entry: Option<RarEntryId>,
}

impl<'a> HeaderReader<'a> {
    pub(super) const fn new(bytes: &'a [u8], base: u64, entry: Option<RarEntryId>) -> Self {
        Self {
            bytes,
            pos: 0,
            base,
            entry,
        }
    }

    pub(super) fn offset(&self) -> u64 {
        self.base.saturating_add(self.pos as u64)
    }

    pub(super) const fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    pub(super) fn read_vint(&mut self) -> Result<u64, RarError> {
        let offset = self.offset();
        match decode_vint(self.bytes, &mut self.pos) {
            Ok(value) => Ok(value),
            Err(reason) => Err(RarError::MalformedVint {
                offset,
                entry: self.entry,
                reason,
            }),
        }
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, RarError> {
        let byte = *self.bytes.get(self.pos).ok_or_else(|| self.truncated())?;
        self.pos += 1;
        Ok(byte)
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, RarError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    pub(super) fn read_array<const N: usize>(&mut self) -> Result<[u8; N], RarError> {
        let slice = self.read_bytes(N)?;
        let mut array = [0u8; N];
        array.copy_from_slice(slice);
        Ok(array)
    }

    pub(super) fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], RarError> {
        let end = self
            .pos
            .checked_add(length)
            .ok_or_else(|| self.truncated())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| self.truncated())?;
        self.pos = end;
        Ok(slice)
    }

    pub(super) fn truncated(&self) -> RarError {
        invalid(
            self.offset(),
            self.entry,
            "header field or extra record is truncated",
        )
    }

    pub(super) fn expect_fields_end(
        &self,
        fields_end: usize,
        header_offset: u64,
        reason: &'static str,
    ) -> Result<(), RarError> {
        if self.pos == fields_end {
            Ok(())
        } else {
            Err(invalid(header_offset, self.entry, reason))
        }
    }

    pub(super) fn expect_record_end(&self, record_offset: u64) -> Result<(), RarError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(invalid(
                record_offset,
                self.entry,
                "extra record length does not match its fields",
            ))
        }
    }
}
