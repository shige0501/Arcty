//! ZIP32 single-volume index parser.

use arcty_codecs::crc32::crc32;

use crate::error::{FormatError, FormatErrorKind};
use crate::input::ArchiveInput;
pub use crate::model::{
    ArchiveEntry, ArchiveIndex, CompressionMethod, DescriptorKind, EntryId, EntryKind, IndexLimits,
    NameEncoding, UnicodePathIssue, UnicodePathState,
};
use crate::range::ByteRange;

const EOCD_SIG: u32 = 0x0605_4B50;
const CENTRAL_SIG: u32 = 0x0201_4B50;
const LOCAL_SIG: u32 = 0x0403_4B50;
const DESCRIPTOR_SIG: u32 = 0x0807_4B50;
const EOCD_MIN_SIZE: usize = 22;
const MAX_COMMENT_SIZE: usize = 65_535;
const EOCD_SEARCH_WINDOW: usize = EOCD_MIN_SIZE + MAX_COMMENT_SIZE;
const CENTRAL_FIXED_SIZE: usize = 46;
const LOCAL_FIXED_SIZE: usize = 30;
const ZIP64_EXTRA_ID: u16 = 0x0001;
const ZIP64_EOCD_SIG: u32 = 0x0606_4B50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4B50;
const ZIP64_LOCATOR_SIZE: usize = 20;
const ZIP64_EOCD_MIN_SIZE: usize = 56;
const UNICODE_PATH_EXTRA_ID: u16 = 0x7075;
const ZIP64_SENTINEL_16: u16 = 0xFFFF;
const ZIP64_SENTINEL_32: u32 = 0xFFFF_FFFF;

impl ArchiveIndex {
    /// Parse and validate a ZIP32 archive from a repeatable input adapter.
    pub fn parse_zip(input: &dyn ArchiveInput, limits: &IndexLimits) -> Result<Self, FormatError> {
        let file_len = input.len();
        if file_len < EOCD_MIN_SIZE as u64 {
            return Err(FormatError::invalid(
                "end of central directory not found",
                Some(0),
            ));
        }
        let search_start = file_len.saturating_sub(EOCD_SEARCH_WINDOW as u64);
        let window_len = usize::try_from(file_len - search_start).map_err(|_| {
            FormatError::invalid(
                "end-of-central-directory window is not addressable",
                Some(search_start),
            )
        })?;
        let mut window = vec![0u8; window_len];
        read_exact(input, search_start, &mut window)?;

        let mut candidates = Vec::new();
        for relative in 0..=window_len - EOCD_MIN_SIZE {
            if read_u32(&window, relative) == EOCD_SIG {
                let comment_len = usize::from(read_u16(&window, relative + 20));
                let candidate_end = search_start
                    .checked_add(relative as u64)
                    .and_then(|end| end.checked_add(EOCD_MIN_SIZE as u64 + comment_len as u64));
                if candidate_end == Some(file_len) {
                    candidates.push((relative, comment_len));
                }
            }
        }
        let (relative, comment_len) = match candidates.as_slice() {
            [] => {
                return Err(FormatError::invalid(
                    "end of central directory not found",
                    Some(file_len),
                ));
            }
            [(relative, comment_len)] => (*relative, *comment_len),
            _ => {
                return Err(FormatError::invalid(
                    "ambiguous end of central directory candidates",
                    Some(search_start + candidates.last().map_or(0, |c| c.0) as u64),
                ));
            }
        };
        if comment_len > limits.max_comment_bytes {
            return Err(FormatError::new(
                FormatErrorKind::LimitExceeded {
                    resource: "comment",
                    limit: limits.max_comment_bytes as u64,
                },
                Some(search_start + relative as u64),
                None,
            ));
        }
        let eocd = &window[relative..relative + EOCD_MIN_SIZE];
        let eocd_offset = search_start + relative as u64;
        let disk_number = read_u16(eocd, 4);
        let cd_start_disk = read_u16(eocd, 6);
        let entries_on_disk = read_u16(eocd, 8);
        let entries_total = read_u16(eocd, 10);
        let cd_size_raw = read_u32(eocd, 12);
        let cd_offset_raw = read_u32(eocd, 16);

        let needs_zip64 = disk_number == ZIP64_SENTINEL_16
            || cd_start_disk == ZIP64_SENTINEL_16
            || entries_on_disk == ZIP64_SENTINEL_16
            || entries_total == ZIP64_SENTINEL_16
            || cd_size_raw == ZIP64_SENTINEL_32
            || cd_offset_raw == ZIP64_SENTINEL_32;
        let mut cd_size = u64::from(cd_size_raw);
        let mut cd_offset = u64::from(cd_offset_raw);
        let mut entries_total_u64 = u64::from(entries_total);
        let mut management_start = eocd_offset;
        if needs_zip64 {
            let locator_offset = eocd_offset
                .checked_sub(ZIP64_LOCATOR_SIZE as u64)
                .ok_or_else(|| {
                    FormatError::invalid("ZIP64 locator is missing", Some(eocd_offset))
                })?;
            let mut locator = [0u8; ZIP64_LOCATOR_SIZE];
            read_exact(input, locator_offset, &mut locator)?;
            if read_u32(&locator, 0) != ZIP64_LOCATOR_SIG {
                return Err(FormatError::invalid(
                    "ZIP64 end-of-central-directory locator is missing",
                    Some(locator_offset),
                ));
            }
            if read_u32(&locator, 4) != 0 || read_u32(&locator, 16) != 1 {
                return Err(FormatError::new(
                    FormatErrorKind::MultiDiskUnsupported,
                    Some(locator_offset),
                    None,
                ));
            }
            let zip64_eocd_offset = read_u64(&locator, 8);
            let zip64_fixed_end = zip64_eocd_offset
                .checked_add(ZIP64_EOCD_MIN_SIZE as u64)
                .ok_or_else(|| {
                    FormatError::invalid("ZIP64 EOCD offset overflows", Some(locator_offset))
                })?;
            if zip64_fixed_end > locator_offset {
                return Err(FormatError::invalid(
                    "ZIP64 EOCD record is truncated or overlaps its locator",
                    Some(zip64_eocd_offset),
                ));
            }
            let mut record = [0u8; ZIP64_EOCD_MIN_SIZE];
            read_exact(input, zip64_eocd_offset, &mut record)?;
            if read_u32(&record, 0) != ZIP64_EOCD_SIG {
                return Err(FormatError::invalid(
                    "ZIP64 EOCD signature mismatch",
                    Some(zip64_eocd_offset),
                ));
            }
            let record_size = read_u64(&record, 4);
            if record_size < 44 {
                return Err(FormatError::invalid(
                    "ZIP64 EOCD record is too short",
                    Some(zip64_eocd_offset),
                ));
            }
            let record_end = zip64_eocd_offset
                .checked_add(12)
                .and_then(|value| value.checked_add(record_size))
                .ok_or_else(|| {
                    FormatError::invalid(
                        "ZIP64 EOCD record size overflows",
                        Some(zip64_eocd_offset),
                    )
                })?;
            if record_end != locator_offset {
                return Err(FormatError::invalid(
                    "ZIP64 EOCD record does not end at its locator",
                    Some(zip64_eocd_offset),
                ));
            }
            if read_u32(&record, 16) != 0 || read_u32(&record, 20) != 0 {
                return Err(FormatError::new(
                    FormatErrorKind::MultiDiskUnsupported,
                    Some(zip64_eocd_offset),
                    None,
                ));
            }
            let disk_entries = read_u64(&record, 24);
            let total_entries = read_u64(&record, 32);
            if disk_entries != total_entries {
                return Err(FormatError::new(
                    FormatErrorKind::MultiDiskUnsupported,
                    Some(zip64_eocd_offset),
                    None,
                ));
            }
            entries_total_u64 = total_entries;
            cd_size = read_u64(&record, 40);
            cd_offset = read_u64(&record, 48);
            management_start = zip64_eocd_offset;
        } else if disk_number != 0 || cd_start_disk != 0 || entries_on_disk != entries_total {
            return Err(FormatError::new(
                FormatErrorKind::MultiDiskUnsupported,
                Some(eocd_offset),
                None,
            ));
        }
        let entry_count = usize::try_from(entries_total_u64).map_err(|_| {
            FormatError::new(
                FormatErrorKind::LimitExceeded {
                    resource: "entries",
                    limit: limits.max_entries as u64,
                },
                Some(eocd_offset),
                None,
            )
        })?;
        if entry_count > limits.max_entries {
            return Err(FormatError::new(
                FormatErrorKind::LimitExceeded {
                    resource: "entries",
                    limit: limits.max_entries as u64,
                },
                Some(eocd_offset),
                None,
            ));
        }
        if cd_size > limits.max_metadata_bytes {
            return Err(FormatError::new(
                FormatErrorKind::LimitExceeded {
                    resource: "metadata",
                    limit: limits.max_metadata_bytes,
                },
                Some(eocd_offset),
                None,
            ));
        }
        let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
            FormatError::invalid("central directory range overflows", Some(eocd_offset))
        })?;
        if cd_end != management_start {
            return Err(FormatError::invalid(
                "central directory range does not meet the EOCD or ZIP64 EOCD record",
                Some(cd_offset),
            ));
        }
        let minimum_cd_size = (entry_count as u64)
            .checked_mul(CENTRAL_FIXED_SIZE as u64)
            .ok_or_else(|| {
                FormatError::invalid("central directory size overflows", Some(eocd_offset))
            })?;
        if minimum_cd_size > cd_size {
            return Err(FormatError::invalid(
                "central directory is too small for its entry count",
                Some(cd_offset),
            ));
        }

        let mut entries = Vec::with_capacity(entry_count);
        let mut cursor = cd_offset;
        let mut metadata_used = 0u64;
        for index in 0..entry_count {
            let id = EntryId(index as u32);
            let fixed_end = cursor
                .checked_add(CENTRAL_FIXED_SIZE as u64)
                .ok_or_else(|| {
                    FormatError::invalid_entry(
                        "central directory offset overflows",
                        Some(cursor),
                        id,
                    )
                })?;
            if fixed_end > cd_end {
                return Err(FormatError::invalid_entry(
                    "central directory is truncated before the declared entry count",
                    Some(cursor),
                    id,
                ));
            }
            let mut fixed = [0u8; CENTRAL_FIXED_SIZE];
            read_exact(input, cursor, &mut fixed)?;
            if read_u32(&fixed, 0) != CENTRAL_SIG {
                return Err(FormatError::invalid_entry(
                    "central directory entry signature mismatch",
                    Some(cursor),
                    id,
                ));
            }
            let version_made_by = read_u16(&fixed, 4);
            let flags = read_u16(&fixed, 8);
            let method_raw = read_u16(&fixed, 10);
            let crc = read_u32(&fixed, 16);
            let compressed_raw = read_u32(&fixed, 20);
            let uncompressed_raw = read_u32(&fixed, 24);
            let name_len = usize::from(read_u16(&fixed, 28));
            let extra_len = usize::from(read_u16(&fixed, 30));
            let comment_len = usize::from(read_u16(&fixed, 32));
            let disk_start = read_u16(&fixed, 34);
            let external_attributes = read_u32(&fixed, 38);
            let local_offset_raw = read_u32(&fixed, 42);

            if name_len == 0 {
                return Err(FormatError::invalid_entry(
                    "entry name is empty",
                    Some(cursor),
                    id,
                ));
            }
            if name_len > limits.max_name_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "name",
                        limit: limits.max_name_bytes as u64,
                    },
                    Some(cursor),
                    Some(id),
                ));
            }
            if extra_len > limits.max_extra_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "extra",
                        limit: limits.max_extra_bytes as u64,
                    },
                    Some(cursor),
                    Some(id),
                ));
            }
            if comment_len > limits.max_comment_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "comment",
                        limit: limits.max_comment_bytes as u64,
                    },
                    Some(cursor),
                    Some(id),
                ));
            }
            let variable_len = name_len
                .checked_add(extra_len)
                .and_then(|value| value.checked_add(comment_len))
                .ok_or_else(|| {
                    FormatError::invalid_entry(
                        "central directory variable fields overflow",
                        Some(cursor),
                        id,
                    )
                })?;
            let variable_start = fixed_end;
            let variable_end =
                variable_start
                    .checked_add(variable_len as u64)
                    .ok_or_else(|| {
                        FormatError::invalid_entry(
                            "central directory variable fields overflow",
                            Some(cursor),
                            id,
                        )
                    })?;
            if variable_end > cd_end {
                return Err(FormatError::invalid_entry(
                    "central directory variable fields exceed the directory",
                    Some(cursor),
                    id,
                ));
            }
            metadata_used = metadata_used
                .checked_add(variable_len as u64)
                .ok_or_else(|| {
                    FormatError::new(
                        FormatErrorKind::LimitExceeded {
                            resource: "metadata",
                            limit: limits.max_metadata_bytes,
                        },
                        Some(cursor),
                        Some(id),
                    )
                })?;
            if metadata_used > limits.max_metadata_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "metadata",
                        limit: limits.max_metadata_bytes,
                    },
                    Some(cursor),
                    Some(id),
                ));
            }
            let mut variable = vec![0u8; variable_len];
            read_exact(input, variable_start, &mut variable)?;
            let raw_name = variable[..name_len].to_vec();
            let extra = &variable[name_len..name_len + extra_len];
            let unicode_path = parse_central_extra(extra, &raw_name, cursor, id)?;
            let zip64 = parse_zip64_extra(
                extra,
                uncompressed_raw == ZIP64_SENTINEL_32,
                compressed_raw == ZIP64_SENTINEL_32,
                local_offset_raw == ZIP64_SENTINEL_32,
                disk_start == ZIP64_SENTINEL_16,
                cursor,
                id,
            )?;
            let compressed_size = if compressed_raw == ZIP64_SENTINEL_32 {
                zip64.compressed.ok_or_else(|| {
                    FormatError::invalid_entry(
                        "ZIP64 compressed size is missing from the extra field",
                        Some(cursor),
                        id,
                    )
                })?
            } else {
                u64::from(compressed_raw)
            };
            let uncompressed_size = if uncompressed_raw == ZIP64_SENTINEL_32 {
                zip64.uncompressed.ok_or_else(|| {
                    FormatError::invalid_entry(
                        "ZIP64 uncompressed size is missing from the extra field",
                        Some(cursor),
                        id,
                    )
                })?
            } else {
                u64::from(uncompressed_raw)
            };
            let local_header_offset = if local_offset_raw == ZIP64_SENTINEL_32 {
                zip64.local_offset.ok_or_else(|| {
                    FormatError::invalid_entry(
                        "ZIP64 local header offset is missing from the extra field",
                        Some(cursor),
                        id,
                    )
                })?
            } else {
                u64::from(local_offset_raw)
            };
            let disk_number_entry = if disk_start == ZIP64_SENTINEL_16 {
                zip64.disk_start.ok_or_else(|| {
                    FormatError::invalid_entry(
                        "ZIP64 disk number is missing from the extra field",
                        Some(cursor),
                        id,
                    )
                })?
            } else {
                u32::from(disk_start)
            };
            if disk_number_entry != 0 {
                return Err(FormatError::new(
                    FormatErrorKind::MultiDiskUnsupported,
                    Some(cursor),
                    Some(id),
                ));
            }
            let zip64_entry = zip64.present
                || compressed_raw == ZIP64_SENTINEL_32
                || uncompressed_raw == ZIP64_SENTINEL_32
                || local_offset_raw == ZIP64_SENTINEL_32
                || disk_start == ZIP64_SENTINEL_16;
            let name_encoding = if flags & 0x0800 != 0 {
                NameEncoding::Utf8
            } else if raw_name.is_ascii() {
                NameEncoding::Ascii
            } else {
                NameEncoding::Unknown
            };
            let kind = classify_entry(version_made_by, external_attributes, &raw_name);
            entries.push(ArchiveEntry {
                id,
                raw_name,
                name_encoding,
                unicode_path,
                method: CompressionMethod::from_u16(method_raw),
                flags,
                crc32: crc,
                compressed_size,
                uncompressed_size,
                local_header_offset,
                data_range: ByteRange { offset: 0, len: 0 },
                descriptor_kind: DescriptorKind::None,
                kind,
                external_attributes,
                version_made_by,
                decoded: false,
                has_integrity: true,
                zip64: zip64_entry,
            });
            cursor = variable_end;
        }
        if cursor != cd_end {
            return Err(FormatError::invalid(
                "central directory has bytes beyond the declared entry count",
                Some(cursor),
            ));
        }

        let cd_range = ByteRange::new(cd_offset, cd_size).ok_or_else(|| {
            FormatError::invalid("central directory range overflows", Some(cd_offset))
        })?;
        let eocd_range = ByteRange::new(management_start, file_len - management_start)
            .ok_or_else(|| FormatError::invalid("EOCD range overflows", Some(management_start)))?;
        let mut records = Vec::with_capacity(entries.len());
        for entry in &mut entries {
            let local_offset = entry.local_header_offset;
            let local_fixed_end = local_offset
                .checked_add(LOCAL_FIXED_SIZE as u64)
                .ok_or_else(|| {
                    FormatError::invalid_entry(
                        "local header offset overflows",
                        Some(local_offset),
                        entry.id,
                    )
                })?;
            if local_fixed_end > cd_offset {
                return Err(FormatError::invalid_entry(
                    "local header is outside the data area before the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let mut fixed = [0u8; LOCAL_FIXED_SIZE];
            read_exact(input, local_offset, &mut fixed)?;
            if read_u32(&fixed, 0) != LOCAL_SIG {
                return Err(FormatError::invalid_entry(
                    "local header signature mismatch",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let local_flags = read_u16(&fixed, 6);
            let local_method = read_u16(&fixed, 8);
            let local_crc = read_u32(&fixed, 14);
            let local_compressed = read_u32(&fixed, 18);
            let local_uncompressed = read_u32(&fixed, 22);
            let local_name_len = usize::from(read_u16(&fixed, 26));
            let local_extra_len = usize::from(read_u16(&fixed, 28));
            let method_matches = local_method == entry.method.as_u16()
                || (entry.method == CompressionMethod::Zstd && local_method == 20);
            if local_flags != entry.flags || !method_matches {
                return Err(FormatError::invalid_entry(
                    "local header flags or method disagree with the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let descriptor_present = local_flags & 0x0008 != 0;
            if local_name_len != entry.raw_name.len() {
                return Err(FormatError::invalid_entry(
                    "local header name length disagrees with the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            if local_extra_len > limits.max_extra_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "extra",
                        limit: limits.max_extra_bytes as u64,
                    },
                    Some(local_offset),
                    Some(entry.id),
                ));
            }
            metadata_used = metadata_used
                .checked_add(local_extra_len as u64)
                .ok_or_else(|| {
                    FormatError::new(
                        FormatErrorKind::LimitExceeded {
                            resource: "metadata",
                            limit: limits.max_metadata_bytes,
                        },
                        Some(local_offset),
                        Some(entry.id),
                    )
                })?;
            if metadata_used > limits.max_metadata_bytes {
                return Err(FormatError::new(
                    FormatErrorKind::LimitExceeded {
                        resource: "metadata",
                        limit: limits.max_metadata_bytes,
                    },
                    Some(local_offset),
                    Some(entry.id),
                ));
            }
            let variable_len = local_name_len.checked_add(local_extra_len).ok_or_else(|| {
                FormatError::invalid_entry(
                    "local variable fields overflow",
                    Some(local_offset),
                    entry.id,
                )
            })?;
            let data_offset = local_fixed_end
                .checked_add(variable_len as u64)
                .ok_or_else(|| {
                    FormatError::invalid_entry(
                        "local data offset overflows",
                        Some(local_offset),
                        entry.id,
                    )
                })?;
            if data_offset > cd_offset {
                return Err(FormatError::invalid_entry(
                    "local variable fields exceed the data area",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let mut variable = vec![0u8; variable_len];
            read_exact(input, local_fixed_end, &mut variable)?;
            if variable[..local_name_len] != entry.raw_name[..] {
                return Err(FormatError::invalid_entry(
                    "local header name disagrees with the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let local_extra = &variable[local_name_len..];
            validate_extra_structure(local_extra, local_offset, entry.id)?;
            let local_zip64 = parse_zip64_extra(
                local_extra,
                local_uncompressed == ZIP64_SENTINEL_32,
                local_compressed == ZIP64_SENTINEL_32,
                false,
                false,
                local_offset,
                entry.id,
            )?;
            let local_compressed_resolved = if local_compressed == ZIP64_SENTINEL_32 {
                local_zip64.compressed
            } else {
                Some(u64::from(local_compressed))
            };
            let local_uncompressed_resolved = if local_uncompressed == ZIP64_SENTINEL_32 {
                local_zip64.uncompressed
            } else {
                Some(u64::from(local_uncompressed))
            };
            let local_values_ok = if descriptor_present {
                (local_crc == 0 || local_crc == entry.crc32)
                    && (local_compressed == 0
                        || local_compressed == ZIP64_SENTINEL_32
                        || local_compressed_resolved == Some(entry.compressed_size))
                    && (local_uncompressed == 0
                        || local_uncompressed == ZIP64_SENTINEL_32
                        || local_uncompressed_resolved == Some(entry.uncompressed_size))
            } else {
                local_crc == entry.crc32
                    && local_compressed_resolved == Some(entry.compressed_size)
                    && local_uncompressed_resolved == Some(entry.uncompressed_size)
            };
            if !local_values_ok {
                return Err(FormatError::invalid_entry(
                    "local header CRC or sizes disagree with the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let data_range =
                ByteRange::new(data_offset, entry.compressed_size).ok_or_else(|| {
                    FormatError::invalid_entry(
                        "compressed data range overflows",
                        Some(data_offset),
                        entry.id,
                    )
                })?;
            if data_range.end() > cd_offset {
                return Err(FormatError::invalid_entry(
                    "compressed data extends outside the input or into the central directory",
                    Some(local_offset),
                    entry.id,
                ));
            }
            let (descriptor_kind, record_end) = if descriptor_present {
                parse_data_descriptor(input, data_range.end(), cd_offset, entry, entry.zip64)?
            } else {
                (DescriptorKind::None, data_range.end())
            };
            let record_len = record_end.checked_sub(local_offset).ok_or_else(|| {
                FormatError::invalid_entry(
                    "entry record range underflows",
                    Some(local_offset),
                    entry.id,
                )
            })?;
            let record_range = ByteRange::new(local_offset, record_len).ok_or_else(|| {
                FormatError::invalid_entry(
                    "entry record range overflows",
                    Some(local_offset),
                    entry.id,
                )
            })?;
            if record_range.overlaps(&cd_range) || record_range.overlaps(&eocd_range) {
                return Err(FormatError::invalid_entry(
                    "entry record overlaps archive management records",
                    Some(local_offset),
                    entry.id,
                ));
            }
            if entry.method == CompressionMethod::Store
                && entry.compressed_size != entry.uncompressed_size
            {
                return Err(FormatError::invalid_entry(
                    "stored entry has different compressed and uncompressed sizes",
                    Some(local_offset),
                    entry.id,
                ));
            }
            entry.data_range = data_range;
            entry.descriptor_kind = descriptor_kind;
            records.push((record_range, entry.id));
        }
        records.sort_by_key(|(range, _)| range.offset());
        for pair in records.windows(2) {
            if pair[0].0.overlaps(&pair[1].0) {
                return Err(FormatError::invalid_entry(
                    "entry records overlap another entry",
                    Some(pair[1].0.offset()),
                    pair[1].1,
                ));
            }
        }
        Ok(Self { entries })
    }
}

fn parse_data_descriptor(
    input: &dyn ArchiveInput,
    descriptor_start: u64,
    data_area_end: u64,
    entry: &ArchiveEntry,
    zip64: bool,
) -> Result<(DescriptorKind, u64), FormatError> {
    let available = data_area_end.saturating_sub(descriptor_start);
    let minimum = if zip64 { 20 } else { 12 };
    if available < minimum {
        return Err(FormatError::invalid_entry(
            "data descriptor is truncated",
            Some(descriptor_start),
            entry.id,
        ));
    }
    let maximum = if zip64 { 24 } else { 16 };
    let read_len = usize::try_from(available.min(maximum)).map_err(|_| {
        FormatError::invalid_entry(
            "data descriptor length is not addressable",
            Some(descriptor_start),
            entry.id,
        )
    })?;
    let mut bytes = vec![0u8; read_len];
    read_exact(input, descriptor_start, &mut bytes)?;

    let crc_expected = entry.crc32;
    if zip64 {
        let without_signature = read_u32(&bytes, 0) == crc_expected
            && read_u64(&bytes, 4) == entry.compressed_size
            && read_u64(&bytes, 12) == entry.uncompressed_size;
        let with_signature = bytes.len() >= 24
            && read_u32(&bytes, 0) == DESCRIPTOR_SIG
            && read_u32(&bytes, 4) == crc_expected
            && read_u64(&bytes, 8) == entry.compressed_size
            && read_u64(&bytes, 16) == entry.uncompressed_size;
        return match (with_signature, without_signature) {
            (true, false) => Ok((DescriptorKind::WithSignature, descriptor_start + 24)),
            (false, true) => Ok((DescriptorKind::WithoutSignature, descriptor_start + 20)),
            (true, true) => Err(FormatError::invalid_entry(
                "ambiguous ZIP64 data descriptor candidates match",
                Some(descriptor_start),
                entry.id,
            )),
            (false, false) => Err(FormatError::invalid_entry(
                "ZIP64 data descriptor does not match central directory values",
                Some(descriptor_start),
                entry.id,
            )),
        };
    }
    let compressed_expected = u32::try_from(entry.compressed_size).map_err(|_| {
        FormatError::new(
            FormatErrorKind::UnsupportedZip64,
            Some(descriptor_start),
            Some(entry.id),
        )
    })?;
    let uncompressed_expected = u32::try_from(entry.uncompressed_size).map_err(|_| {
        FormatError::new(
            FormatErrorKind::UnsupportedZip64,
            Some(descriptor_start),
            Some(entry.id),
        )
    })?;
    let without_signature = read_u32(&bytes, 0) == crc_expected
        && read_u32(&bytes, 4) == compressed_expected
        && read_u32(&bytes, 8) == uncompressed_expected;
    let with_signature = bytes.len() >= 16
        && read_u32(&bytes, 0) == DESCRIPTOR_SIG
        && read_u32(&bytes, 4) == crc_expected
        && read_u32(&bytes, 8) == compressed_expected
        && read_u32(&bytes, 12) == uncompressed_expected;
    match (with_signature, without_signature) {
        (true, false) => Ok((DescriptorKind::WithSignature, descriptor_start + 16)),
        (false, true) => Ok((DescriptorKind::WithoutSignature, descriptor_start + 12)),
        (true, true) => Err(FormatError::invalid_entry(
            "ambiguous data descriptor: both signed and unsigned candidates match",
            Some(descriptor_start),
            entry.id,
        )),
        (false, false) => Err(FormatError::invalid_entry(
            "data descriptor does not match the central directory values",
            Some(descriptor_start),
            entry.id,
        )),
    }
}

#[derive(Default)]
struct Zip64Extra {
    present: bool,
    uncompressed: Option<u64>,
    compressed: Option<u64>,
    local_offset: Option<u64>,
    disk_start: Option<u32>,
}

fn parse_zip64_extra(
    extra: &[u8],
    need_uncompressed: bool,
    need_compressed: bool,
    need_local_offset: bool,
    need_disk_start: bool,
    offset: u64,
    entry: EntryId,
) -> Result<Zip64Extra, FormatError> {
    let mut result = Zip64Extra::default();
    let mut cursor = 0usize;
    while cursor < extra.len() {
        if extra.len() - cursor < 4 {
            return Err(FormatError::invalid_entry(
                "truncated extra-field header",
                Some(offset),
                entry,
            ));
        }
        let id = read_u16(extra, cursor);
        let len = usize::from(read_u16(extra, cursor + 2));
        let data_start = cursor + 4;
        if data_start + len > extra.len() {
            return Err(FormatError::invalid_entry(
                "truncated extra-field payload",
                Some(offset),
                entry,
            ));
        }
        let data = &extra[data_start..data_start + len];
        if id == ZIP64_EXTRA_ID {
            result.present = true;
            let mut pos = 0usize;
            let mut take = |count: usize| -> Result<&[u8], FormatError> {
                let end = pos.checked_add(count).ok_or_else(|| {
                    FormatError::invalid_entry("ZIP64 extra length overflows", Some(offset), entry)
                })?;
                let slice = data.get(pos..end).ok_or_else(|| {
                    FormatError::invalid_entry(
                        "ZIP64 extra field is shorter than required",
                        Some(offset),
                        entry,
                    )
                })?;
                pos = end;
                Ok(slice)
            };
            if need_uncompressed {
                let raw = take(8)?;
                result.uncompressed = Some(read_u64(raw, 0));
            }
            if need_compressed {
                let raw = take(8)?;
                result.compressed = Some(read_u64(raw, 0));
            }
            if need_local_offset {
                let raw = take(8)?;
                result.local_offset = Some(read_u64(raw, 0));
            }
            if need_disk_start {
                let raw = take(4)?;
                result.disk_start = Some(read_u32(raw, 0));
            }
            break;
        }
        cursor = data_start + len;
    }
    Ok(result)
}

fn parse_central_extra(
    extra: &[u8],
    raw_name: &[u8],
    offset: u64,
    entry: EntryId,
) -> Result<UnicodePathState, FormatError> {
    validate_extra_structure(extra, offset, entry)?;
    let mut unicode_path = UnicodePathState::Absent;
    let mut cursor = 0usize;
    while cursor < extra.len() {
        let id = read_u16(extra, cursor);
        let len = usize::from(read_u16(extra, cursor + 2));
        let data_start = cursor + 4;
        let data = &extra[data_start..data_start + len];
        if id == UNICODE_PATH_EXTRA_ID {
            let candidate = parse_unicode_path(data, raw_name);
            unicode_path = match unicode_path {
                UnicodePathState::Absent => candidate,
                _ => UnicodePathState::Invalid(UnicodePathIssue::Duplicate),
            };
        }
        cursor = data_start + len;
    }
    Ok(unicode_path)
}

fn validate_extra_structure(extra: &[u8], offset: u64, entry: EntryId) -> Result<(), FormatError> {
    let mut cursor = 0usize;
    while cursor < extra.len() {
        if extra.len() - cursor < 4 {
            return Err(FormatError::invalid_entry(
                "truncated extra-field header",
                Some(offset),
                entry,
            ));
        }
        let len = usize::from(read_u16(extra, cursor + 2));
        let end = cursor
            .checked_add(4)
            .and_then(|value| value.checked_add(len))
            .ok_or_else(|| {
                FormatError::invalid_entry("extra-field length overflows", Some(offset), entry)
            })?;
        if end > extra.len() {
            return Err(FormatError::invalid_entry(
                "truncated extra-field payload",
                Some(offset),
                entry,
            ));
        }
        cursor = end;
    }
    Ok(())
}

fn parse_unicode_path(data: &[u8], raw_name: &[u8]) -> UnicodePathState {
    if data.len() < 5 {
        return UnicodePathState::Invalid(UnicodePathIssue::Malformed);
    }
    let version = data[0];
    if version != 1 {
        return UnicodePathState::Invalid(UnicodePathIssue::UnsupportedVersion(version));
    }
    let expected = read_u32(data, 1);
    let actual = crc32(raw_name);
    if expected != actual {
        return UnicodePathState::Invalid(UnicodePathIssue::NameCrcMismatch { expected, actual });
    }
    let name = &data[5..];
    if name.is_empty() {
        return UnicodePathState::Invalid(UnicodePathIssue::EmptyName);
    }
    if std::str::from_utf8(name).is_err() {
        return UnicodePathState::Invalid(UnicodePathIssue::InvalidUtf8);
    }
    UnicodePathState::Valid(name.to_vec())
}

fn classify_entry(version_made_by: u16, external_attributes: u32, raw_name: &[u8]) -> EntryKind {
    if raw_name.ends_with(b"/") {
        return EntryKind::Directory;
    }
    let host = (version_made_by >> 8) as u8;
    let unix_host = host == 3 || host == 19;
    let mode = external_attributes >> 16;
    let file_type = mode & 0o170_000;
    if unix_host && file_type != 0 {
        return match file_type {
            0o100_000 => EntryKind::File,
            0o040_000 => EntryKind::Directory,
            0o120_000 => EntryKind::Symlink,
            _ => EntryKind::Special,
        };
    }
    if external_attributes & 0x10 != 0 {
        EntryKind::Directory
    } else {
        EntryKind::File
    }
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

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::BytesInput;

    #[test]
    fn data_descriptor_matching_both_candidate_shapes_is_rejected_as_ambiguous() {
        let signature = DESCRIPTOR_SIG.to_le_bytes();
        let mut bytes = Vec::new();
        for _ in 0..4 {
            bytes.extend_from_slice(&signature);
        }
        let entry = ArchiveEntry {
            id: EntryId(0),
            raw_name: b"a".to_vec(),
            name_encoding: NameEncoding::Ascii,
            unicode_path: UnicodePathState::Absent,
            method: CompressionMethod::Store,
            flags: 0x0008,
            crc32: DESCRIPTOR_SIG,
            compressed_size: u64::from(DESCRIPTOR_SIG),
            uncompressed_size: u64::from(DESCRIPTOR_SIG),
            local_header_offset: 0,
            data_range: ByteRange { offset: 0, len: 0 },
            descriptor_kind: DescriptorKind::None,
            kind: EntryKind::File,
            external_attributes: 0,
            version_made_by: 0,
            decoded: false,
            has_integrity: true,
            zip64: false,
        };
        let error =
            parse_data_descriptor(&BytesInput::new(bytes), 0, 16, &entry, false).unwrap_err();
        assert!(matches!(
            error.kind,
            FormatErrorKind::InvalidHeader(reason) if reason.contains("ambiguous")
        ));
    }

    #[test]
    fn zip64_extra_preserves_values_above_four_gibibytes() {
        let uncompressed = 0x1_0000_0005u64;
        let compressed = 0x2_0000_0007u64;
        let offset = 0x3_0000_0009u64;
        let mut extra = vec![0x01, 0x00, 24, 0x00];
        extra.extend_from_slice(&uncompressed.to_le_bytes());
        extra.extend_from_slice(&compressed.to_le_bytes());
        extra.extend_from_slice(&offset.to_le_bytes());
        let parsed = parse_zip64_extra(&extra, true, true, true, false, 0, EntryId(0)).unwrap();
        assert!(parsed.present);
        assert_eq!(parsed.uncompressed, Some(uncompressed));
        assert_eq!(parsed.compressed, Some(compressed));
        assert_eq!(parsed.local_offset, Some(offset));
        let truncated = parse_zip64_extra(&extra[..20], true, true, true, false, 0, EntryId(0));
        assert!(matches!(
            truncated,
            Err(FormatError {
                kind: FormatErrorKind::InvalidHeader(_),
                ..
            })
        ));
    }
}
