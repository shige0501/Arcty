//! Parsing and decoding helpers for the parent format module.

use super::*;

pub(super) fn invalid(reason: &'static str, offset: Option<u64>) -> FormatError {
    FormatError::new(FormatErrorKind::InvalidHeader(reason), offset, None)
}

pub(super) fn limit_error(resource: &'static str, limit: u64, offset: Option<u64>) -> FormatError {
    FormatError::new(
        FormatErrorKind::LimitExceeded { resource, limit },
        offset,
        None,
    )
}

pub(super) fn invalid_data(reason: &'static str, entry: Option<EntryId>) -> FormatError {
    FormatError::new(FormatErrorKind::InvalidData(reason.to_owned()), None, entry)
}

pub(super) fn io_error(error: crate::input::InputError) -> FormatError {
    FormatError::new(
        FormatErrorKind::Io {
            offset: error.offset,
            message: error.message,
        },
        Some(error.offset),
        None,
    )
}

pub(super) fn map_codec_error(error: CodecError, entry: Option<EntryId>) -> FormatError {
    match error {
        CodecError::OutputLimitExceeded { limit, .. } => FormatError::new(
            FormatErrorKind::LimitExceeded {
                resource: "output",
                limit,
            },
            None,
            entry,
        ),
        CodecError::DictionaryLimitExceeded { limit, .. } => FormatError::new(
            FormatErrorKind::LimitExceeded {
                resource: "7z LZMA dictionary size",
                limit,
            },
            None,
            entry,
        ),
        CodecError::InvalidLzmaProperties(reason) => {
            FormatError::new(FormatErrorKind::InvalidHeader(reason), None, entry)
        }
        CodecError::InvalidLzmaStream(reason) => {
            FormatError::new(FormatErrorKind::InvalidData(reason.to_owned()), None, entry)
        }
        CodecError::UnexpectedEof => invalid_data(
            "compressed stream ended before its declared unpacked size",
            entry,
        ),
        CodecError::TrailingData => invalid_data("extra bytes follow the compressed stream", entry),
        _ => invalid_data("codec rejected the compressed stream", entry),
    }
}

pub(super) struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
    origin: Option<u64>,
}

impl<'a> Cursor<'a> {
    pub(super) fn new(data: &'a [u8], origin: Option<u64>) -> Self {
        Self {
            data,
            position: 0,
            origin,
        }
    }

    pub(super) fn remaining(&self) -> usize {
        self.data.len() - self.position
    }

    pub(super) fn offset(&self) -> Option<u64> {
        self.origin
            .and_then(|origin| origin.checked_add(self.position as u64))
    }

    pub(super) fn error(&self, reason: &'static str) -> FormatError {
        invalid(reason, self.offset())
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, FormatError> {
        let byte = *self
            .data
            .get(self.position)
            .ok_or_else(|| self.error("unexpected end of 7z header"))?;
        self.position += 1;
        Ok(byte)
    }

    pub(super) fn read_exact(&mut self, count: usize) -> Result<&'a [u8], FormatError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or_else(|| self.error("7z header field length overflows"))?;
        let slice = self
            .data
            .get(self.position..end)
            .ok_or_else(|| self.error("unexpected end of 7z header"))?;
        self.position = end;
        Ok(slice)
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, FormatError> {
        let bytes = self.read_exact(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(super) fn read_u64(&mut self) -> Result<u64, FormatError> {
        let bytes = self.read_exact(8)?;
        let mut value = [0u8; 8];
        value.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    }

    /// 7z variable-length UINT64 encoding.
    pub(super) fn read_number(&mut self) -> Result<u64, FormatError> {
        let first = self.read_u8()?;
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for index in 0..8u32 {
            if first & mask == 0 {
                let high = u64::from(first & (mask - 1));
                value |= high << (8 * index);
                return Ok(value);
            }
            let byte = u64::from(self.read_u8()?);
            value |= byte << (8 * index);
            mask >>= 1;
        }
        Ok(value)
    }

    pub(super) fn skip(&mut self, count: u64) -> Result<(), FormatError> {
        let count = usize::try_from(count)
            .map_err(|_| self.error("7z header field length does not fit the address space"))?;
        self.read_exact(count).map(|_| ())
    }
}

pub(super) fn read_bool_vector(
    cur: &mut Cursor<'_>,
    count: usize,
) -> Result<Vec<bool>, FormatError> {
    let bytes = count
        .checked_add(7)
        .ok_or_else(|| cur.error("7z bitset length overflows"))?
        / 8;
    let data = cur.read_exact(bytes)?;
    let mut values = Vec::with_capacity(count);
    for index in 0..count {
        let byte = data[index / 8];
        values.push((byte >> (7 - (index % 8))) & 1 != 0);
    }
    Ok(values)
}

pub(super) fn read_bool_vector2(
    cur: &mut Cursor<'_>,
    count: usize,
) -> Result<Vec<bool>, FormatError> {
    let all_defined = cur.read_u8()?;
    if all_defined == 0 {
        read_bool_vector(cur, count)
    } else {
        Ok(vec![true; count])
    }
}

pub(super) fn read_digests(
    cur: &mut Cursor<'_>,
    count: usize,
) -> Result<Vec<Option<u32>>, FormatError> {
    let defined = read_bool_vector2(cur, count)?;
    let mut digests = Vec::with_capacity(count);
    for is_defined in defined {
        if is_defined {
            digests.push(Some(cur.read_u32()?));
        } else {
            digests.push(None);
        }
    }
    Ok(digests)
}

pub(super) fn validate_coder_props(
    method: SevenZMethod,
    props: &[u8],
    limits: &SevenZLimits,
    offset: Option<u64>,
) -> Result<(), FormatError> {
    match method {
        SevenZMethod::Copy => {
            if props.is_empty() {
                Ok(())
            } else {
                Err(invalid("7z Copy coder has unexpected properties", offset))
            }
        }
        SevenZMethod::Lzma => {
            let parsed = LzmaProperties::parse(props)
                .map_err(|_| invalid("invalid 7z LZMA coder properties", offset))?;
            if u64::from(parsed.dictionary_size) > limits.max_dictionary_size {
                return Err(limit_error(
                    "7z LZMA dictionary size",
                    limits.max_dictionary_size,
                    offset,
                ));
            }
            Ok(())
        }
        SevenZMethod::BcjX86
        | SevenZMethod::BcjArm
        | SevenZMethod::BcjArmThumb
        | SevenZMethod::BcjPowerPc
        | SevenZMethod::BcjSparc
        | SevenZMethod::BcjIa64 => {
            if props.is_empty() || props.len() == 4 {
                Ok(())
            } else {
                Err(invalid(
                    "7z BCJ properties must be empty or four bytes",
                    offset,
                ))
            }
        }
        SevenZMethod::Bzip2 | SevenZMethod::Deflate => {
            if props.is_empty() {
                Ok(())
            } else {
                Err(invalid(
                    "7z bzip2/Deflate coder has unexpected properties",
                    offset,
                ))
            }
        }
        SevenZMethod::Bcj2 => {
            if props.is_empty() {
                Ok(())
            } else {
                Err(invalid("7z BCJ2 coder has unexpected properties", offset))
            }
        }
        SevenZMethod::Zstd => Ok(()),
        SevenZMethod::Aes => {
            if props.len() < 2 {
                return Err(invalid("7z AES coder properties are too short", offset));
            }
            let b0 = props[0];
            let b1 = props[1];
            let cycles = b0 & 63;
            let iv_size = usize::from(((b0 >> 6) & 1) + (b1 & 15));
            let salt_size = usize::from(((b0 >> 7) & 1) + (b1 >> 4));
            if 2 + salt_size + iv_size > props.len() {
                return Err(invalid("7z AES salt/IV sizes exceed properties", offset));
            }
            if cycles > 24 {
                return Err(invalid(
                    "7z AES key-derivation cycles are too large",
                    offset,
                ));
            }
            Ok(())
        }
        SevenZMethod::Ppmd => {
            if props.len() != 5 {
                return Err(invalid(
                    "7z PPMd coder properties must be exactly five bytes",
                    offset,
                ));
            }
            let order = u32::from(props[0]);
            let memory_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
            if !(2..=64).contains(&order) {
                return Err(invalid("7z PPMd order is out of range", offset));
            }
            if memory_size < 2048 {
                return Err(invalid("7z PPMd memory size is too small", offset));
            }
            if u64::from(memory_size) > limits.max_dictionary_size {
                return Err(limit_error(
                    "7z PPMd memory size",
                    limits.max_dictionary_size,
                    offset,
                ));
            }
            Ok(())
        }
        SevenZMethod::Delta => {
            if props.len() == 1 {
                Ok(())
            } else {
                Err(invalid(
                    "7z Delta coder properties must be exactly one byte",
                    offset,
                ))
            }
        }
        SevenZMethod::Lzma2 => {
            if props.len() != 1 {
                return Err(invalid(
                    "7z LZMA2 coder properties must be exactly one byte",
                    offset,
                ));
            }
            let dictionary = lzma::lzma2_dictionary_size(props[0])
                .map_err(|_| invalid("invalid 7z LZMA2 coder properties", offset))?;
            if u64::from(dictionary) > limits.max_dictionary_size {
                return Err(limit_error(
                    "7z LZMA dictionary size",
                    limits.max_dictionary_size,
                    offset,
                ));
            }
            Ok(())
        }
    }
}

use super::streams::parse_streams_info;

pub(super) fn read_time_vector(
    cur: &mut Cursor<'_>,
    count: usize,
    outer_offset: Option<u64>,
) -> Result<Vec<Option<u64>>, FormatError> {
    let defined = read_bool_vector2(cur, count)?;
    let external = cur.read_u8()?;
    if external != 0 {
        let _ = cur.read_number();
        return Err(FormatError::new(
            FormatErrorKind::UnsupportedFeature("external 7z file timestamps are not supported"),
            outer_offset,
            None,
        ));
    }
    let mut values = Vec::with_capacity(count);
    for is_defined in defined {
        if is_defined {
            values.push(Some(cur.read_u64()?));
        } else {
            values.push(None);
        }
    }
    Ok(values)
}

pub(super) fn read_attributes_vector(
    cur: &mut Cursor<'_>,
    count: usize,
    outer_offset: Option<u64>,
) -> Result<Vec<Option<u32>>, FormatError> {
    let defined = read_bool_vector2(cur, count)?;
    let external = cur.read_u8()?;
    if external != 0 {
        let _ = cur.read_number();
        return Err(FormatError::new(
            FormatErrorKind::UnsupportedFeature("external 7z file attributes are not supported"),
            outer_offset,
            None,
        ));
    }
    let mut values = Vec::with_capacity(count);
    for is_defined in defined {
        if is_defined {
            values.push(Some(cur.read_u32()?));
        } else {
            values.push(None);
        }
    }
    Ok(values)
}

pub(super) fn decode_utf16le_name(raw: &[u8]) -> Result<String, FormatError> {
    if !raw.len().is_multiple_of(2) {
        return Err(invalid("7z entry name has an odd byte length", None));
    }
    let units = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .collect::<Vec<_>>();
    String::from_utf16(&units).map_err(|_| invalid("7z entry name is not valid UTF-16LE", None))
}

pub(super) fn parse_files_info(
    cur: &mut Cursor<'_>,
    limits: &SevenZLimits,
) -> Result<Vec<RawFile>, FormatError> {
    let num_files = cur.read_number()?;
    if num_files > limits.max_entries as u64 {
        return Err(limit_error(
            "7z entries",
            limits.max_entries as u64,
            cur.offset(),
        ));
    }
    let num_files = usize::try_from(num_files)
        .map_err(|_| cur.error("7z file count does not fit the address space"))?;

    let mut names: Option<Vec<Vec<u8>>> = None;
    let mut empty_stream: Option<Vec<bool>> = None;
    let mut empty_file: Option<Vec<bool>> = None;
    let mut anti: Option<Vec<bool>> = None;
    let mut ctimes: Option<Vec<Option<u64>>> = None;
    let mut atimes: Option<Vec<Option<u64>>> = None;
    let mut mtimes: Option<Vec<Option<u64>>> = None;
    let mut attributes: Option<Vec<Option<u32>>> = None;

    loop {
        let property = cur.read_u8()?;
        if property == NID_END {
            break;
        }
        let size = cur.read_number()?;
        if size > cur.remaining() as u64 {
            return Err(cur.error("7z file property exceeds the header"));
        }
        let size =
            usize::try_from(size).map_err(|_| cur.error("7z file property size does not fit"))?;
        let data = cur.read_exact(size)?;
        let outer_offset = cur.offset();
        let mut sub = Cursor::new(data, None);
        match property {
            NID_EMPTY_STREAM => {
                if empty_stream.is_some() {
                    return Err(cur.error("duplicate 7z empty-stream property"));
                }
                empty_stream = Some(read_bool_vector(&mut sub, num_files)?);
            }
            NID_EMPTY_FILE => {
                let count = empty_stream
                    .as_ref()
                    .ok_or_else(|| {
                        cur.error("7z empty-file property precedes empty-stream property")
                    })?
                    .iter()
                    .filter(|&&value| value)
                    .count();
                if empty_file.is_some() {
                    return Err(cur.error("duplicate 7z empty-file property"));
                }
                empty_file = Some(read_bool_vector(&mut sub, count)?);
            }
            NID_ANTI => {
                let count = empty_stream
                    .as_ref()
                    .ok_or_else(|| {
                        cur.error("7z anti-file property precedes empty-stream property")
                    })?
                    .iter()
                    .filter(|&&value| value)
                    .count();
                if anti.is_some() {
                    return Err(cur.error("duplicate 7z anti-file property"));
                }
                anti = Some(read_bool_vector(&mut sub, count)?);
            }
            NID_NAME => {
                if names.is_some() {
                    return Err(cur.error("duplicate 7z name property"));
                }
                let external = sub.read_u8()?;
                if external != 0 {
                    let _ = sub.read_number();
                    return Err(FormatError::new(
                        FormatErrorKind::UnsupportedFeature(
                            "external 7z file names are not supported",
                        ),
                        outer_offset,
                        None,
                    ));
                }
                let rest = sub.read_exact(sub.remaining())?;
                let mut list = Vec::with_capacity(num_files);
                let mut position = 0usize;
                for _ in 0..num_files {
                    let mut end = None;
                    let mut index = position;
                    while index + 1 < rest.len() {
                        if rest[index] == 0 && rest[index + 1] == 0 {
                            end = Some(index);
                            break;
                        }
                        index += 2;
                    }
                    let end = end.ok_or_else(|| cur.error("unterminated 7z entry name"))?;
                    if !(end - position).is_multiple_of(2) {
                        return Err(cur.error("7z entry name has an odd UTF-16LE byte length"));
                    }
                    list.push(rest[position..end].to_vec());
                    position = end + 2;
                }
                if position != rest.len() {
                    return Err(cur.error("trailing bytes after 7z entry names"));
                }
                names = Some(list);
            }
            NID_CTIME => {
                if ctimes.is_some() {
                    return Err(cur.error("duplicate 7z creation-time property"));
                }
                ctimes = Some(read_time_vector(&mut sub, num_files, outer_offset)?);
            }
            NID_ATIME => {
                if atimes.is_some() {
                    return Err(cur.error("duplicate 7z access-time property"));
                }
                atimes = Some(read_time_vector(&mut sub, num_files, outer_offset)?);
            }
            NID_MTIME => {
                if mtimes.is_some() {
                    return Err(cur.error("duplicate 7z modification-time property"));
                }
                mtimes = Some(read_time_vector(&mut sub, num_files, outer_offset)?);
            }
            NID_WIN_ATTRIBUTES => {
                if attributes.is_some() {
                    return Err(cur.error("duplicate 7z attributes property"));
                }
                attributes = Some(read_attributes_vector(&mut sub, num_files, outer_offset)?);
            }
            NID_START_POS => {
                let defined = read_bool_vector2(&mut sub, num_files)?;
                let external = sub.read_u8()?;
                if external != 0 {
                    let _ = sub.read_number();
                    return Err(FormatError::new(
                        FormatErrorKind::UnsupportedFeature(
                            "external 7z start positions are not supported",
                        ),
                        outer_offset,
                        None,
                    ));
                }
                for is_defined in defined {
                    if is_defined {
                        let _ = sub.read_u64()?;
                    }
                }
            }
            NID_DUMMY => {
                let padding = sub.read_exact(sub.remaining())?;
                if padding.iter().any(|&byte| byte != 0) {
                    return Err(cur.error("non-zero 7z dummy padding"));
                }
            }
            _ => {
                return Err(FormatError::new(
                    FormatErrorKind::UnsupportedFeature("unsupported 7z FilesInfo property"),
                    outer_offset,
                    None,
                ));
            }
        }
        if sub.remaining() != 0 {
            return Err(cur.error("trailing bytes in a 7z file property"));
        }
    }

    let empty_stream = empty_stream.unwrap_or_else(|| vec![false; num_files]);
    let num_empty = empty_stream.iter().filter(|&&value| value).count();
    let empty_file = empty_file.unwrap_or_else(|| vec![false; num_empty]);
    let anti = anti.unwrap_or_else(|| vec![false; num_empty]);
    if empty_file.len() != num_empty || anti.len() != num_empty {
        return Err(cur.error("7z empty-file bitset length mismatch"));
    }
    let names = names.unwrap_or_default();
    if names.len() != num_files {
        return Err(cur.error("missing 7z entry names"));
    }
    let ctimes = ctimes.unwrap_or_else(|| vec![None; num_files]);
    let atimes = atimes.unwrap_or_else(|| vec![None; num_files]);
    let mtimes = mtimes.unwrap_or_else(|| vec![None; num_files]);
    let attributes = attributes.unwrap_or_else(|| vec![None; num_files]);

    let mut files = Vec::with_capacity(num_files);
    let mut empty_index = 0usize;
    for index in 0..num_files {
        let raw_name = names[index].clone();
        let name = decode_utf16le_name(&raw_name)?;
        let (has_stream, kind) = if !empty_stream[index] {
            (true, SevenZEntryKind::File)
        } else {
            let is_anti = anti[empty_index];
            let is_empty_file = empty_file[empty_index];
            empty_index += 1;
            if is_anti {
                (false, SevenZEntryKind::Anti)
            } else if is_empty_file {
                (false, SevenZEntryKind::File)
            } else {
                (false, SevenZEntryKind::Directory)
            }
        };
        files.push(RawFile {
            raw_name,
            name,
            has_stream,
            kind,
            ctime: ctimes[index],
            atime: atimes[index],
            mtime: mtimes[index],
            attributes: attributes[index],
        });
    }
    Ok(files)
}

pub(super) fn parse_plain_header(
    bytes: &[u8],
    origin: Option<u64>,
    data_limit: u64,
    limits: &SevenZLimits,
) -> Result<(Vec<SevenZEntry>, Vec<Folder>), FormatError> {
    let mut cur = Cursor::new(bytes, origin);
    if cur.read_u8()? != NID_HEADER {
        return Err(cur.error("7z header does not start with kHeader"));
    }
    let mut seen_archive_properties = false;
    let mut seen_additional = false;
    let mut main_streams: Option<StreamsInfo> = None;
    let mut files: Option<Vec<RawFile>> = None;

    loop {
        let property = cur.read_u8()?;
        match property {
            NID_END => {
                if cur.remaining() != 0 {
                    return Err(cur.error("trailing bytes after the 7z header end marker"));
                }
                break;
            }
            NID_ARCHIVE_PROPERTIES => {
                if seen_archive_properties {
                    return Err(cur.error("duplicate 7z archive properties"));
                }
                seen_archive_properties = true;
                loop {
                    let kind = cur.read_u8()?;
                    if kind == NID_END {
                        break;
                    }
                    let size = cur.read_number()?;
                    cur.skip(size)?;
                }
            }
            NID_ADDITIONAL_STREAMS_INFO => {
                if seen_additional {
                    return Err(cur.error("duplicate 7z additional streams info"));
                }
                seen_additional = true;
                // Parsed and validated structurally. External metadata
                // references are rejected where they would be consumed.
                let _additional =
                    parse_streams_info(&mut cur, limits, data_limit, limits.max_unpacked_size)?;
            }
            NID_MAIN_STREAMS_INFO => {
                if main_streams.is_some() {
                    return Err(cur.error("duplicate 7z main streams info"));
                }
                main_streams = Some(parse_streams_info(
                    &mut cur,
                    limits,
                    data_limit,
                    limits.max_unpacked_size,
                )?);
            }
            NID_FILES_INFO => {
                if files.is_some() {
                    return Err(cur.error("duplicate 7z files info"));
                }
                files = Some(parse_files_info(&mut cur, limits)?);
            }
            _ => return Err(cur.error("unexpected property in 7z header")),
        }
    }

    let files = files.unwrap_or_default();
    let (folders, substreams) = match main_streams {
        Some(streams) => (streams.folders, streams.substreams),
        None => (Vec::new(), Vec::new()),
    };

    let mut entries = Vec::with_capacity(files.len());
    let mut substream_index = 0usize;
    for (index, file) in files.into_iter().enumerate() {
        let id = EntryId(index as u32);
        if file.has_stream {
            let substream = substreams
                .get(substream_index)
                .ok_or_else(|| invalid("7z file has a stream but no folder substream", origin))?;
            let folder = folders
                .get(substream.folder_index)
                .ok_or_else(|| invalid("7z substream references a missing folder", origin))?;
            entries.push(SevenZEntry {
                id,
                raw_name: file.raw_name,
                name: file.name,
                kind: SevenZEntryKind::File,
                has_stream: true,
                size: substream.size,
                crc32: substream.crc32,
                method: Some(folder.method),
                folder_index: Some(substream.folder_index),
                offset_in_folder: substream.offset,
                ctime: file.ctime,
                atime: file.atime,
                mtime: file.mtime,
                attributes: file.attributes,
            });
            substream_index += 1;
        } else {
            entries.push(SevenZEntry {
                id,
                raw_name: file.raw_name,
                name: file.name,
                kind: file.kind,
                has_stream: false,
                size: 0,
                crc32: None,
                method: None,
                folder_index: None,
                offset_in_folder: 0,
                ctime: file.ctime,
                atime: file.atime,
                mtime: file.mtime,
                attributes: file.attributes,
            });
        }
    }
    if substream_index != substreams.len() {
        return Err(invalid(
            "7z substream count does not match files with streams",
            origin,
        ));
    }
    Ok((entries, folders))
}
