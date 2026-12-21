//! Single-volume, unencrypted 7z archive reader.
//!
//! Supported coder subset: Copy (store), LZMA1 and LZMA2, including solid
//! folders, multi-substream folders and encoded (compressed) headers. Other
//! coders (BCJ/Delta/BCJ2 filters, 7zAES, PPMd, Deflate, ...) and encrypted
//! headers are rejected explicitly. Multi-volume archives are not supported;
//! a split first volume or a truncated input fails with
//! [`FormatErrorKind::MissingVolume`].
//!
//! The parser validates every offset and size with checked arithmetic and
//! applies [`SevenZLimits`] before allocating header, folder, or stream
//! storage. Entry names are kept as their original UTF-16LE bytes (without
//! the NUL terminator) and also decoded to a validated UTF-8 `String`. No
//! file-system access or path policy is performed here.

use std::fmt;

use arcty_codecs::crc32::crc32;
use arcty_codecs::lzma::{self, LzmaLimits, LzmaProperties};
use arcty_codecs::CodecError;

use crate::error::{FormatError, FormatErrorKind};
use crate::input::ArchiveInput;
use crate::zip::EntryId;

const SIGNATURE: &[u8; 6] = b"7z\xbc\xaf\x27\x1c";
const SIGNATURE_HEADER_SIZE: u64 = 32;
const BASE_OFFSET: u64 = SIGNATURE_HEADER_SIZE;

const NID_END: u8 = 0x00;
const NID_HEADER: u8 = 0x01;
const NID_ARCHIVE_PROPERTIES: u8 = 0x02;
const NID_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
const NID_MAIN_STREAMS_INFO: u8 = 0x04;
const NID_FILES_INFO: u8 = 0x05;
const NID_PACK_INFO: u8 = 0x06;
const NID_UNPACK_INFO: u8 = 0x07;
const NID_SUB_STREAMS_INFO: u8 = 0x08;
const NID_SIZE: u8 = 0x09;
const NID_CRC: u8 = 0x0A;
const NID_FOLDER: u8 = 0x0B;
const NID_CODERS_UNPACK_SIZE: u8 = 0x0C;
const NID_NUM_UNPACK_STREAM: u8 = 0x0D;
const NID_EMPTY_STREAM: u8 = 0x0E;
const NID_EMPTY_FILE: u8 = 0x0F;
const NID_ANTI: u8 = 0x10;
const NID_NAME: u8 = 0x11;
const NID_CTIME: u8 = 0x12;
const NID_ATIME: u8 = 0x13;
const NID_MTIME: u8 = 0x14;
const NID_WIN_ATTRIBUTES: u8 = 0x15;
const NID_ENCODED_HEADER: u8 = 0x17;
const NID_START_POS: u8 = 0x18;
const NID_DUMMY: u8 = 0x19;

/// Resource limits applied while opening and decoding a 7z archive.
///
/// The defaults follow the design document's trial values: 10,000 entries,
/// 512 MiB per packed stream and per folder output, 64 MiB dictionary, and a
/// 1 GiB per-call output budget. Callers may lower or raise them explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevenZLimits {
    /// Maximum size in bytes of the next header (encoded or plain).
    pub max_header_size: u64,
    /// Maximum decoded size of an encoded header.
    pub max_header_unpacked: u64,
    /// Maximum number of folders in one streams-info structure.
    pub max_folders: usize,
    /// Maximum number of coders in one folder.
    pub max_coders_per_folder: usize,
    /// Maximum number of archive entries and substreams.
    pub max_entries: usize,
    /// Maximum number of packed streams in one streams-info structure.
    pub max_pack_streams: usize,
    /// Maximum size of one coder's property block.
    pub max_coder_properties_size: u64,
    /// Maximum packed size of one folder input stream.
    pub max_packed_stream_size: u64,
    /// Maximum declared unpacked size of one coder output / folder output.
    pub max_unpacked_size: u64,
    /// Maximum declared LZMA/LZMA2 dictionary size.
    pub max_dictionary_size: u64,
    /// Default output budget for one `read_entry` / `decode_folder` call.
    pub max_output_size: u64,
}

impl Default for SevenZLimits {
    fn default() -> Self {
        Self {
            max_header_size: 16 * 1024 * 1024,
            max_header_unpacked: 64 * 1024 * 1024,
            max_folders: 4096,
            max_coders_per_folder: 8,
            max_entries: 10_000,
            max_pack_streams: 10_000,
            max_coder_properties_size: 4096,
            max_packed_stream_size: 512 * 1024 * 1024,
            max_unpacked_size: 512 * 1024 * 1024,
            max_dictionary_size: 64 * 1024 * 1024,
            max_output_size: 1024 * 1024 * 1024,
        }
    }
}

/// Compression method of a supported 7z folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SevenZMethod {
    /// Method ID `00`: stored bytes.
    Copy,
    /// Method ID `03 01 01`: LZMA1 with a five-byte property block.
    Lzma,
    /// Method ID `21`: LZMA2 with a one-byte dictionary property.
    Lzma2,
}

impl SevenZMethod {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Lzma => "lzma",
            Self::Lzma2 => "lzma2",
        }
    }
}

impl fmt::Display for SevenZMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Kind of a 7z entry as described by FilesInfo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SevenZEntryKind {
    /// Regular file. `has_stream == false` means a zero-length empty file.
    File,
    /// Directory (an empty-stream item that is not marked as an empty file).
    Directory,
    /// Anti-item (deletion marker). Never extract it as a file.
    Anti,
}

/// Parsed metadata for one 7z entry. Data is decoded on demand through
/// [`SevenZArchive::read_entry`] so listing does not allocate file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevenZEntry {
    /// Dense zero-based position in FilesInfo order.
    pub id: EntryId,
    /// Original UTF-16LE code units as little-endian bytes, without the NUL
    /// terminator. This is the raw name representation for policy decisions.
    pub raw_name: Vec<u8>,
    /// Validated UTF-8 decoding of `raw_name`.
    pub name: String,
    pub kind: SevenZEntryKind,
    /// True when the entry consumes a substream; false for directories,
    /// anti-items, and empty regular files.
    pub has_stream: bool,
    /// Uncompressed size in bytes (0 when there is no stream).
    pub size: u64,
    /// Substream CRC-32 when the header defines one. Empty files and
    /// directories have no CRC.
    pub crc32: Option<u32>,
    /// Final coder method of the containing folder; `None` when no stream.
    pub method: Option<SevenZMethod>,
    /// Folder index within the archive for entries with a stream.
    pub folder_index: Option<usize>,
    /// Byte offset of this entry inside the decoded folder output. Entries in
    /// the same folder share one solid decode.
    pub offset_in_folder: u64,
    /// Raw Windows FILETIME (100 ns ticks since 1601-01-01 UTC), if present.
    pub ctime: Option<u64>,
    /// Raw Windows FILETIME, if present.
    pub atime: Option<u64>,
    /// Raw Windows FILETIME, if present.
    pub mtime: Option<u64>,
    /// Raw Windows file attributes, if present.
    pub attributes: Option<u32>,
}

#[derive(Debug, Clone)]
struct ChainStep {
    method: SevenZMethod,
    props: Vec<u8>,
    unpack_size: u64,
}

#[derive(Debug, Clone)]
struct Folder {
    steps: Vec<ChainStep>,
    final_unpack_size: u64,
    crc32: Option<u32>,
    pack_offset: u64,
    pack_size: u64,
    pack_crc32: Option<u32>,
    method: SevenZMethod,
}

#[derive(Debug, Clone)]
struct Substream {
    folder_index: usize,
    offset: u64,
    size: u64,
    crc32: Option<u32>,
}

#[derive(Debug, Clone)]
struct StreamsInfo {
    folders: Vec<Folder>,
    substreams: Vec<Substream>,
}

#[derive(Debug, Clone)]
struct CoderDef {
    method: SevenZMethod,
    props: Vec<u8>,
}

#[derive(Debug, Clone)]
struct FolderDef {
    coders: Vec<CoderDef>,
    order: Vec<usize>,
    unpack_sizes: Vec<u64>,
    final_out_index: usize,
    packed_inputs: Vec<usize>,
    final_unpack_size: u64,
}

#[derive(Debug, Clone)]
struct RawFile {
    raw_name: Vec<u8>,
    name: String,
    has_stream: bool,
    kind: SevenZEntryKind,
    ctime: Option<u64>,
    atime: Option<u64>,
    mtime: Option<u64>,
    attributes: Option<u32>,
}

/// A parsed 7z archive. It borrows nothing: entry metadata and folder
/// descriptions are owned, while packed data is read through the caller's
/// [`ArchiveInput`] on demand.
#[derive(Debug, Clone)]
pub struct SevenZArchive {
    entries: Vec<SevenZEntry>,
    folders: Vec<Folder>,
    limits: SevenZLimits,
}

fn invalid(reason: &'static str, offset: Option<u64>) -> FormatError {
    FormatError::new(FormatErrorKind::InvalidHeader(reason), offset, None)
}

fn limit_error(resource: &'static str, limit: u64, offset: Option<u64>) -> FormatError {
    FormatError::new(
        FormatErrorKind::LimitExceeded { resource, limit },
        offset,
        None,
    )
}

fn invalid_data(reason: &'static str, entry: Option<EntryId>) -> FormatError {
    FormatError::new(FormatErrorKind::InvalidData(reason.to_owned()), None, entry)
}

fn io_error(error: crate::input::InputError) -> FormatError {
    FormatError::new(
        FormatErrorKind::Io {
            offset: error.offset,
            message: error.message,
        },
        Some(error.offset),
        None,
    )
}

fn map_codec_error(error: CodecError, entry: Option<EntryId>) -> FormatError {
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

struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
    origin: Option<u64>,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8], origin: Option<u64>) -> Self {
        Self {
            data,
            position: 0,
            origin,
        }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.position
    }

    fn offset(&self) -> Option<u64> {
        self.origin
            .and_then(|origin| origin.checked_add(self.position as u64))
    }

    fn error(&self, reason: &'static str) -> FormatError {
        invalid(reason, self.offset())
    }

    fn read_u8(&mut self) -> Result<u8, FormatError> {
        let byte = *self
            .data
            .get(self.position)
            .ok_or_else(|| self.error("unexpected end of 7z header"))?;
        self.position += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, count: usize) -> Result<&'a [u8], FormatError> {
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

    fn read_u32(&mut self) -> Result<u32, FormatError> {
        let bytes = self.read_exact(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, FormatError> {
        let bytes = self.read_exact(8)?;
        let mut value = [0u8; 8];
        value.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    }

    /// 7z variable-length UINT64 encoding.
    fn read_number(&mut self) -> Result<u64, FormatError> {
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

    fn skip(&mut self, count: u64) -> Result<(), FormatError> {
        let count = usize::try_from(count)
            .map_err(|_| self.error("7z header field length does not fit the address space"))?;
        self.read_exact(count).map(|_| ())
    }
}

fn read_bool_vector(cur: &mut Cursor<'_>, count: usize) -> Result<Vec<bool>, FormatError> {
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

fn read_bool_vector2(cur: &mut Cursor<'_>, count: usize) -> Result<Vec<bool>, FormatError> {
    let all_defined = cur.read_u8()?;
    if all_defined == 0 {
        read_bool_vector(cur, count)
    } else {
        Ok(vec![true; count])
    }
}

fn read_digests(cur: &mut Cursor<'_>, count: usize) -> Result<Vec<Option<u32>>, FormatError> {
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

fn validate_coder_props(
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

fn parse_folder(cur: &mut Cursor<'_>, limits: &SevenZLimits) -> Result<FolderDef, FormatError> {
    let num_coders = cur.read_number()?;
    if num_coders == 0 {
        return Err(cur.error("7z folder has no coders"));
    }
    if num_coders > limits.max_coders_per_folder as u64 {
        return Err(limit_error(
            "7z coders per folder",
            limits.max_coders_per_folder as u64,
            cur.offset(),
        ));
    }
    let num_coders = usize::try_from(num_coders)
        .map_err(|_| cur.error("7z coder count does not fit the address space"))?;
    let mut coders = Vec::with_capacity(num_coders);
    let mut total_in = 0usize;
    let mut total_out = 0usize;

    for _ in 0..num_coders {
        let flags = cur.read_u8()?;
        if flags & 0xC0 != 0 {
            if flags & 0x80 != 0 {
                return Err(FormatError::new(
                    FormatErrorKind::UnsupportedFeature(
                        "7z alternative coder methods are not supported",
                    ),
                    cur.offset(),
                    None,
                ));
            }
            return Err(cur.error("reserved 7z coder flag bits are set"));
        }
        let id_size = usize::from(flags & 0x0F);
        if id_size == 0 || id_size > 15 {
            return Err(cur.error("invalid 7z coder id size"));
        }
        let id = cur.read_exact(id_size)?;
        let method = match id {
            [0x00] => SevenZMethod::Copy,
            [0x03, 0x01, 0x01] => SevenZMethod::Lzma,
            [0x21] => SevenZMethod::Lzma2,
            [0x06, 0xF1, 0x07, 0x01] => {
                return Err(FormatError::new(
                    FormatErrorKind::Encrypted,
                    cur.offset(),
                    None,
                ));
            }
            other => {
                return Err(FormatError::new(
                    FormatErrorKind::UnsupportedMethod(other.to_vec()),
                    cur.offset(),
                    None,
                ));
            }
        };

        if flags & 0x10 != 0 {
            let inputs = cur.read_number()?;
            let outputs = cur.read_number()?;
            if inputs == 0 || outputs == 0 || inputs > 64 || outputs > 64 {
                return Err(cur.error("unsupported 7z coder stream counts"));
            }
            if inputs != 1 || outputs != 1 {
                return Err(FormatError::new(
                    FormatErrorKind::UnsupportedFeature(
                        "7z coders with multiple input or output streams are not supported",
                    ),
                    cur.offset(),
                    None,
                ));
            }
        }

        let props = if flags & 0x20 != 0 {
            let size = cur.read_number()?;
            if size > limits.max_coder_properties_size {
                return Err(limit_error(
                    "7z coder properties size",
                    limits.max_coder_properties_size,
                    cur.offset(),
                ));
            }
            let size = usize::try_from(size)
                .map_err(|_| cur.error("7z coder property size does not fit"))?;
            cur.read_exact(size)?.to_vec()
        } else {
            Vec::new()
        };
        validate_coder_props(method, &props, limits, cur.offset())?;

        total_in = total_in
            .checked_add(1)
            .ok_or_else(|| cur.error("7z coder input count overflows"))?;
        total_out = total_out
            .checked_add(1)
            .ok_or_else(|| cur.error("7z coder output count overflows"))?;
        if total_in > 64 || total_out > 64 {
            return Err(cur.error("too many coder streams in 7z folder"));
        }
        coders.push(CoderDef { method, props });
    }

    // All supported coders are simple (one input, one output), so global
    // input/output stream indices coincide with coder indices.
    let num_bind_pairs = total_out
        .checked_sub(1)
        .ok_or_else(|| cur.error("7z folder has no output stream"))?;
    let mut bound_in = vec![false; total_in];
    let mut bound_out = vec![false; total_out];
    let mut next_in_for_out: Vec<Option<usize>> = vec![None; total_out];
    for _ in 0..num_bind_pairs {
        let in_index = cur.read_number()?;
        let out_index = cur.read_number()?;
        if in_index >= total_in as u64 || out_index >= total_out as u64 {
            return Err(cur.error("7z bind pair index is out of range"));
        }
        let in_index = in_index as usize;
        let out_index = out_index as usize;
        if bound_in[in_index] || bound_out[out_index] {
            return Err(cur.error("duplicate 7z bind pair index"));
        }
        bound_in[in_index] = true;
        bound_out[out_index] = true;
        next_in_for_out[out_index] = Some(in_index);
    }

    let num_packed = total_in
        .checked_sub(num_bind_pairs)
        .ok_or_else(|| cur.error("invalid 7z packed stream count"))?;
    if num_packed == 0 || num_packed > total_in {
        return Err(cur.error("invalid 7z packed stream count"));
    }
    let mut packed_inputs = Vec::with_capacity(num_packed);
    if num_packed > 1 {
        let mut seen = vec![false; total_in];
        for _ in 0..num_packed {
            let index = cur.read_number()?;
            if index >= total_in as u64 {
                return Err(cur.error("7z packed stream index is out of range"));
            }
            let index = index as usize;
            if seen[index] || bound_in[index] {
                return Err(cur.error("invalid or duplicate 7z packed stream index"));
            }
            seen[index] = true;
            packed_inputs.push(index);
        }
        for (index, &is_bound) in bound_in.iter().enumerate() {
            if !is_bound && !seen[index] {
                return Err(cur.error("missing 7z packed stream index"));
            }
        }
    } else {
        let mut found = None;
        for (index, &is_bound) in bound_in.iter().enumerate() {
            if !is_bound {
                if found.is_some() {
                    return Err(cur.error("ambiguous 7z packed stream input"));
                }
                found = Some(index);
            }
        }
        packed_inputs.push(found.ok_or_else(|| cur.error("missing 7z packed stream input"))?);
    }

    let mut unbound_outputs = Vec::new();
    for (index, &is_bound) in bound_out.iter().enumerate() {
        if !is_bound {
            unbound_outputs.push(index);
        }
    }
    if unbound_outputs.len() != 1 {
        return Err(cur.error("7z folder must have exactly one unbound output"));
    }
    let final_out_index = unbound_outputs[0];

    if packed_inputs.len() != 1 {
        return Err(FormatError::new(
            FormatErrorKind::UnsupportedFeature(
                "7z folders with multiple packed streams are not supported",
            ),
            cur.offset(),
            None,
        ));
    }
    // Every supported coder is simple, so input index == coder index and the
    // unbound final output index identifies the last coder in the chain.
    let mut order = Vec::with_capacity(num_coders);
    let mut visited = vec![false; num_coders];
    let mut current_input = packed_inputs[0];
    loop {
        if current_input >= num_coders {
            return Err(FormatError::new(
                FormatErrorKind::UnsupportedFeature(
                    "7z complex coder stream layouts are not supported",
                ),
                cur.offset(),
                None,
            ));
        }
        if visited[current_input] {
            return Err(cur.error("7z folder coder graph contains a cycle"));
        }
        visited[current_input] = true;
        order.push(current_input);
        let output_index = current_input;
        if output_index == final_out_index {
            break;
        }
        current_input = next_in_for_out[output_index]
            .ok_or_else(|| cur.error("7z folder has a dangling coder output"))?;
    }
    if order.len() != num_coders {
        return Err(cur.error("7z folder coder graph is not a single chain"));
    }

    Ok(FolderDef {
        coders,
        order,
        unpack_sizes: Vec::new(),
        final_out_index,
        packed_inputs,
        final_unpack_size: 0,
    })
}

fn parse_unpack_info(
    cur: &mut Cursor<'_>,
    limits: &SevenZLimits,
    max_folder_unpack: u64,
) -> Result<(Vec<FolderDef>, Vec<Option<u32>>), FormatError> {
    let id = cur.read_u8()?;
    if id != NID_FOLDER {
        return Err(cur.error("missing 7z folder list"));
    }
    let num_folders = cur.read_number()?;
    if num_folders > limits.max_folders as u64 {
        return Err(limit_error(
            "7z folders",
            limits.max_folders as u64,
            cur.offset(),
        ));
    }
    let num_folders = usize::try_from(num_folders)
        .map_err(|_| cur.error("7z folder count does not fit the address space"))?;
    let external = cur.read_u8()?;
    if external != 0 {
        return Err(FormatError::new(
            FormatErrorKind::UnsupportedFeature("external 7z folder definitions are not supported"),
            cur.offset(),
            None,
        ));
    }
    let mut folders = Vec::with_capacity(num_folders);
    for _ in 0..num_folders {
        folders.push(parse_folder(cur, limits)?);
    }

    let id = cur.read_u8()?;
    if id != NID_CODERS_UNPACK_SIZE {
        return Err(cur.error("missing 7z coder unpack sizes"));
    }
    for folder in &mut folders {
        let mut unpack_sizes = Vec::with_capacity(folder.coders.len());
        for _ in 0..folder.coders.len() {
            let size = cur.read_number()?;
            if size > max_folder_unpack {
                return Err(limit_error(
                    "7z unpacked size",
                    max_folder_unpack,
                    cur.offset(),
                ));
            }
            unpack_sizes.push(size);
        }
        let final_size = unpack_sizes
            .get(folder.final_out_index)
            .copied()
            .ok_or_else(|| cur.error("7z folder final output index is invalid"))?;
        folder.unpack_sizes = unpack_sizes;
        folder.final_unpack_size = final_size;
    }

    let mut next = cur.read_u8()?;
    let mut folder_crcs = vec![None; num_folders];
    if next == NID_CRC {
        folder_crcs = read_digests(cur, num_folders)?;
        next = cur.read_u8()?;
    }
    if next != NID_END {
        return Err(cur.error("unexpected property in 7z unpack info"));
    }
    Ok((folders, folder_crcs))
}

fn parse_streams_info(
    cur: &mut Cursor<'_>,
    limits: &SevenZLimits,
    data_limit: u64,
    max_folder_unpack: u64,
) -> Result<StreamsInfo, FormatError> {
    let mut pack_pos: Option<u64> = None;
    let mut pack_sizes: Vec<u64> = Vec::new();
    let mut pack_crcs: Vec<Option<u32>> = Vec::new();
    let mut folder_defs: Vec<FolderDef> = Vec::new();
    let mut folder_crcs: Vec<Option<u32>> = Vec::new();

    let mut id = cur.read_u8()?;
    if id == NID_PACK_INFO {
        let position = cur.read_number()?;
        let num_pack_streams = cur.read_number()?;
        if num_pack_streams > limits.max_pack_streams as u64 {
            return Err(limit_error(
                "7z packed streams",
                limits.max_pack_streams as u64,
                cur.offset(),
            ));
        }
        let count = usize::try_from(num_pack_streams)
            .map_err(|_| cur.error("7z packed stream count does not fit"))?;
        if count > cur.remaining() {
            return Err(cur.error("7z packed stream count exceeds the header size"));
        }
        let mut sizes: Option<Vec<u64>> = None;
        let mut crcs: Option<Vec<Option<u32>>> = None;
        loop {
            let property = cur.read_u8()?;
            match property {
                NID_END => break,
                NID_SIZE => {
                    if sizes.is_some() {
                        return Err(cur.error("duplicate 7z packed stream sizes"));
                    }
                    if crcs.is_some() {
                        return Err(cur.error("7z packed stream sizes follow digests"));
                    }
                    let mut values = Vec::with_capacity(count);
                    for _ in 0..count {
                        values.push(cur.read_number()?);
                    }
                    sizes = Some(values);
                }
                NID_CRC => {
                    if crcs.is_some() {
                        return Err(cur.error("duplicate 7z packed stream digests"));
                    }
                    if sizes.is_none() {
                        return Err(cur.error("7z packed stream digests precede sizes"));
                    }
                    crcs = Some(read_digests(cur, count)?);
                }
                _ => return Err(cur.error("unexpected property in 7z pack info")),
            }
        }
        let sizes = sizes.ok_or_else(|| cur.error("missing 7z packed stream sizes"))?;
        let crcs = crcs.unwrap_or_else(|| vec![None; count]);
        pack_pos = Some(position);
        pack_sizes = sizes;
        pack_crcs = crcs;
        id = cur.read_u8()?;
    }

    if id == NID_UNPACK_INFO {
        if pack_pos.is_none() {
            return Err(cur.error("7z unpack info appears without pack info"));
        }
        let (folders, crcs) = parse_unpack_info(cur, limits, max_folder_unpack)?;
        folder_defs = folders;
        folder_crcs = crcs;
        id = cur.read_u8()?;
    }

    let num_folders = folder_defs.len();
    if num_folders > 0 && pack_pos.is_none() {
        return Err(cur.error("7z folders appear without pack info"));
    }

    let mut num_substreams: Vec<u64> = vec![1; num_folders];
    let mut sizes: Option<Vec<u64>> = None;
    let mut sub_crcs: Option<Vec<Option<u32>>> = None;

    if id == NID_SUB_STREAMS_INFO {
        let mut next = cur.read_u8()?;
        if next == NID_NUM_UNPACK_STREAM {
            let mut total: u64 = 0;
            let mut values = Vec::with_capacity(num_folders);
            for _ in 0..num_folders {
                let value = cur.read_number()?;
                total = total
                    .checked_add(value)
                    .ok_or_else(|| cur.error("7z substream count overflows"))?;
                if total > limits.max_entries as u64 {
                    return Err(limit_error(
                        "7z substreams",
                        limits.max_entries as u64,
                        cur.offset(),
                    ));
                }
                values.push(value);
            }
            num_substreams = values;
            next = cur.read_u8()?;
        }

        let mut all_sizes = Vec::new();
        let mut total_count: u64 = 0;
        if next == NID_SIZE {
            for (folder_index, folder) in folder_defs.iter().enumerate() {
                let count = num_substreams[folder_index];
                if count == 0 {
                    continue;
                }
                let mut sum: u64 = 0;
                for _ in 1..count {
                    let size = cur.read_number()?;
                    sum = sum
                        .checked_add(size)
                        .ok_or_else(|| cur.error("7z substream sizes overflow"))?;
                    if sum > folder.final_unpack_size {
                        return Err(cur.error("7z substream sizes exceed the folder unpack size"));
                    }
                    all_sizes.push(size);
                }
                let last = folder
                    .final_unpack_size
                    .checked_sub(sum)
                    .ok_or_else(|| cur.error("7z substream sizes exceed the folder unpack size"))?;
                all_sizes.push(last);
                total_count = total_count
                    .checked_add(count)
                    .ok_or_else(|| cur.error("7z substream count overflows"))?;
                if total_count > limits.max_entries as u64 {
                    return Err(limit_error(
                        "7z substreams",
                        limits.max_entries as u64,
                        cur.offset(),
                    ));
                }
            }
            next = cur.read_u8()?;
        } else {
            for (folder_index, folder) in folder_defs.iter().enumerate() {
                let count = num_substreams[folder_index];
                if count > 1 {
                    return Err(cur.error(
                        "missing 7z substream sizes for a folder with multiple substreams",
                    ));
                }
                if count == 1 {
                    all_sizes.push(folder.final_unpack_size);
                }
            }
            if all_sizes.len() > limits.max_entries {
                return Err(limit_error(
                    "7z substreams",
                    limits.max_entries as u64,
                    cur.offset(),
                ));
            }
        }
        sizes = Some(all_sizes);

        if next == NID_CRC {
            let mut num_digests = 0usize;
            for (folder_index, &count) in num_substreams.iter().enumerate() {
                let inherited =
                    count == 1 && folder_crcs.get(folder_index).copied().flatten().is_some();
                if !inherited {
                    num_digests = num_digests
                        .checked_add(usize::try_from(count).unwrap_or(usize::MAX))
                        .ok_or_else(|| cur.error("7z substream digest count overflows"))?;
                }
            }
            sub_crcs = Some(read_digests(cur, num_digests)?);
            next = cur.read_u8()?;
        }
        if next != NID_END {
            return Err(cur.error("unexpected property in 7z substreams info"));
        }
        id = cur.read_u8()?;
    }

    if id != NID_END {
        return Err(cur.error("unexpected property in 7z streams info"));
    }

    let sizes = sizes.unwrap_or_else(|| {
        folder_defs
            .iter()
            .map(|folder| folder.final_unpack_size)
            .collect()
    });
    if sizes.len() > limits.max_entries {
        return Err(limit_error(
            "7z substreams",
            limits.max_entries as u64,
            cur.offset(),
        ));
    }

    let mut crcs: Vec<Option<u32>> = vec![None; sizes.len()];
    {
        let mut index = 0usize;
        for (folder_index, &count) in num_substreams.iter().enumerate() {
            if count == 1 {
                if let Some(crc) = folder_crcs.get(folder_index).copied().flatten() {
                    crcs[index] = Some(crc);
                }
            }
            index += count as usize;
        }
    }
    if let Some(raw_digests) = sub_crcs {
        let mut digest_index = 0usize;
        let mut index = 0usize;
        for (folder_index, &count) in num_substreams.iter().enumerate() {
            let inherited =
                count == 1 && folder_crcs.get(folder_index).copied().flatten().is_some();
            if inherited {
                index += 1;
                continue;
            }
            for _ in 0..count {
                crcs[index] = raw_digests.get(digest_index).copied().flatten();
                digest_index += 1;
                index += 1;
            }
        }
        if digest_index != raw_digests.len() {
            return Err(cur.error("7z substream digest count mismatch"));
        }
    }

    // Compute absolute packed stream offsets relative to the end of the
    // signature header and require them to stay before the next header.
    let mut pack_offsets = Vec::with_capacity(pack_sizes.len());
    if let Some(position) = pack_pos {
        let mut absolute = BASE_OFFSET
            .checked_add(position)
            .ok_or_else(|| cur.error("7z pack position overflows"))?;
        if absolute > data_limit {
            return Err(invalid(
                "7z packed data area starts beyond the next header",
                None,
            ));
        }
        for &size in &pack_sizes {
            let end = absolute
                .checked_add(size)
                .ok_or_else(|| cur.error("7z packed stream range overflows"))?;
            if end > data_limit {
                return Err(invalid(
                    "7z packed stream extends beyond the packed data area",
                    None,
                ));
            }
            pack_offsets.push(absolute);
            absolute = end;
        }
    }

    let mut pack_cursor = 0usize;
    let mut folders = Vec::with_capacity(num_folders);
    for (folder_index, definition) in folder_defs.iter().enumerate() {
        let needed = definition.packed_inputs.len();
        if needed != 1 {
            return Err(FormatError::new(
                FormatErrorKind::UnsupportedFeature(
                    "7z folders with multiple packed streams are not supported",
                ),
                cur.offset(),
                None,
            ));
        }
        if pack_cursor >= pack_sizes.len() {
            return Err(cur.error("7z folder references a missing packed stream"));
        }
        let pack_size = pack_sizes[pack_cursor];
        if pack_size > limits.max_packed_stream_size {
            return Err(limit_error(
                "7z packed stream size",
                limits.max_packed_stream_size,
                cur.offset(),
            ));
        }
        let steps = definition
            .order
            .iter()
            .map(|&coder_index| ChainStep {
                method: definition.coders[coder_index].method,
                props: definition.coders[coder_index].props.clone(),
                unpack_size: definition.unpack_sizes[coder_index],
            })
            .collect::<Vec<_>>();
        let method = steps
            .last()
            .map(|step| step.method)
            .ok_or_else(|| cur.error("7z folder has no coders"))?;
        folders.push(Folder {
            steps,
            final_unpack_size: definition.final_unpack_size,
            crc32: folder_crcs.get(folder_index).copied().flatten(),
            pack_offset: pack_offsets[pack_cursor],
            pack_size,
            pack_crc32: pack_crcs.get(pack_cursor).copied().flatten(),
            method,
        });
        pack_cursor += needed;
    }
    if pack_cursor != pack_sizes.len() {
        return Err(cur.error("7z packed stream count does not match folders"));
    }

    let mut substreams = Vec::with_capacity(sizes.len());
    let mut size_index = 0usize;
    for (folder_index, definition) in folder_defs.iter().enumerate() {
        let count = num_substreams[folder_index] as usize;
        let mut offset = 0u64;
        for _ in 0..count {
            let size = sizes[size_index];
            substreams.push(Substream {
                folder_index,
                offset,
                size,
                crc32: crcs[size_index],
            });
            offset = offset
                .checked_add(size)
                .ok_or_else(|| cur.error("7z substream offset overflows"))?;
            size_index += 1;
        }
        if count > 0 && offset != definition.final_unpack_size {
            return Err(cur.error("7z substream sizes do not sum to the folder unpack size"));
        }
    }

    Ok(StreamsInfo {
        folders,
        substreams,
    })
}

fn read_time_vector(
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

fn read_attributes_vector(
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

fn decode_utf16le_name(raw: &[u8]) -> Result<String, FormatError> {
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

fn parse_files_info(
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

fn parse_plain_header(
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

fn decode_folder(
    input: &dyn ArchiveInput,
    folder: &Folder,
    limits: &SevenZLimits,
    output_budget: u64,
) -> Result<Vec<u8>, FormatError> {
    let final_size = folder.final_unpack_size;
    if final_size > output_budget {
        return Err(limit_error("output", output_budget, None));
    }
    if folder.pack_size > limits.max_packed_stream_size {
        return Err(limit_error(
            "7z packed stream size",
            limits.max_packed_stream_size,
            Some(folder.pack_offset),
        ));
    }
    let pack_length = usize::try_from(folder.pack_size).map_err(|_| {
        invalid(
            "7z packed stream size does not fit the address space",
            Some(folder.pack_offset),
        )
    })?;
    let mut packed = vec![0u8; pack_length];
    input
        .read_exact_at(folder.pack_offset, &mut packed)
        .map_err(io_error)?;
    if let Some(expected) = folder.pack_crc32 {
        let actual = crc32(&packed);
        if actual != expected {
            return Err(FormatError::new(
                FormatErrorKind::ChecksumMismatch { expected, actual },
                Some(folder.pack_offset),
                None,
            ));
        }
    }

    let mut remaining_budget = output_budget;
    let mut current = packed;
    for step in &folder.steps {
        let expected = step.unpack_size;
        if expected > remaining_budget {
            return Err(limit_error("output", output_budget, None));
        }
        let lzma_limits = LzmaLimits {
            max_dictionary_size: limits.max_dictionary_size,
            max_output_size: remaining_budget,
        };
        let output = match step.method {
            SevenZMethod::Copy => {
                if current.len() as u64 != expected {
                    return Err(invalid_data(
                        "Copy stream length does not match its declared unpacked size",
                        None,
                    ));
                }
                current
            }
            SevenZMethod::Lzma => {
                lzma::decompress_lzma(&current, &step.props, expected, lzma_limits)
                    .map_err(|error| map_codec_error(error, None))?
            }
            SevenZMethod::Lzma2 => {
                let property = *step
                    .props
                    .first()
                    .ok_or_else(|| invalid("missing 7z LZMA2 coder property", None))?;
                lzma::decompress_lzma2(&current, property, expected, lzma_limits)
                    .map_err(|error| map_codec_error(error, None))?
            }
        };
        if output.len() as u64 != expected {
            return Err(invalid_data(
                "decoded size does not match the declared unpacked size",
                None,
            ));
        }
        remaining_budget -= expected;
        current = output;
    }

    if current.len() as u64 != final_size {
        return Err(invalid_data(
            "folder output size does not match its declared unpacked size",
            None,
        ));
    }
    if let Some(expected) = folder.crc32 {
        let actual = crc32(&current);
        if actual != expected {
            return Err(FormatError::new(
                FormatErrorKind::ChecksumMismatch { expected, actual },
                None,
                None,
            ));
        }
    }
    Ok(current)
}

impl SevenZArchive {
    /// Opens and fully validates the 7z header without decoding file data.
    ///
    /// `input` must be a complete single-volume archive. Unsupported coders,
    /// encryption, malformed structures, and limit violations fail here.
    pub fn open(input: &dyn ArchiveInput, limits: &SevenZLimits) -> Result<Self, FormatError> {
        let file_length = input.len();
        if file_length < SIGNATURE_HEADER_SIZE {
            return Err(invalid(
                "input is too short for a 7z signature header",
                Some(0),
            ));
        }
        let mut signature = [0u8; 32];
        input.read_exact_at(0, &mut signature).map_err(io_error)?;
        if &signature[..6] != SIGNATURE {
            return Err(invalid("missing 7z signature", Some(0)));
        }
        if signature[6] != 0 || signature[7] > 4 {
            return Err(invalid("unsupported 7z format version", Some(6)));
        }
        let stored_start_crc =
            u32::from_le_bytes([signature[8], signature[9], signature[10], signature[11]]);
        let actual_start_crc = crc32(&signature[12..32]);
        if stored_start_crc != actual_start_crc {
            return Err(FormatError::new(
                FormatErrorKind::ChecksumMismatch {
                    expected: stored_start_crc,
                    actual: actual_start_crc,
                },
                Some(8),
                None,
            ));
        }
        let next_header_offset = u64::from_le_bytes([
            signature[12],
            signature[13],
            signature[14],
            signature[15],
            signature[16],
            signature[17],
            signature[18],
            signature[19],
        ]);
        let next_header_size = u64::from_le_bytes([
            signature[20],
            signature[21],
            signature[22],
            signature[23],
            signature[24],
            signature[25],
            signature[26],
            signature[27],
        ]);
        let next_header_crc =
            u32::from_le_bytes([signature[28], signature[29], signature[30], signature[31]]);

        if next_header_size > limits.max_header_size {
            return Err(limit_error(
                "7z header size",
                limits.max_header_size,
                Some(20),
            ));
        }
        if next_header_size == 0 {
            if next_header_offset != 0 || next_header_crc != 0 {
                return Err(invalid(
                    "empty 7z next header has a non-zero offset or CRC",
                    Some(12),
                ));
            }
            return Ok(Self {
                entries: Vec::new(),
                folders: Vec::new(),
                limits: limits.clone(),
            });
        }

        let header_start = BASE_OFFSET
            .checked_add(next_header_offset)
            .ok_or_else(|| invalid("7z next header offset overflows", Some(12)))?;
        let header_end = header_start
            .checked_add(next_header_size)
            .ok_or_else(|| invalid("7z next header size overflows", Some(20)))?;
        if header_end > file_length {
            return Err(FormatError::new(
                FormatErrorKind::MissingVolume,
                Some(header_start),
                None,
            ));
        }
        let header_length = usize::try_from(next_header_size)
            .map_err(|_| invalid("7z header size does not fit the address space", Some(20)))?;
        let mut header = vec![0u8; header_length];
        input
            .read_exact_at(header_start, &mut header)
            .map_err(io_error)?;
        let actual_header_crc = crc32(&header);
        if actual_header_crc != next_header_crc {
            return Err(FormatError::new(
                FormatErrorKind::ChecksumMismatch {
                    expected: next_header_crc,
                    actual: actual_header_crc,
                },
                Some(header_start),
                None,
            ));
        }

        let data_limit = header_start;
        match header[0] {
            NID_HEADER => {
                let (entries, folders) =
                    parse_plain_header(&header, Some(header_start), data_limit, limits)?;
                Ok(Self {
                    entries,
                    folders,
                    limits: limits.clone(),
                })
            }
            NID_ENCODED_HEADER => {
                let mut cursor = Cursor::new(&header[1..], header_start.checked_add(1));
                let streams = parse_streams_info(
                    &mut cursor,
                    limits,
                    data_limit,
                    limits.max_header_unpacked,
                )?;
                if cursor.remaining() != 0 {
                    return Err(cursor.error("trailing bytes after encoded 7z header streams info"));
                }
                if streams.folders.is_empty() {
                    return Ok(Self {
                        entries: Vec::new(),
                        folders: Vec::new(),
                        limits: limits.clone(),
                    });
                }
                if streams.folders.len() != 1 {
                    return Err(invalid(
                        "encoded 7z header must contain exactly one folder",
                        Some(header_start),
                    ));
                }
                let decoded = decode_folder(
                    input,
                    &streams.folders[0],
                    limits,
                    limits.max_header_unpacked,
                )
                .map_err(|mut error| {
                    if error.offset.is_none() {
                        error.offset = Some(header_start);
                    }
                    error
                })?;
                if decoded.len() as u64 > limits.max_header_unpacked {
                    return Err(limit_error(
                        "7z decoded header size",
                        limits.max_header_unpacked,
                        Some(header_start),
                    ));
                }
                if decoded.first() != Some(&NID_HEADER) {
                    return Err(invalid(
                        "decoded 7z header does not start with kHeader",
                        Some(header_start),
                    ));
                }
                let (entries, folders) = parse_plain_header(&decoded, None, data_limit, limits)?;
                Ok(Self {
                    entries,
                    folders,
                    limits: limits.clone(),
                })
            }
            _ => Err(invalid("unknown 7z next header type", Some(header_start))),
        }
    }

    pub fn entries(&self) -> &[SevenZEntry] {
        &self.entries
    }

    pub fn entry(&self, id: EntryId) -> Option<&SevenZEntry> {
        self.entries.get(id.0 as usize)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn limits(&self) -> &SevenZLimits {
        &self.limits
    }

    pub fn folder_count(&self) -> usize {
        self.folders.len()
    }

    /// Declared unpacked size of a folder, used for planning solid decodes.
    pub fn folder_unpacked_size(&self, folder_index: usize) -> Option<u64> {
        self.folders
            .get(folder_index)
            .map(|folder| folder.final_unpack_size)
    }

    /// Decodes a whole folder with the default per-call output budget.
    /// Packed, folder, and (for solid folders) all substream bytes are
    /// produced; individual substream CRCs are checked by `read_entry`.
    pub fn decode_folder(
        &self,
        input: &dyn ArchiveInput,
        folder_index: usize,
    ) -> Result<Vec<u8>, FormatError> {
        self.decode_folder_with_budget(input, folder_index, self.limits.max_output_size)
    }

    /// Decodes a whole folder with an explicit output budget. The budget is
    /// charged for every coder output stage and must cover the whole folder,
    /// even when only one entry of a solid folder is wanted.
    pub fn decode_folder_with_budget(
        &self,
        input: &dyn ArchiveInput,
        folder_index: usize,
        output_budget: u64,
    ) -> Result<Vec<u8>, FormatError> {
        let folder = self
            .folders
            .get(folder_index)
            .ok_or_else(|| invalid("unknown 7z folder index", None))?;
        decode_folder(input, folder, &self.limits, output_budget)
    }

    /// Reads and verifies one entry with the default output budget.
    pub fn read_entry(
        &self,
        input: &dyn ArchiveInput,
        id: EntryId,
    ) -> Result<Vec<u8>, FormatError> {
        self.read_entry_with_budget(input, id, self.limits.max_output_size)
    }

    /// Reads and verifies one entry. Directories, anti-items, and empty
    /// regular files return an empty vector. Entries in a solid folder decode
    /// the entire folder (charged against `output_budget`) and then verify the
    /// folder CRC, the requested substream CRC, and return only that entry.
    pub fn read_entry_with_budget(
        &self,
        input: &dyn ArchiveInput,
        id: EntryId,
        output_budget: u64,
    ) -> Result<Vec<u8>, FormatError> {
        let entry = self.entry(id).ok_or_else(|| {
            FormatError::new(
                FormatErrorKind::InvalidHeader("unknown 7z entry id"),
                None,
                Some(id),
            )
        })?;
        if !entry.has_stream || entry.kind != SevenZEntryKind::File {
            return Ok(Vec::new());
        }
        let folder_index = entry.folder_index.ok_or_else(|| {
            FormatError::new(
                FormatErrorKind::InvalidData("7z file entry has no folder".to_owned()),
                None,
                Some(id),
            )
        })?;
        let folder = self.folders.get(folder_index).ok_or_else(|| {
            FormatError::new(
                FormatErrorKind::InvalidData("7z entry references a missing folder".to_owned()),
                None,
                Some(id),
            )
        })?;
        if folder.final_unpack_size > output_budget {
            return Err(FormatError::new(
                FormatErrorKind::LimitExceeded {
                    resource: "output",
                    limit: output_budget,
                },
                None,
                Some(id),
            ));
        }
        let full =
            decode_folder(input, folder, &self.limits, output_budget).map_err(|mut error| {
                error.entry = Some(id);
                error
            })?;
        let start = usize::try_from(entry.offset_in_folder).map_err(|_| {
            FormatError::new(
                FormatErrorKind::InvalidData(
                    "7z entry offset does not fit the address space".to_owned(),
                ),
                None,
                Some(id),
            )
        })?;
        let length = usize::try_from(entry.size).map_err(|_| {
            FormatError::new(
                FormatErrorKind::InvalidData(
                    "7z entry size does not fit the address space".to_owned(),
                ),
                None,
                Some(id),
            )
        })?;
        let end = start.checked_add(length).ok_or_else(|| {
            FormatError::new(
                FormatErrorKind::InvalidData("7z entry range overflows".to_owned()),
                None,
                Some(id),
            )
        })?;
        let slice = full.get(start..end).ok_or_else(|| {
            FormatError::new(
                FormatErrorKind::InvalidData(
                    "7z entry range lies outside its folder output".to_owned(),
                ),
                None,
                Some(id),
            )
        })?;
        if let Some(expected) = entry.crc32 {
            let actual = crc32(slice);
            if actual != expected {
                return Err(FormatError::new(
                    FormatErrorKind::ChecksumMismatch { expected, actual },
                    None,
                    Some(id),
                ));
            }
        }
        Ok(slice.to_vec())
    }
}
