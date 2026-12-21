//! Single-volume, unencrypted 7z archive reader.
//!
//! Supported coder subset: Copy (store), LZMA1 and LZMA2, including solid
//! folders, multi-substream folders and encoded (compressed) headers, plus the
//! BCJ/ARM/ARMThumb/PowerPC/SPARC/IA64/Delta filters, bzip2, Deflate, Zstd and
//! the multi-input BCJ2 x86 converter. Other coders (7zAES, PPMd, ...) and
//! encrypted headers are rejected explicitly. Multi-volume archives are not supported;
//! a split first volume or a truncated input fails with
//! [`FormatErrorKind::MissingVolume`].
//!
//! The parser validates every offset and size with checked arithmetic and
//! applies [`SevenZLimits`] before allocating header, folder, or stream
//! storage. Entry names are kept as their original UTF-16LE bytes (without
//! the NUL terminator) and also decoded to a validated UTF-8 `String`. No
//! file-system access or path policy is performed here.

use std::fmt;
use std::sync::Arc;

use arcty_codecs::crc32::crc32;
use arcty_codecs::lzma::{self, LzmaLimits, LzmaProperties};
use arcty_codecs::CodecError;

use crate::error::{FormatError, FormatErrorKind};
use crate::input::ArchiveInput;
use crate::zip::EntryId;

mod decode;
mod parser;
mod streams;
use decode::decode_folder;
use parser::{invalid, io_error, limit_error, parse_plain_header, Cursor};
use streams::parse_streams_info;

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
    /// Optional Zstandard dictionary for 7z Zstd folders.
    pub zstd_dictionary: Option<Arc<Vec<u8>>>,
    /// Optional password bytes (UTF-16LE) for 7zAES encrypted folders.
    pub password: Option<Vec<u8>>,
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
            zstd_dictionary: None,
            password: None,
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
    /// Method ID `03 03 01 03`: x86 BCJ branch filter.
    BcjX86,
    /// Method ID `03 03 01 1b`: x86 BCJ2 converter with four input streams.
    Bcj2,
    BcjArm,
    BcjArmThumb,
    BcjPowerPc,
    BcjSparc,
    BcjIa64,
    /// Method ID `03`: delta filter with a one-byte distance property.
    Delta,
    /// Method ID `06 f1 07 01`: AES-256-CBC with SHA-256 key derivation.
    Aes,
    /// Method ID `03 04 01`: PPMd variant H.
    Ppmd,
    /// Method ID `04 02 02`: bzip2.
    Bzip2,
    /// Method ID `04 01 08`: raw Deflate.
    Deflate,
    /// Method ID `04 f7 11 01`: Zstandard.
    Zstd,
}

impl SevenZMethod {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Lzma => "lzma",
            Self::Lzma2 => "lzma2",
            Self::BcjX86 => "bcj-x86",
            Self::Bcj2 => "bcj2",
            Self::BcjArm => "bcj-arm",
            Self::BcjArmThumb => "bcj-armthumb",
            Self::BcjPowerPc => "bcj-powerpc",
            Self::BcjSparc => "bcj-sparc",
            Self::BcjIa64 => "bcj-ia64",
            Self::Delta => "delta",
            Self::Aes => "aes256sha256",
            Self::Ppmd => "ppmd",
            Self::Bzip2 => "bzip2",
            Self::Deflate => "deflate",
            Self::Zstd => "zstd",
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
struct PackedStream {
    offset: u64,
    size: u64,
    crc32: Option<u32>,
}

#[derive(Debug, Clone)]
struct FolderCoder {
    method: SevenZMethod,
    props: Vec<u8>,
    /// Global input-stream index of this coder's first input.
    input_base: usize,
    /// Number of input streams (1 for simple coders, 4 for BCJ2).
    input_count: usize,
    /// Declared size of this coder's single output stream.
    unpack_size: u64,
}

#[derive(Debug, Clone)]
struct Folder {
    coders: Vec<FolderCoder>,
    /// For each global input stream, the coder output index bound to it, or
    /// `None` when the input is a packed stream.
    input_sources: Vec<Option<usize>>,
    /// Global input indices of the folder's packed streams, in pack order.
    packed_inputs: Vec<usize>,
    /// Packed streams in the same order as `packed_inputs`.
    packs: Vec<PackedStream>,
    /// Coder index whose output is the folder output (outputs are 1:1 with
    /// coders because every supported coder has exactly one output stream).
    final_coder: usize,
    final_unpack_size: u64,
    crc32: Option<u32>,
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
    input_base: usize,
    input_count: usize,
}

#[derive(Debug, Clone)]
struct FolderDef {
    coders: Vec<CoderDef>,
    unpack_sizes: Vec<u64>,
    final_out_index: usize,
    packed_inputs: Vec<usize>,
    input_sources: Vec<Option<usize>>,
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
