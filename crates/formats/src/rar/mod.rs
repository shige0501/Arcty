//! RAR archive interpretation.
//!
//! # Scope
//!
//! This module is a std-only, safe reader for the *plaintext header* layer of
//! RAR 5.0 (and the RAR 7.0 version-1 compression information format). It
//! supports:
//!
//! * RAR4 and RAR5 signature identification.
//! * RAR5 block parsing with header CRC32 validation, vint decoding, main
//!   archive headers, file headers, service headers, extra-area record bounds,
//!   and the end-of-archive marker.
//! * Listing entries whose compression method is anything from 0 to 7. The
//!   original method is preserved. Only method 0 (Store) can be decoded;
//!   methods 1..5 (and reserved methods) remain listed and fail extraction
//!   with [`RarUnsupported::CompressionMethod`].
//! * Extracting Store data with an unpacked-size check and, when the header
//!   carries one, a CRC32 check of the unpacked bytes.
//!
//! The following are recognized and rejected with explicit errors rather than
//! being misread as supported archives:
//!
//! * RAR 4.x archives: identification only ([`RarUnsupported::Rar4`]).
//! * Self-extracting archives: a RAR signature found after a non-empty prefix
//!   is reported as [`RarUnsupported::SfxPrefix`]. The signature is searched
//!   for only in the first [`RAR_SFX_MAX_PREFIX`] bytes, as allowed by the
//!   RAR 5 technical note. SFX modules are never executed or parsed.
//! * Archives with encrypted headers: parsing stops at the encryption header
//!   with [`RarUnsupported::EncryptedHeaders`]; names cannot be listed.
//! * Encrypted entries: listed with `encrypted = true` and the encryption
//!   metadata, but extraction fails with [`RarUnsupported::EncryptedEntry`].
//! * Solid archives: listed, but every extraction fails with
//!   [`RarUnsupported::Solid`], including Store entries in an archive whose
//!   main header marks it solid.
//! * Multi-volume archives and split entries: headers can be listed, but
//!   extraction fails with [`RarUnsupported::MultiVolume`].
//! * Symlinks, hard links, junctions, file copies, and other special entries:
//!   classified from the file-system redirection extra record and refused by
//!   extraction with [`RarError::NotExtractable`].
//!
//! RAR5 names are validated as non-empty UTF-8 without NUL bytes and exposed
//! as raw bytes plus a `String`. Path safety (absolute paths, `..`, drive
//! letters, Windows reserved names, collisions) is deliberately left to the
//! extraction layer, matching the ZIP reader in this crate. Entry attributes
//! and link targets are metadata only and are never applied here.
//!
//! # Sources
//!
//! The layout and field semantics follow RARLAB's public "RAR 5.0 archive
//! format" technical note (<https://www.rarlab.com/technote.htm>), retrieved
//! 2026-12-21. No UnRAR or other third-party source code is included or
//! ported; this is an independent implementation of the documented structure.
//! The fixtures under `tests/corpus/rar` were produced with RARLAB's `rar`
//! 7.12 / 6.24 and checked with `unrar`, 7-Zip 25.01, and `bsdtar`; those
//! external tools are used only to create and verify fixtures, never at
//! runtime.

use std::fmt;

use arcty_codecs::crc32::{crc32, Crc32};

use crate::input::ArchiveInput;
use crate::range::ByteRange;

/// The seven-byte RAR 4.x signature.
mod parser;
mod types;
use parser::{
    invalid, locate_rar5_start, parse_file_or_service, read_exact, read_raw_header,
    tentative_entry_id, validate_generic_extra, FileHeaderContext, HeaderReader,
};

pub const RAR4_SIGNATURE: [u8; 7] = *b"Rar!\x1a\x07\x00";
/// The eight-byte RAR 5.0 signature.
pub const RAR5_SIGNATURE: [u8; 8] = *b"Rar!\x1a\x07\x01\x00";
/// Maximum prefix before a RAR signature that the RAR 5 technical note
/// attributes to an SFX module (1 MiB).
pub const RAR_SFX_MAX_PREFIX: u64 = 1024 * 1024;

const HEADER_CRC_SIZE: u64 = 4;
const MAX_HEADER_SIZE_VINT_BYTES: usize = 3;
const MAX_VINT_BYTES: usize = 10;

const HEADER_MAIN: u64 = 1;
const HEADER_FILE: u64 = 2;
const HEADER_SERVICE: u64 = 3;
const HEADER_ENCRYPTION: u64 = 4;
const HEADER_END: u64 = 5;

const HFL_EXTRA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;
const HFL_SKIPIFUNKNOWN: u64 = 0x0004;
const HFL_SPLITBEFORE: u64 = 0x0008;
const HFL_SPLITAFTER: u64 = 0x0010;
const KNOWN_HEADER_FLAGS: u64 = 0x007f;

const MHFL_VOLUME: u64 = 0x0001;
const MHFL_VOLNUMBER: u64 = 0x0002;
const MHFL_SOLID: u64 = 0x0004;
const MHFL_RECOVERY: u64 = 0x0008;
const MHFL_LOCKED: u64 = 0x0010;

const FHFL_DIRECTORY: u64 = 0x0001;
const FHFL_MTIME: u64 = 0x0002;
const FHFL_CRC32: u64 = 0x0004;
const FHFL_UNPUNKNOWN: u64 = 0x0008;
const KNOWN_FILE_FLAGS: u64 = 0x000f;

const EXTRA_FILE_ENCRYPTION: u64 = 0x01;
const EXTRA_FILE_HASH: u64 = 0x02;
const EXTRA_FILE_TIME: u64 = 0x03;
const EXTRA_FILE_VERSION: u64 = 0x04;
const EXTRA_REDIRECTION: u64 = 0x05;
const EXTRA_UNIX_OWNER: u64 = 0x06;
const EXTRA_SERVICE_DATA: u64 = 0x07;

const DEFAULT_MAX_HEADER_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_MAX_EXTRA_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_DATA_BYTES: u64 = 512 * 1024 * 1024;

pub use types::*;

/// Parsed RAR5 archive index. Holds a reference to the input so Store data can
/// be read lazily without buffering the whole archive.
pub struct RarArchive<'a> {
    input: &'a dyn ArchiveInput,
    main_header: RarMainHeader,
    entries: Vec<RarEntry>,
    services: Vec<RarEntry>,
    solid: bool,
    multivolume: bool,
    end_offset: u64,
    trailing_bytes: u64,
}

impl fmt::Debug for RarArchive<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RarArchive")
            .field("main_header", &self.main_header)
            .field("entries", &self.entries)
            .field("services", &self.services)
            .field("solid", &self.solid)
            .field("multivolume", &self.multivolume)
            .field("end_offset", &self.end_offset)
            .field("trailing_bytes", &self.trailing_bytes)
            .finish_non_exhaustive()
    }
}

impl<'a> RarArchive<'a> {
    /// Parse and validate RAR5 headers from a repeatable input adapter.
    ///
    /// Header CRC32 values, bounds, UTF-8 names, extra records, and data-area
    /// ranges are validated for the whole archive before this returns. Data
    /// CRC32 values are checked only by [`Self::extract`].
    pub fn parse(input: &'a dyn ArchiveInput, limits: &RarLimits) -> Result<Self, RarError> {
        let file_len = input.len();
        let signature_offset = locate_rar5_start(input, file_len)?;
        let mut cursor = signature_offset
            .checked_add(RAR5_SIGNATURE.len() as u64)
            .ok_or_else(|| invalid(0, None, "signature offset overflows"))?;
        let mut metadata_used = 0u64;
        let mut entries: Vec<RarEntry> = Vec::new();
        let mut services: Vec<RarEntry> = Vec::new();
        let mut main_header: Option<RarMainHeader> = None;
        let mut multivolume = false;
        let mut solid = false;
        let end_offset = loop {
            if cursor >= file_len {
                if main_header.is_none() {
                    return Err(invalid(cursor, None, "main archive header is missing"));
                }
                return Err(RarError::UnexpectedEof {
                    offset: cursor,
                    needed: HEADER_CRC_SIZE,
                });
            }
            let header_offset = cursor;
            let raw = read_raw_header(input, file_len, header_offset, limits, &mut metadata_used)?;
            let data_offset = raw
                .body_offset
                .checked_add(raw.body.len() as u64)
                .ok_or_else(|| invalid(header_offset, None, "header range overflows"))?;

            let mut reader = HeaderReader::new(&raw.body, raw.body_offset, None);
            let header_type = reader.read_vint()?;
            reader.entry = match header_type {
                HEADER_FILE => Some(tentative_entry_id(entries.len(), header_offset)?),
                HEADER_SERVICE => Some(tentative_entry_id(services.len(), header_offset)?),
                _ => None,
            };
            let header_flags = reader.read_vint()?;
            if header_flags & !KNOWN_HEADER_FLAGS != 0 {
                return Err(RarError::Unsupported(RarUnsupported::UnknownHeaderFlags(
                    header_flags,
                )));
            }
            let extra_size = if header_flags & HFL_EXTRA != 0 {
                Some(reader.read_vint()?)
            } else {
                None
            };
            let data_size = if header_flags & HFL_DATA != 0 {
                Some(reader.read_vint()?)
            } else {
                None
            };

            let extra_start = match extra_size {
                Some(extra_size) => {
                    if extra_size > limits.max_extra_bytes as u64 {
                        return Err(RarError::LimitExceeded {
                            resource: "extra",
                            limit: limits.max_extra_bytes as u64,
                            offset: header_offset,
                        });
                    }
                    let extra_len = usize::try_from(extra_size).map_err(|_| {
                        invalid(header_offset, reader.entry, "extra area size overflows")
                    })?;
                    let start = raw.body.len().checked_sub(extra_len).ok_or_else(|| {
                        invalid(
                            header_offset,
                            reader.entry,
                            "extra area exceeds the header body",
                        )
                    })?;
                    Some(start)
                }
                None => None,
            };
            let fields_end = extra_start.unwrap_or(raw.body.len());
            let extra_base_offset = extra_start.map(|start| raw.body_offset + start as u64);

            let data_range = match data_size {
                Some(size) => {
                    let end = data_offset.checked_add(size).ok_or_else(|| {
                        invalid(header_offset, reader.entry, "data area range overflows")
                    })?;
                    if end > file_len {
                        return Err(RarError::UnexpectedEof {
                            offset: data_offset,
                            needed: size,
                        });
                    }
                    Some(ByteRange::new(data_offset, size).ok_or_else(|| {
                        invalid(header_offset, reader.entry, "data area range overflows")
                    })?)
                }
                None => None,
            };
            let data_end = data_range.map_or(data_offset, |range| range.end());

            match header_type {
                HEADER_MAIN => {
                    if main_header.is_some() {
                        return Err(invalid(
                            header_offset,
                            None,
                            "duplicate main archive header",
                        ));
                    }
                    let flags = reader.read_vint()?;
                    let volume_number = if flags & MHFL_VOLNUMBER != 0 {
                        Some(reader.read_vint()?)
                    } else {
                        None
                    };
                    reader.expect_fields_end(
                        fields_end,
                        header_offset,
                        "main header fields do not match the declared sizes",
                    )?;
                    if let (Some(start), Some(base)) = (extra_start, extra_base_offset) {
                        validate_generic_extra(&raw.body[start..], base, None)?;
                    }
                    if flags & MHFL_VOLUME != 0 || flags & MHFL_VOLNUMBER != 0 {
                        multivolume = true;
                    }
                    if flags & MHFL_SOLID != 0 {
                        solid = true;
                    }
                    main_header = Some(RarMainHeader {
                        flags,
                        header_flags,
                        volume_number,
                    });
                }
                HEADER_FILE | HEADER_SERVICE => {
                    let is_service = header_type == HEADER_SERVICE;
                    if main_header.is_none() {
                        return Err(invalid(
                            header_offset,
                            reader.entry,
                            "main archive header must precede file and service headers",
                        ));
                    }
                    let total_entries = entries.len().checked_add(services.len()).ok_or(
                        RarError::LimitExceeded {
                            resource: "entries",
                            limit: limits.max_entries as u64,
                            offset: header_offset,
                        },
                    )?;
                    if total_entries >= limits.max_entries {
                        return Err(RarError::LimitExceeded {
                            resource: "entries",
                            limit: limits.max_entries as u64,
                            offset: header_offset,
                        });
                    }
                    let id = if is_service {
                        tentative_entry_id(services.len(), header_offset)?
                    } else {
                        tentative_entry_id(entries.len(), header_offset)?
                    };
                    let entry = parse_file_or_service(
                        &mut reader,
                        FileHeaderContext {
                            header_offset,
                            header_flags,
                            fields_end,
                            extra_start,
                            extra_base_offset,
                            data_range,
                            is_service,
                            id,
                        },
                        &raw.body,
                        limits,
                    )?;
                    if entry.header_flags & (HFL_SPLITBEFORE | HFL_SPLITAFTER) != 0 {
                        multivolume = true;
                    }
                    if entry.compression.solid {
                        solid = true;
                    }
                    if is_service {
                        services.push(entry);
                    } else {
                        entries.push(entry);
                    }
                }
                HEADER_ENCRYPTION => {
                    if main_header.is_none() {
                        return Err(RarError::Unsupported(RarUnsupported::EncryptedHeaders));
                    }
                    return Err(invalid(
                        header_offset,
                        None,
                        "archive encryption header is only valid before the main header",
                    ));
                }
                HEADER_END => {
                    if main_header.is_none() {
                        return Err(invalid(
                            header_offset,
                            None,
                            "main archive header must precede the end of archive header",
                        ));
                    }
                    let end_flags = reader.read_vint()?;
                    if end_flags & !0x0001 != 0 {
                        return Err(invalid(header_offset, None, "unknown end of archive flags"));
                    }
                    reader.expect_fields_end(
                        fields_end,
                        header_offset,
                        "end of archive header fields do not match the declared sizes",
                    )?;
                    if let (Some(start), Some(base)) = (extra_start, extra_base_offset) {
                        validate_generic_extra(&raw.body[start..], base, None)?;
                    }
                    if end_flags & 0x0001 != 0 {
                        multivolume = true;
                    }
                    break data_end;
                }
                other => {
                    if header_flags & HFL_SKIPIFUNKNOWN == 0 {
                        return Err(RarError::Unsupported(RarUnsupported::UnknownHeaderType(
                            other,
                        )));
                    }
                    // The block and its data area are skipped; bounds and CRC
                    // were already validated above.
                }
            }
            cursor = data_end;
        };

        let Some(main_header) = main_header else {
            return Err(invalid(
                signature_offset + RAR5_SIGNATURE.len() as u64,
                None,
                "main archive header is missing",
            ));
        };
        Ok(Self {
            input,
            main_header,
            entries,
            services,
            solid,
            multivolume,
            end_offset,
            trailing_bytes: file_len - end_offset,
        })
    }

    pub fn main_header(&self) -> &RarMainHeader {
        &self.main_header
    }

    /// File headers in archive order. Service headers are not included.
    pub fn entries(&self) -> &[RarEntry] {
        &self.entries
    }

    /// Type-3 service headers (comment, quick-open, recovery, ...).
    pub fn services(&self) -> &[RarEntry] {
        &self.services
    }

    pub fn entry(&self, id: RarEntryId) -> Option<&RarEntry> {
        self.entries.get(id.0 as usize)
    }

    /// True when the main header or any file header marks a solid stream.
    pub fn is_solid(&self) -> bool {
        self.solid
    }

    /// True when the main header marks a volume, any file is split, or the
    /// end header points to a next volume.
    pub fn is_multivolume(&self) -> bool {
        self.multivolume
    }

    /// Offset immediately after the end-of-archive header.
    pub fn end_offset(&self) -> u64 {
        self.end_offset
    }

    /// Bytes after the end-of-archive header. The RAR5 note allows third-party
    /// data there (for example a digital signature); it is never interpreted.
    pub fn trailing_bytes(&self) -> u64 {
        self.trailing_bytes
    }

    /// Extract one Store entry by ID.
    ///
    /// Returns the unpacked bytes only after the declared size and, when
    /// present, the header CRC32 have been verified.
    pub fn extract(&self, id: RarEntryId, limits: &RarLimits) -> Result<Vec<u8>, RarError> {
        let entry = self.entry(id).ok_or(RarError::UnknownEntry(id))?;
        self.extract_entry(entry, limits)
    }

    /// Extract a Store entry using metadata previously returned by this
    /// archive. Non-file kinds are refused; service records and links are
    /// never materialized.
    pub fn extract_entry(&self, entry: &RarEntry, limits: &RarLimits) -> Result<Vec<u8>, RarError> {
        if entry.kind != RarEntryKind::File {
            return Err(RarError::NotExtractable {
                id: entry.id,
                kind: entry.kind,
            });
        }
        if entry.encrypted {
            return Err(RarError::Unsupported(RarUnsupported::EncryptedEntry));
        }
        if self.multivolume || entry.is_split() {
            return Err(RarError::Unsupported(RarUnsupported::MultiVolume));
        }
        if self.solid || entry.compression.solid {
            return Err(RarError::Unsupported(RarUnsupported::Solid));
        }
        if entry.method != RarMethod::Store {
            return Err(RarError::Unsupported(RarUnsupported::CompressionMethod {
                method: entry.method.as_u8(),
            }));
        }
        let Some(declared) = entry.size else {
            return Err(RarError::Unsupported(RarUnsupported::UnknownUnpackedSize));
        };
        let limit_offset = entry
            .data_range
            .map_or(entry.header_offset, |range| range.offset());
        if declared > limits.max_data_bytes {
            return Err(RarError::LimitExceeded {
                resource: "data",
                limit: limits.max_data_bytes,
                offset: limit_offset,
            });
        }
        let data = match entry.data_range {
            Some(range) => {
                if range.len() > limits.max_data_bytes {
                    return Err(RarError::LimitExceeded {
                        resource: "data",
                        limit: limits.max_data_bytes,
                        offset: range.offset(),
                    });
                }
                if range.len() != declared {
                    return Err(RarError::SizeMismatch {
                        id: entry.id,
                        declared,
                        actual: range.len(),
                    });
                }
                let length = usize::try_from(range.len()).map_err(|_| RarError::LimitExceeded {
                    resource: "data",
                    limit: limits.max_data_bytes,
                    offset: range.offset(),
                })?;
                let mut buffer = vec![0u8; length];
                read_exact(self.input, range.offset(), &mut buffer)?;
                buffer
            }
            None => {
                if declared != 0 {
                    return Err(RarError::MissingData { id: entry.id });
                }
                Vec::new()
            }
        };
        if let Some(expected) = entry.crc32 {
            let actual = crc32(&data);
            if actual != expected {
                return Err(RarError::DataCrcMismatch {
                    id: entry.id,
                    expected,
                    actual,
                });
            }
        }
        Ok(data)
    }
}
