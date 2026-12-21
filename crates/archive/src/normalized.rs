//! Internal normalized payloads produced by non-ZIP format adapters.
//!
//! This initial multi-format layer materializes decoded payloads into a bounded
//! in-memory buffer and feeds them through the same plan/job/workspace safety
//! engine as ZIP. Unsupported compressed entries remain listed with no data so
//! planning rejects them explicitly by entry ID.

use arcty_formats::{CompressionMethod, EntryKind, NameEncoding};

pub(crate) struct NormalizedEntry {
    pub raw_name: Vec<u8>,
    pub name_encoding: NameEncoding,
    pub kind: EntryKind,
    pub method: CompressionMethod,
    pub encrypted: bool,
    pub crc32: Option<u32>,
    pub declared_size: Option<u64>,
    pub data: Option<Vec<u8>>,
}

pub(crate) struct NormalizedArchive {
    pub entries: Vec<NormalizedEntry>,
    pub warnings: Vec<String>,
}
