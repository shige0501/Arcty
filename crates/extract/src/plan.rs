//! Pure extraction planning: selection, capability checks, naming, path
//! safety, collision detection, and declared-size budgets.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use arcty_formats::{ArchiveEntry, ArchiveIndex, ByteRange, CompressionMethod, EntryId, EntryKind};

use crate::name::{resolve_entry_name, LegacyNameEncoding, NameResolutionError};
use crate::path::{collision_key, PathError, PathLimits, SafeRelativePath};

/// Which archive entries the caller wants to process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Every non-directory entry. Unsupported non-directory entries fail.
    All,
    /// Explicit IDs; duplicates are removed while preserving first-seen order.
    Ids(Vec<EntryId>),
}

impl Selection {
    pub const fn all() -> Self {
        Self::All
    }

    pub fn ids(ids: impl IntoIterator<Item = EntryId>) -> Self {
        Self::Ids(ids.into_iter().collect())
    }

    pub fn single(id: EntryId) -> Self {
        Self::Ids(vec![id])
    }
}

/// Trial limits for mobile-safe extraction. Callers may override every value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_depth: usize,
    pub max_path_bytes: usize,
    pub max_component_bytes: usize,
    pub max_file_size: u64,
    pub max_total_output: u64,
    pub max_decoded_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_path_bytes: 4096,
            max_component_bytes: 255,
            max_file_size: 512 * 1024 * 1024,
            max_total_output: 1024 * 1024 * 1024,
            max_decoded_bytes: 2 * 1024 * 1024 * 1024,
        }
    }
}

impl Limits {
    pub const fn path_limits(&self) -> PathLimits {
        PathLimits {
            max_depth: self.max_depth,
            max_path_bytes: self.max_path_bytes,
            max_component_bytes: self.max_component_bytes,
        }
    }
}

/// Policy choices that affect plan validity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanOptions {
    pub limits: Limits,
    pub legacy_name_encoding: Option<LegacyNameEncoding>,
    /// Optional Zstandard dictionary shared by every planned entry.
    pub zstd_dictionary: Option<Arc<Vec<u8>>>,
}

/// Why an extraction plan was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanError {
    pub entry: Option<EntryId>,
    pub kind: PlanErrorKind,
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(entry) = self.entry {
            write!(f, "entry {}: ", entry.0)?;
        }
        match &self.kind {
            PlanErrorKind::UnknownEntry(id) => write!(f, "unknown entry ID {}", id.0),
            PlanErrorKind::UnsupportedMethod(method) => {
                write!(f, "compression method {method} is not supported")
            }
            PlanErrorKind::UnsupportedMethodName(method) => {
                write!(f, "compression method {method} is not supported")
            }
            PlanErrorKind::Encrypted => f.write_str("encrypted entries are not supported"),
            PlanErrorKind::UnsupportedEntryKind(kind) => {
                write!(f, "entry kind {kind:?} is not extractable")
            }
            PlanErrorKind::UnsupportedFlags(flags) => {
                write!(f, "unsupported general-purpose flags {flags:#06x}")
            }
            PlanErrorKind::NameResolution(error) => write!(f, "name resolution failed: {error}"),
            PlanErrorKind::UnsafePath(error) => write!(f, "unsafe output path: {error}"),
            PlanErrorKind::NameConflict {
                first,
                second,
                reason,
            } => write!(
                f,
                "name conflict between entries {} and {}: {reason}",
                first.0, second.0
            ),
            PlanErrorKind::LimitExceeded {
                resource,
                limit,
                requested,
            } => write!(
                f,
                "{resource} budget exceeded: requested {requested}, limit {limit}"
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// Specific reasons planning fails for a selected entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanErrorKind {
    UnknownEntry(EntryId),
    UnsupportedMethod(u16),
    UnsupportedMethodName(String),
    Encrypted,
    UnsupportedEntryKind(EntryKind),
    UnsupportedFlags(u16),
    NameResolution(NameResolutionError),
    UnsafePath(PathError),
    NameConflict {
        first: EntryId,
        second: EntryId,
        reason: &'static str,
    },
    LimitExceeded {
        resource: &'static str,
        limit: u64,
        requested: u64,
    },
}

/// One selected, validated entry with its resolved output path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedEntry {
    pub id: EntryId,
    pub source_name: String,
    pub save_path: SafeRelativePath,
    pub method: CompressionMethod,
    pub data_range: ByteRange,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub flags: u16,
    pub decoded: bool,
    pub has_integrity: bool,
    pub zstd_dictionary: Option<Arc<Vec<u8>>>,
}

/// Immutable, validated plan produced for one archive and policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionPlan {
    entries: Vec<PlannedEntry>,
    total_output: u64,
    total_compressed: u64,
    limits: Limits,
}

impl ExtractionPlan {
    pub fn entries(&self) -> &[PlannedEntry] {
        &self.entries
    }

    pub fn total_output(&self) -> u64 {
        self.total_output
    }

    pub fn total_compressed(&self) -> u64 {
        self.total_compressed
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }
}

/// Build a validated extraction plan from an already-validated archive index.
pub fn plan_extraction(
    index: &ArchiveIndex,
    selection: Selection,
    options: &PlanOptions,
) -> Result<ExtractionPlan, PlanError> {
    let selected_ids: Vec<EntryId> = match selection {
        Selection::All => index
            .entries()
            .iter()
            .filter(|entry| entry.kind != EntryKind::Directory)
            .map(|entry| entry.id)
            .collect(),
        Selection::Ids(ids) => {
            let mut seen = HashSet::new();
            let mut selected = Vec::new();
            for id in ids {
                if index.entry(id).is_none() {
                    return Err(PlanError {
                        entry: Some(id),
                        kind: PlanErrorKind::UnknownEntry(id),
                    });
                }
                if seen.insert(id) {
                    selected.push(id);
                }
            }
            selected
        }
    };

    let mut planned = Vec::with_capacity(selected_ids.len());
    let mut total_output = 0u64;
    let mut total_decoded = 0u64;
    let mut total_compressed = 0u64;
    let path_limits = options.limits.path_limits();

    for id in selected_ids {
        let Some(entry) = index.entry(id) else {
            return Err(PlanError {
                entry: Some(id),
                kind: PlanErrorKind::UnknownEntry(id),
            });
        };
        validate_capabilities(entry)?;
        let source_name =
            resolve_entry_name(entry, options.legacy_name_encoding).map_err(|error| PlanError {
                entry: Some(id),
                kind: PlanErrorKind::NameResolution(error),
            })?;
        let save_path =
            SafeRelativePath::parse(&source_name, &path_limits).map_err(|error| PlanError {
                entry: Some(id),
                kind: PlanErrorKind::UnsafePath(error),
            })?;

        if entry.uncompressed_size > options.limits.max_file_size {
            return Err(limit_error(
                id,
                "file_size",
                options.limits.max_file_size,
                entry.uncompressed_size,
            ));
        }
        total_output = checked_budget_add(
            id,
            "total_output",
            total_output,
            entry.uncompressed_size,
            options.limits.max_total_output,
        )?;
        total_decoded = checked_budget_add(
            id,
            "decoded_bytes",
            total_decoded,
            entry.uncompressed_size,
            options.limits.max_decoded_bytes,
        )?;
        total_compressed = total_compressed
            .checked_add(entry.compressed_size)
            .ok_or_else(|| limit_error(id, "compressed_bytes", u64::MAX, u64::MAX))?;

        planned.push(PlannedEntry {
            id,
            source_name,
            save_path,
            method: entry.method,
            data_range: entry.data_range,
            compressed_size: entry.compressed_size,
            uncompressed_size: entry.uncompressed_size,
            crc32: entry.crc32,
            flags: entry.flags,
            decoded: entry.decoded,
            has_integrity: entry.has_integrity,
            zstd_dictionary: options.zstd_dictionary.clone(),
        });
    }
    detect_path_conflicts(&planned)?;

    Ok(ExtractionPlan {
        entries: planned,
        total_output,
        total_compressed,
        limits: options.limits,
    })
}

fn validate_capabilities(entry: &ArchiveEntry) -> Result<(), PlanError> {
    let id = entry.id;
    if entry.flags & (0x0001 | 0x0040 | 0x1000) != 0 {
        return Err(PlanError {
            entry: Some(id),
            kind: PlanErrorKind::Encrypted,
        });
    }
    let unsupported_flags = entry.flags & !0x080E;
    if unsupported_flags != 0 {
        return Err(PlanError {
            entry: Some(id),
            kind: PlanErrorKind::UnsupportedFlags(unsupported_flags),
        });
    }
    if entry.kind != EntryKind::File {
        return Err(PlanError {
            entry: Some(id),
            kind: PlanErrorKind::UnsupportedEntryKind(entry.kind),
        });
    }
    if entry.decoded {
        return Ok(());
    }
    match entry.method {
        CompressionMethod::Store => Ok(()),
        CompressionMethod::Bzip2
        | CompressionMethod::Lzma
        | CompressionMethod::Xz
        | CompressionMethod::Zstd => Ok(()),
        CompressionMethod::Deflate | CompressionMethod::Deflate64 => {
            #[cfg(feature = "deflate")]
            {
                Ok(())
            }
            #[cfg(not(feature = "deflate"))]
            {
                Err(PlanError {
                    entry: Some(id),
                    kind: PlanErrorKind::UnsupportedMethod(entry.method.as_u16()),
                })
            }
        }
        CompressionMethod::Other(raw) => Err(PlanError {
            entry: Some(id),
            kind: PlanErrorKind::UnsupportedMethod(raw),
        }),
        other => Err(PlanError {
            entry: Some(id),
            kind: PlanErrorKind::UnsupportedMethodName(other.to_string()),
        }),
    }
}

fn checked_budget_add(
    id: EntryId,
    resource: &'static str,
    current: u64,
    requested: u64,
    limit: u64,
) -> Result<u64, PlanError> {
    let next = current
        .checked_add(requested)
        .filter(|&total| total <= limit)
        .ok_or_else(|| limit_error(id, resource, limit, current.saturating_add(requested)))?;
    Ok(next)
}

fn limit_error(id: EntryId, resource: &'static str, limit: u64, requested: u64) -> PlanError {
    PlanError {
        entry: Some(id),
        kind: PlanErrorKind::LimitExceeded {
            resource,
            limit,
            requested,
        },
    }
}

fn detect_path_conflicts(entries: &[PlannedEntry]) -> Result<(), PlanError> {
    let mut files: HashMap<String, EntryId> = HashMap::new();
    let mut directories: HashMap<String, EntryId> = HashMap::new();
    for entry in entries {
        let components = entry.save_path.components();
        let mut prefix = String::new();
        for component in &components[..components.len() - 1] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            let key = collision_key(&prefix);
            if let Some(&first) = files.get(&key) {
                return Err(conflict(
                    first,
                    entry.id,
                    "file and directory path conflict",
                ));
            }
            directories.entry(key).or_insert(entry.id);
        }
        let key = entry.save_path.collision_key();
        if let Some(&first) = files.get(&key) {
            return Err(conflict(
                first,
                entry.id,
                "duplicate or case/normalization-equivalent path",
            ));
        }
        if let Some(&first) = directories.get(&key) {
            return Err(conflict(
                first,
                entry.id,
                "file and directory path conflict",
            ));
        }
        files.insert(key, entry.id);
    }
    Ok(())
}

fn conflict(first: EntryId, second: EntryId, reason: &'static str) -> PlanError {
    PlanError {
        entry: Some(second),
        kind: PlanErrorKind::NameConflict {
            first,
            second,
            reason,
        },
    }
}
