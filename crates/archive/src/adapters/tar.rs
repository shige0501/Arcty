//! TAR adapter: parse TAR bytes into normalized entries.

use std::path::Path;
use std::sync::Arc;

use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, IndexLimits, InputError, TarArchive, TarError, TarLimits, UnicodePathState,
};

use super::name_encoding;
use crate::error::{ArchiveError, ErrorStage};
use crate::normalized::{NormalizedArchive, NormalizedEntry, NormalizedParts};

fn normalized_tar_entries(
    tar: &TarArchive,
    bytes: &[u8],
    stage: ErrorStage,
) -> Result<Vec<NormalizedEntry>, ArchiveError> {
    tar.entries()
        .iter()
        .map(|entry| {
            let data = if entry.kind == EntryKind::File {
                let stored = entry.data(bytes).unwrap_or(&[]);
                if entry.is_sparse() {
                    entry
                        .expand_sparse(stored)
                        .map_err(|error| format_tar(stage, error))?
                } else {
                    stored.to_vec()
                }
            } else {
                Vec::new()
            };
            Ok(NormalizedEntry {
                raw_name: entry.raw_name.clone(),
                name_encoding: name_encoding(&entry.raw_name),
                kind: entry.kind,
                method: CompressionMethod::Store,
                encrypted: false,
                crc32: None,
                declared_size: Some(entry.size),
                data: Some(data),
            })
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
struct SparseOverlayExtent {
    logical_offset: u64,
    stored_offset: u64,
    length: u64,
}

#[derive(Debug)]
struct SparseOverlayRegion {
    virtual_start: u64,
    length: u64,
    extents: Vec<SparseOverlayExtent>,
}

/// Input adapter that exposes logical GNU sparse files as virtual ranges
/// after the original archive input. Holes are synthesized as zeros and stored
/// extents are read directly from the original input; neither the stored data
/// nor the expanded sparse content is copied into memory or a spool file.
struct SparseOverlayInput {
    base: Arc<dyn ArchiveInput>,
    base_len: u64,
    regions: Vec<SparseOverlayRegion>,
}

impl std::fmt::Debug for SparseOverlayInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SparseOverlayInput")
            .field("base_len", &self.base_len)
            .field("regions", &self.regions.len())
            .finish()
    }
}

impl ArchiveInput for SparseOverlayInput {
    fn len(&self) -> u64 {
        self.regions
            .last()
            .map(|region| region.virtual_start.saturating_add(region.length))
            .unwrap_or(self.base_len)
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), InputError> {
        let mut done = 0usize;
        let mut current = offset;
        while done < buf.len() {
            if current < self.base_len {
                let available = self.base_len - current;
                let take = usize::try_from(available.min((buf.len() - done) as u64))
                    .unwrap_or(buf.len() - done);
                self.base
                    .read_exact_at(current, &mut buf[done..done + take])?;
                done += take;
                current += take as u64;
                continue;
            }
            let virtual_pos = current - self.base_len;
            let Some(region) = self.regions.iter().find(|region| {
                virtual_pos >= region.virtual_start
                    && virtual_pos < region.virtual_start.saturating_add(region.length)
            }) else {
                return Err(InputError {
                    offset: current,
                    message: "short read from TAR sparse overlay".to_owned(),
                });
            };
            let region_pos = virtual_pos - region.virtual_start;
            let region_remaining = region.length - region_pos;
            let extent = region.extents.iter().find(|extent| {
                region_pos >= extent.logical_offset
                    && region_pos < extent.logical_offset.saturating_add(extent.length)
            });
            if let Some(extent) = extent {
                let inside = region_pos - extent.logical_offset;
                let available = extent.length - inside;
                let take = usize::try_from(
                    available
                        .min(region_remaining)
                        .min((buf.len() - done) as u64),
                )
                .unwrap_or(buf.len() - done);
                self.base
                    .read_exact_at(extent.stored_offset + inside, &mut buf[done..done + take])?;
                done += take;
                current += take as u64;
            } else {
                let next_extent_start = region
                    .extents
                    .iter()
                    .map(|extent| extent.logical_offset)
                    .filter(|&start| start > region_pos)
                    .min()
                    .unwrap_or(region.length)
                    .min(region.virtual_start.saturating_add(region.length) - region.virtual_start);
                let hole_remaining = next_extent_start.saturating_sub(region_pos).max(1);
                let take = usize::try_from(hole_remaining.min((buf.len() - done) as u64))
                    .unwrap_or(buf.len() - done);
                for byte in &mut buf[done..done + take] {
                    *byte = 0;
                }
                done += take;
                current += take as u64;
            }
        }
        Ok(())
    }
}

pub(super) fn is_tar_name(path: &Path) -> bool {
    path.file_name()
        .map(|name| {
            name.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar")
        })
        .unwrap_or(false)
}

pub(crate) fn tar_limits(limits: &IndexLimits) -> TarLimits {
    TarLimits {
        max_entries: limits.max_entries,
        max_metadata_bytes: limits.max_metadata_bytes,
        // TAR payloads are lazy input ranges; the plan enforces output limits.
        max_total_data_bytes: u64::MAX,
    }
}

/// Parse TAR metadata directly from the input adapter without reading member
/// payloads or buffering the whole archive. Entries reference original ranges.
pub(crate) fn open_tar_direct(
    original_input: Arc<dyn ArchiveInput>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<NormalizedParts, ArchiveError> {
    let tar = TarArchive::parse_input(&*original_input, &tar_limits(limits))
        .map_err(|error| format_tar(stage, error))?;
    build_lazy_parts(&tar, original_input, limits, stage)
}

/// Build lazy TAR entries. Non-sparse members keep checked ranges into the
/// original input. GNU sparse members are expanded into an appended in-memory
/// region bounded by `max_normalized_bytes` so the common extraction engine
/// sees their logical content and size.
fn build_lazy_parts(
    tar: &TarArchive,
    original_input: Arc<dyn ArchiveInput>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<NormalizedParts, ArchiveError> {
    let base_len = original_input.len();
    let mut regions: Vec<SparseOverlayRegion> = Vec::new();
    let mut virtual_used = 0u64;
    let mut entries = Vec::with_capacity(tar.entries().len());
    for (index, entry) in tar.entries().iter().enumerate() {
        let (data_range, compressed_size, uncompressed_size, decoded) = if entry.is_sparse()
            && entry.kind == EntryKind::File
        {
            let sparse = entry.sparse.as_ref().ok_or_else(|| {
                super::format_data(stage, "TAR sparse entry has no extent map".to_owned())
            })?;
            let virtual_start = base_len.checked_add(virtual_used).ok_or_else(|| {
                super::format_data(stage, "TAR sparse range overflows".to_owned())
            })?;
            let mut stored_offset = entry.data_range.start as u64;
            let mut extents = Vec::with_capacity(sparse.extents.len());
            for extent in &sparse.extents {
                extents.push(SparseOverlayExtent {
                    logical_offset: extent.offset,
                    stored_offset,
                    length: extent.length,
                });
                stored_offset = stored_offset.checked_add(extent.length).ok_or_else(|| {
                    super::format_data(stage, "TAR sparse range overflows".to_owned())
                })?;
            }
            let length = entry.size;
            virtual_used = virtual_used.checked_add(length).ok_or_else(|| {
                super::format_data(stage, "TAR sparse range overflows".to_owned())
            })?;
            let range = ByteRange::new(virtual_start, length).ok_or_else(|| {
                super::format_data(stage, "TAR sparse range overflows".to_owned())
            })?;
            regions.push(SparseOverlayRegion {
                virtual_start: virtual_used - length,
                length,
                extents,
            });
            (range, entry.stored_size(), entry.size, true)
        } else {
            let len = entry.data_range.end.saturating_sub(entry.data_range.start) as u64;
            let range = ByteRange::new(entry.data_range.start as u64, len)
                .ok_or_else(|| super::format_data(stage, "TAR data range overflows".to_owned()))?;
            (range, entry.size, entry.size, false)
        };
        entries.push(ArchiveEntry {
            id: EntryId(index as u32),
            raw_name: entry.raw_name.clone(),
            name_encoding: name_encoding(&entry.raw_name),
            unicode_path: UnicodePathState::Absent,
            method: CompressionMethod::Store,
            flags: 0,
            crc32: 0,
            compressed_size,
            uncompressed_size,
            local_header_offset: entry.header_offset as u64,
            data_range,
            descriptor_kind: DescriptorKind::None,
            kind: entry.kind,
            external_attributes: entry.mode,
            version_made_by: 0,
            decoded,
            has_integrity: false,
            zip64: false,
        });
    }
    let _ = limits;
    let input: Arc<dyn ArchiveInput> = if regions.is_empty() {
        original_input
    } else {
        Arc::new(SparseOverlayInput {
            base: original_input,
            base_len,
            regions,
        })
    };
    Ok(NormalizedParts {
        input,
        index: ArchiveIndex::from_normalized_entries(entries),
        warnings: Vec::new(),
    })
}

/// Parse a plain TAR index and point each file directly at its original input
/// range. No payload bytes are copied into the normalized buffer, so selecting
/// one entry only streams that entry from the file adapter.
pub(crate) fn normalize_tar_lazy_if_valid(
    bytes: &[u8],
    original_input: Arc<dyn ArchiveInput>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<Option<NormalizedParts>, ArchiveError> {
    let Ok(tar) = TarArchive::parse(bytes, &tar_limits(limits)) else {
        return Ok(None);
    };
    build_lazy_parts(&tar, original_input, limits, stage).map(Some)
}

pub(super) fn normalize_tar(
    bytes: &[u8],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<NormalizedArchive, ArchiveError> {
    let tar =
        TarArchive::parse(bytes, &tar_limits(limits)).map_err(|error| format_tar(stage, error))?;
    Ok(NormalizedArchive {
        entries: normalized_tar_entries(&tar, bytes, stage)?,
        warnings: Vec::new(),
    })
}

fn format_tar(stage: ErrorStage, error: TarError) -> ArchiveError {
    super::format_data(stage, format!("TAR: {error}"))
}

/// Cheap first-block check used by the GZIP spool path before committing to a
/// TAR index. A full parse still validates checksums and every header.
/// Probe a plain TAR without reading its full contents into memory.
pub(crate) fn probe_tar_direct(
    input: &dyn arcty_formats::ArchiveInput,
    limits: &arcty_formats::IndexLimits,
    stage: ErrorStage,
) -> Result<usize, ArchiveError> {
    let tar = TarArchive::parse_input(input, &tar_limits(limits))
        .map_err(|error| format_tar(stage, error))?;
    Ok(tar.entries().len())
}

pub(crate) fn looks_like_tar_header(block: &[u8]) -> bool {
    if block.len() < 512 {
        return false;
    }
    if &block[257..262] == b"ustar" {
        return true;
    }
    let stored = std::str::from_utf8(&block[148..156]).ok().and_then(|text| {
        u64::from_str_radix(text.trim_matches(|c: char| c == ' ' || c == '\0'), 8).ok()
    });
    let Some(stored) = stored else { return false };
    let unsigned: u64 = block
        .iter()
        .enumerate()
        .map(|(index, &byte)| {
            if (148..156).contains(&index) {
                u64::from(b' ')
            } else {
                u64::from(byte)
            }
        })
        .sum();
    if stored == unsigned {
        return true;
    }
    let signed: i64 = block
        .iter()
        .enumerate()
        .map(|(index, &byte)| {
            if (148..156).contains(&index) {
                i64::from(b' ')
            } else {
                i64::from(byte as i8)
            }
        })
        .sum();
    stored == signed as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_tar_extension_case_insensitively() {
        assert!(is_tar_name(Path::new("archive.tar")));
        assert!(is_tar_name(Path::new("ARCHIVE.TAR")));
        assert!(!is_tar_name(Path::new("archive.tar.gz")));
    }
}
