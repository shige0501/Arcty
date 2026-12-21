use std::path::Path;
use std::sync::Arc;

use arcty_extract::{
    resolve_entry_name, CancelToken, ExtractionControl, ExtractionPlan, LegacyNameEncoding,
    PlanOptions, Selection, VerificationReport, Workspace,
};
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, BytesInput, CompressionMethod, EntryId, EntryKind,
    IndexLimits, UnicodePathState,
};

use crate::error::{ArchiveError, ErrorStage};
use crate::export::ExtractionResult;
use crate::input::FileInput;
use crate::workspace::FsWorkspace;

/// Formats that passed full structural probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    Zip,
    Jar,
    Apk,
}

impl std::fmt::Display for ArchiveFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Zip => "zip",
            Self::Jar => "jar",
            Self::Apk => "apk",
        })
    }
}

/// Result of a structural probe; prefix bytes alone never produce this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub format: ArchiveFormat,
    pub entry_count: usize,
    pub warnings: Vec<String>,
}

/// Display-safe entry information returned by paged listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryInfo {
    pub id: EntryId,
    /// Preferred display name: a validated Unicode Path extra field when
    /// present, otherwise the escaped raw name. This is not a save path.
    pub name: String,
    /// Escaped raw archive name, retained separately for display diagnostics.
    pub raw_name: String,
    /// Escaped validated Unicode Path candidate, when the extra field exists.
    pub unicode_path: Option<String>,
    pub method: CompressionMethod,
    pub kind: EntryKind,
    pub encrypted: bool,
    pub compressed_size: Option<u64>,
    pub uncompressed_size: Option<u64>,
    pub crc32: Option<u32>,
    pub flags: u16,
}

/// One page of listed entries. `next_offset` is `None` on the last page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPage {
    pub offset: usize,
    pub total: usize,
    pub entries: Vec<EntryInfo>,
    pub next_offset: Option<usize>,
}

/// Validated archive session backed by a repeatable input adapter.
pub struct Archive {
    input: Arc<dyn ArchiveInput>,
    index: ArchiveIndex,
    format: ArchiveFormat,
}

impl std::fmt::Debug for Archive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Archive")
            .field("format", &self.format)
            .field("entries", &self.index.len())
            .field("input_len", &self.input.len())
            .finish()
    }
}

impl Archive {
    /// Validate that `input` is a supported archive. The full index is checked.
    pub fn probe(
        input: &dyn ArchiveInput,
        limits: &IndexLimits,
    ) -> Result<ProbeReport, ArchiveError> {
        let index = ArchiveIndex::parse_zip(input, limits)
            .map_err(|error| ArchiveError::from_format(ErrorStage::Probe, error))?;
        let format = classify_zip_format(&index);
        Ok(ProbeReport {
            format,
            entry_count: index.len(),
            warnings: Vec::new(),
        })
    }

    pub fn probe_bytes(bytes: &[u8]) -> Result<ProbeReport, ArchiveError> {
        Self::probe(&BytesInput::new(bytes.to_vec()), &IndexLimits::default())
    }

    pub fn probe_file(path: impl AsRef<Path>) -> Result<ProbeReport, ArchiveError> {
        let input = FileInput::open(path)
            .map_err(|error| ArchiveError::io(ErrorStage::Probe, error.to_string()))?;
        Self::probe(&input, &IndexLimits::default())
    }

    pub fn open_bytes(bytes: impl Into<Vec<u8>>) -> Result<Self, ArchiveError> {
        Self::open_bytes_with_index_limits(bytes, &IndexLimits::default())
    }

    pub fn open_bytes_with_index_limits(
        bytes: impl Into<Vec<u8>>,
        limits: &IndexLimits,
    ) -> Result<Self, ArchiveError> {
        Self::from_input(Arc::new(BytesInput::new(bytes)), limits)
    }

    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, ArchiveError> {
        Self::open_file_with_index_limits(path, &IndexLimits::default())
    }

    pub fn open_file_with_index_limits(
        path: impl AsRef<Path>,
        limits: &IndexLimits,
    ) -> Result<Self, ArchiveError> {
        let input = FileInput::open(path)
            .map_err(|error| ArchiveError::io(ErrorStage::Open, error.to_string()))?;
        Self::from_input(Arc::new(input), limits)
    }

    /// Build a session from any repeatable input adapter.
    pub fn from_input(
        input: Arc<dyn ArchiveInput>,
        limits: &IndexLimits,
    ) -> Result<Self, ArchiveError> {
        let index = ArchiveIndex::parse_zip(&*input, limits)
            .map_err(|error| ArchiveError::from_format(ErrorStage::Open, error))?;
        let format = classify_zip_format(&index);
        Ok(Self {
            input,
            index,
            format,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.index.len()
    }

    /// Structurally classified container format. JAR and APK are ZIP
    /// containers with distinguishing root metadata; extraction semantics are
    /// the same validated ZIP32 Store/Deflate path.
    pub const fn format(&self) -> ArchiveFormat {
        self.format
    }

    /// Return one page of entries. IDs are dense positions in central-directory
    /// order and are valid only for this session.
    pub fn list(&self, offset: usize, limit: usize) -> EntryPage {
        self.list_with_legacy(offset, limit, None)
    }

    /// List entries while optionally applying an explicit legacy-name policy
    /// to the display name. Without a policy, ambiguous raw bytes are escaped;
    /// with `Windows31J`, valid CP932 names can be shown decoded. This only
    /// affects the returned display names, never the stored raw metadata.
    pub fn list_with_legacy(
        &self,
        offset: usize,
        limit: usize,
        legacy: Option<LegacyNameEncoding>,
    ) -> EntryPage {
        let total = self.index.len();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let entries = self.index.entries()[start..end]
            .iter()
            .map(|entry| entry_info(entry, legacy))
            .collect();
        let next_offset = if end < total { Some(end) } else { None };
        EntryPage {
            offset: start,
            total,
            entries,
            next_offset,
        }
    }

    /// Build a validated extraction plan from an explicit selection and policy.
    pub fn plan(
        &self,
        selection: Selection,
        options: &PlanOptions,
    ) -> Result<ExtractionPlan, ArchiveError> {
        arcty_extract::plan_extraction(&self.index, selection, options)
            .map_err(ArchiveError::from_plan)
    }

    /// Verify a plan without writing files or mutating job state.
    pub fn verify(&self, plan: &ExtractionPlan) -> Result<VerificationReport, ArchiveError> {
        self.verify_with_cancel(plan, &CancelToken::new())
    }

    pub fn verify_with_cancel(
        &self,
        plan: &ExtractionPlan,
        cancel: &CancelToken,
    ) -> Result<VerificationReport, ArchiveError> {
        arcty_extract::verify(&*self.input, plan, cancel)
            .map_err(|error| ArchiveError::from_extract(ErrorStage::Verify, error))
    }

    /// Extract into a fresh private workspace under `workspace_base`, then
    /// return the committed result. External export is a separate operation.
    pub fn extract(
        &self,
        plan: &ExtractionPlan,
        workspace_base: impl AsRef<Path>,
    ) -> Result<ExtractionResult, ArchiveError> {
        let control = ExtractionControl::for_plan(plan);
        self.extract_with_control(plan, workspace_base, &control)
    }

    pub fn extract_with_control(
        &self,
        plan: &ExtractionPlan,
        workspace_base: impl AsRef<Path>,
        control: &ExtractionControl,
    ) -> Result<ExtractionResult, ArchiveError> {
        let workspace = match FsWorkspace::create_in(workspace_base.as_ref()) {
            Ok(workspace) => workspace,
            Err(error) => {
                let _ = control.job().fail();
                return Err(ArchiveError::io(
                    ErrorStage::Extract,
                    format!("could not create workspace: {error}"),
                ));
            }
        };
        let completed = arcty_extract::extract_into(&*self.input, plan, workspace, control)
            .map_err(|error| ArchiveError::from_extract(ErrorStage::Extract, error))?;
        Ok(ExtractionResult::new(completed))
    }

    /// Extract into a caller-supplied [`Workspace`] adapter (for tests, FFI,
    /// or host-specific temporary storage).
    pub fn extract_into<W: Workspace>(
        &self,
        plan: &ExtractionPlan,
        workspace: W,
        control: &ExtractionControl,
    ) -> Result<arcty_extract::CompletedExtraction<W::Finished>, ArchiveError> {
        arcty_extract::extract_into(&*self.input, plan, workspace, control)
            .map_err(|error| ArchiveError::from_extract(ErrorStage::Extract, error))
    }
}

fn entry_info(entry: &ArchiveEntry, legacy: Option<LegacyNameEncoding>) -> EntryInfo {
    let raw_name = display_name(&entry.raw_name);
    let unicode_path = match &entry.unicode_path {
        UnicodePathState::Valid(bytes) => Some(display_name(bytes)),
        UnicodePathState::Absent | UnicodePathState::Invalid(_) => None,
    };
    let name = resolve_entry_name(entry, legacy)
        .map(|text| escape_text(&text))
        .unwrap_or_else(|_| raw_name.clone());
    EntryInfo {
        id: entry.id,
        name,
        raw_name,
        unicode_path,
        method: entry.method,
        kind: entry.kind,
        encrypted: entry.flags & (0x0001 | 0x0040 | 0x1000) != 0,
        compressed_size: Some(entry.compressed_size),
        uncompressed_size: Some(entry.uncompressed_size),
        crc32: Some(entry.crc32),
        flags: entry.flags,
    }
}

fn classify_zip_format(index: &ArchiveIndex) -> ArchiveFormat {
    let mut has_jar_manifest = false;
    let mut has_android_manifest = false;
    for entry in index.entries() {
        if entry.kind != EntryKind::File {
            continue;
        }
        match entry.raw_name.as_slice() {
            b"AndroidManifest.xml" => has_android_manifest = true,
            b"META-INF/MANIFEST.MF" => has_jar_manifest = true,
            _ => {}
        }
    }
    if has_android_manifest {
        ArchiveFormat::Apk
    } else if has_jar_manifest {
        ArchiveFormat::Jar
    } else {
        ArchiveFormat::Zip
    }
}

fn display_name(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(text) => escape_text(text),
        Err(_) => raw
            .iter()
            .map(|&byte| {
                if byte.is_ascii_graphic() && byte != b'\\' {
                    char::from(byte).to_string()
                } else {
                    format!("\\x{byte:02X}")
                }
            })
            .collect(),
    }
}

fn escape_text(text: &str) -> String {
    text.chars()
        .map(|ch| {
            if is_display_hazard(ch) {
                ch.escape_default().collect::<String>()
            } else {
                ch.to_string()
            }
        })
        .collect()
}

fn is_display_hazard(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200D}'
                | '\u{FEFF}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcty_formats::{ByteRange, DescriptorKind, NameEncoding, UnicodePathState};

    #[test]
    fn list_entry_info_prefers_valid_unicode_path_and_keeps_raw_name() {
        let entry = ArchiveEntry {
            id: EntryId(0),
            raw_name: vec![0x97, 0x5C, 0x92, 0xE8, 0x95, 0x5C, b'.', b'c', b's', b'v'],
            name_encoding: NameEncoding::Unknown,
            unicode_path: UnicodePathState::Valid("日本語.txt".as_bytes().to_vec()),
            method: CompressionMethod::Store,
            flags: 0,
            crc32: 0,
            compressed_size: 0,
            uncompressed_size: 0,
            local_header_offset: 0,
            data_range: ByteRange::new(0, 0).unwrap(),
            descriptor_kind: DescriptorKind::None,
            kind: EntryKind::File,
            external_attributes: 0,
            version_made_by: 0,
            decoded: false,
            has_integrity: true,
        };
        let info = entry_info(&entry, None);
        assert_eq!(info.name, "日本語.txt");
        assert_eq!(info.unicode_path.as_deref(), Some("日本語.txt"));
        assert_eq!(info.raw_name, r"\x97\x5C\x92\xE8\x95\x5C.csv");
    }

    #[test]
    fn list_entry_info_can_show_explicitly_decoded_legacy_name() {
        let entry = ArchiveEntry {
            id: EntryId(0),
            raw_name: vec![0x97, 0x5C, 0x92, 0xE8, 0x95, 0x5C, b'.', b'c', b's', b'v'],
            name_encoding: NameEncoding::Unknown,
            unicode_path: UnicodePathState::Absent,
            method: CompressionMethod::Store,
            flags: 0,
            crc32: 0,
            compressed_size: 0,
            uncompressed_size: 0,
            local_header_offset: 0,
            data_range: ByteRange::new(0, 0).unwrap(),
            descriptor_kind: DescriptorKind::None,
            kind: EntryKind::File,
            external_attributes: 0,
            version_made_by: 0,
            decoded: false,
            has_integrity: true,
        };
        assert_eq!(
            entry_info(&entry, None).name,
            r"\x97\x5C\x92\xE8\x95\x5C.csv"
        );
        assert_eq!(
            entry_info(&entry, Some(LegacyNameEncoding::Windows31J)).name,
            "予定表.csv"
        );
    }

    #[test]
    fn display_name_escapes_bidi_and_zero_width_format_characters() {
        let rendered = display_name("safe\u{202E}txt\u{200B}.exe".as_bytes());
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains('\u{200B}'));
        assert!(rendered.contains("\\u{202e}"));
        assert!(rendered.contains("\\u{200b}"));
    }
}
