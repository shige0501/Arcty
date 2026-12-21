use std::path::PathBuf;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    detect_signature, ArchiveInput, ByteRange, BytesInput, InputError, RarArchive, RarEntryId,
    RarEntryKind, RarError, RarGeneration, RarHostOs, RarLimits, RarMethod, RarRedirectionType,
    RarUnsupported, RarVintIssue, RAR4_SIGNATURE, RAR5_SIGNATURE, RAR_SFX_MAX_PREFIX,
};

fn corpus(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus/rar")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("read fixture {name}: {error}"))
}

fn parse<'a>(input: &'a dyn ArchiveInput) -> Result<RarArchive<'a>, RarError> {
    RarArchive::parse(input, &RarLimits::default())
}

fn repeat_text() -> Vec<u8> {
    b"arcty rar5 compression fixture line\n"
        .repeat(200)
        .to_vec()
}

fn solid_a() -> Vec<u8> {
    b"solid stream shared prefix alpha beta gamma\n"
        .repeat(150)
        .to_vec()
}

fn solid_b() -> Vec<u8> {
    let mut bytes = solid_a();
    bytes.extend_from_slice(b"second file suffix\n");
    bytes
}

fn random_bytes() -> Vec<u8> {
    let mut state: u32 = 0x1234_5678;
    let mut out = Vec::with_capacity(2048);
    for _ in 0..2048 {
        state = 1_103_515_245u32.wrapping_mul(state).wrapping_add(12_345) & 0x7fff_ffff;
        out.push(((state >> 16) & 0xff) as u8);
    }
    out
}

fn nested_bytes() -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..=255u8).collect();
    bytes.extend_from_slice(b"\x00\xffbinary\r\n");
    bytes
}

// ---------------------------------------------------------------------------
// Spec-derived archive builder used for edge cases that a real archiver does
// not emit (malformed vints, unknown records, redirection variants, ...).
// ---------------------------------------------------------------------------

fn vint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
    out
}

fn extra_record(record_type: u64, data: &[u8]) -> Vec<u8> {
    let mut content = vint(record_type);
    content.extend_from_slice(data);
    let mut out = vint(content.len() as u64);
    out.extend_from_slice(&content);
    out
}

fn extra_area(records: &[Vec<u8>]) -> Vec<u8> {
    records.iter().flatten().copied().collect()
}

/// Build a header from a complete body, computing the size vint and the
/// header CRC32 (which covers the size field and the body).
fn header_from_body(body: &[u8]) -> Vec<u8> {
    let size = vint(body.len() as u64);
    let mut crc_input = size.clone();
    crc_input.extend_from_slice(body);
    let mut out = crc32(&crc_input).to_le_bytes().to_vec();
    out.extend_from_slice(&size);
    out.extend_from_slice(body);
    out
}

fn header(
    header_type: u64,
    header_flags: u64,
    extra: &[u8],
    data_size: Option<u64>,
    fields: &[u8],
) -> Vec<u8> {
    let mut body = vint(header_type);
    body.extend_from_slice(&vint(header_flags));
    if header_flags & 0x0001 != 0 {
        body.extend_from_slice(&vint(extra.len() as u64));
    }
    if header_flags & 0x0002 != 0 {
        body.extend_from_slice(&vint(data_size.unwrap_or(0)));
    }
    body.extend_from_slice(fields);
    if header_flags & 0x0001 != 0 {
        body.extend_from_slice(extra);
    }
    header_from_body(&body)
}

fn main_header_with(archive_flags: u64, volume_number: Option<u64>, extra: &[u8]) -> Vec<u8> {
    let mut header_flags = 0x0004;
    if !extra.is_empty() {
        header_flags |= 0x0001;
    }
    let mut fields = vint(archive_flags);
    if let Some(number) = volume_number {
        fields.extend_from_slice(&vint(number));
    }
    header(1, header_flags, extra, None, &fields)
}

fn end_header(next_volume: bool) -> Vec<u8> {
    header(5, 0x0004, &[], None, &vint(u64::from(next_volume)))
}

#[derive(Clone)]
struct FileSpec {
    name: Vec<u8>,
    data: Vec<u8>,
    file_flags: u64,
    comp_info: u64,
    host_os: u64,
    attributes: u64,
    mtime: u32,
    crc: Option<u32>,
    size: Option<u64>,
    packed_size: Option<u64>,
    extra: Vec<u8>,
    no_data_area: bool,
    header_extra_flags: u64,
}

impl FileSpec {
    fn new(name: &[u8], data: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            data: data.to_vec(),
            file_flags: 0x0006,
            comp_info: 0,
            host_os: 1,
            attributes: 0o100_644,
            mtime: 1_704_132_245,
            crc: None,
            size: None,
            packed_size: None,
            extra: Vec::new(),
            no_data_area: false,
            header_extra_flags: 0,
        }
    }

    fn flags(mut self, file_flags: u64) -> Self {
        self.file_flags = file_flags;
        self
    }

    fn comp_info(mut self, comp_info: u64) -> Self {
        self.comp_info = comp_info;
        self
    }

    fn host_os(mut self, host_os: u64) -> Self {
        self.host_os = host_os;
        self
    }

    fn attributes(mut self, attributes: u64) -> Self {
        self.attributes = attributes;
        self
    }

    fn crc(mut self, crc: u32) -> Self {
        self.crc = Some(crc);
        self
    }

    fn size(mut self, size: u64) -> Self {
        self.size = Some(size);
        self
    }

    fn extra(mut self, extra: Vec<u8>) -> Self {
        self.extra = extra;
        self
    }

    fn no_data_area(mut self) -> Self {
        self.no_data_area = true;
        self
    }

    fn header_extra_flags(mut self, flags: u64) -> Self {
        self.header_extra_flags = flags;
        self
    }

    fn build(&self) -> Vec<u8> {
        let mut header_flags = self.header_extra_flags;
        if !self.extra.is_empty() {
            header_flags |= 0x0001;
        }
        let data_area = !self.no_data_area;
        if data_area {
            header_flags |= 0x0002;
        }
        let packed_size = self.packed_size.unwrap_or(self.data.len() as u64);
        let mut fields = vint(self.file_flags);
        fields.extend_from_slice(&vint(self.size.unwrap_or(self.data.len() as u64)));
        fields.extend_from_slice(&vint(self.attributes));
        if self.file_flags & 0x0002 != 0 {
            fields.extend_from_slice(&self.mtime.to_le_bytes());
        }
        if self.file_flags & 0x0004 != 0 {
            let crc = self.crc.unwrap_or_else(|| crc32(&self.data));
            fields.extend_from_slice(&crc.to_le_bytes());
        }
        fields.extend_from_slice(&vint(self.comp_info));
        fields.extend_from_slice(&vint(self.host_os));
        fields.extend_from_slice(&vint(self.name.len() as u64));
        fields.extend_from_slice(&self.name);
        let mut out = header(
            2,
            header_flags,
            &self.extra,
            data_area.then_some(packed_size),
            &fields,
        );
        if data_area {
            out.extend_from_slice(&self.data);
        }
        out
    }
}

fn archive_from_parts(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = RAR5_SIGNATURE.to_vec();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn archive_with(files: &[FileSpec]) -> Vec<u8> {
    let mut parts = vec![main_header_with(0, None, &[])];
    parts.extend(files.iter().map(FileSpec::build));
    parts.push(end_header(false));
    archive_from_parts(&parts)
}

fn redirection_data(redirection_type: u64, flags: u64, target: &[u8]) -> Vec<u8> {
    let mut data = vint(redirection_type);
    data.extend_from_slice(&vint(flags));
    data.extend_from_slice(&vint(target.len() as u64));
    data.extend_from_slice(target);
    data
}

// ---------------------------------------------------------------------------
// Identification and SFX
// ---------------------------------------------------------------------------

#[test]
fn identifies_rar4_and_rar5_signatures_without_trusting_extensions() {
    assert_eq!(&RAR4_SIGNATURE, b"Rar!\x1a\x07\x00");
    assert_eq!(&RAR5_SIGNATURE, b"Rar!\x1a\x07\x01\x00");
    assert_eq!(detect_signature(&RAR5_SIGNATURE), Some(RarGeneration::Rar5));
    assert_eq!(detect_signature(&RAR4_SIGNATURE), Some(RarGeneration::Rar4));
    assert_eq!(detect_signature(b"Rar!\x1a\x07\x01"), None);
    assert_eq!(detect_signature(b"PK\x03\x04"), None);
    assert_eq!(detect_signature(b""), None);
    assert_eq!(RarGeneration::Rar4.to_string(), "RAR4");
    assert_eq!(RarGeneration::Rar5.to_string(), "RAR5");

    let rar4 = corpus("rar4_store.rar");
    assert_eq!(detect_signature(&rar4), Some(RarGeneration::Rar4));
    let input = BytesInput::new(rar4);
    let error = parse(&input).unwrap_err();
    assert_eq!(error, RarError::Unsupported(RarUnsupported::Rar4));
    assert!(error.to_string().contains("RAR 4.x"));
    assert!(error.to_string().contains("not supported"));

    let not_rar = BytesInput::new(b"this is not an archive".to_vec());
    assert_eq!(parse(&not_rar).unwrap_err(), RarError::NotRar);

    // A truncated RAR5 signature is not mistaken for RAR4.
    let truncated = BytesInput::new(RAR5_SIGNATURE[..7].to_vec());
    assert_eq!(parse(&truncated).unwrap_err(), RarError::NotRar);

    let signature_only = BytesInput::new(RAR5_SIGNATURE.to_vec());
    assert!(matches!(
        parse(&signature_only).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("main archive header is missing")
    ));
}

#[test]
fn rejects_sfx_prefixes_and_scans_only_the_documented_window() {
    let store = corpus("rar5_store.rar");

    let prefix = b"MZ\x90\x00self-extracting-stub".to_vec();
    let offset = prefix.len() as u64;
    let mut sfx = prefix.clone();
    sfx.extend_from_slice(&store);
    let input = BytesInput::new(sfx);
    let error = parse(&input).unwrap_err();
    assert_eq!(
        error,
        RarError::Unsupported(RarUnsupported::SfxPrefix {
            offset,
            generation: RarGeneration::Rar5,
        })
    );
    assert!(error.to_string().contains("SFX prefix"));
    assert!(error.to_string().contains("not supported"));

    let mut sfx4 = b"stub".to_vec();
    sfx4.extend_from_slice(&corpus("rar4_store.rar"));
    let input = BytesInput::new(sfx4);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::Unsupported(RarUnsupported::SfxPrefix {
            offset: 4,
            generation: RarGeneration::Rar4,
        })
    );

    // The signature at exactly the maximum documented prefix is still
    // identified as SFX (and rejected, never parsed).
    let mut at_limit = vec![0u8; RAR_SFX_MAX_PREFIX as usize];
    at_limit.extend_from_slice(&store);
    let input = BytesInput::new(at_limit);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::Unsupported(RarUnsupported::SfxPrefix {
            offset: RAR_SFX_MAX_PREFIX,
            generation: RarGeneration::Rar5,
        })
    );

    // One byte beyond the documented window is not treated as SFX.
    let mut beyond_limit = vec![0u8; RAR_SFX_MAX_PREFIX as usize + 1];
    beyond_limit.extend_from_slice(&store);
    let input = BytesInput::new(beyond_limit);
    assert_eq!(parse(&input).unwrap_err(), RarError::NotRar);
}

// ---------------------------------------------------------------------------
// Real RAR5 fixtures
// ---------------------------------------------------------------------------

#[test]
fn parses_real_rar5_store_archive_and_extracts_store_entries() {
    let bytes = corpus("rar5_store.rar");
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let limits = RarLimits::default();

    assert!(!archive.is_solid());
    assert!(!archive.is_multivolume());
    assert_eq!(archive.main_header().flags, 0);
    assert!(!archive.main_header().is_volume());
    assert!(!archive.main_header().is_solid());
    assert!(!archive.main_header().has_recovery_record());
    assert!(!archive.main_header().is_locked());
    assert!(archive.services().is_empty());
    assert_eq!(archive.end_offset(), 527);
    assert_eq!(archive.trailing_bytes(), 0);
    assert!(format!("{archive:?}").contains("RarArchive"));

    let entries = archive.entries();
    assert_eq!(entries.len(), 5);
    for (index, entry) in entries.iter().enumerate() {
        assert_eq!(entry.id, RarEntryId(index as u32));
        assert_eq!(entry.method, RarMethod::Store);
        assert_eq!(entry.method.as_u8(), 0);
        assert_eq!(entry.compression.raw, 0);
        assert_eq!(entry.compression.algorithm_version, 0);
        assert!(!entry.compression.solid);
        assert_eq!(entry.compression.dictionary_size, 128 * 1024);
        assert_eq!(entry.host_os, RarHostOs::Unix);
        assert!(!entry.is_encrypted());
        assert!(!entry.is_solid());
        assert!(!entry.is_split());
        assert!(entry.encryption.is_none());
        assert!(entry.redirection.is_none());
        assert_eq!(entry.attributes, entry.attributes);
    }

    let hello = &entries[0];
    assert_eq!(hello.name, "hello.txt");
    assert_eq!(hello.raw_name, b"hello.txt");
    assert_eq!(hello.kind, RarEntryKind::File);
    assert_eq!(hello.flags, 0x0006);
    assert_eq!(hello.header_flags, 0x0002);
    assert_eq!(hello.header_offset, 24);
    assert_eq!(hello.crc32, Some(0xe406_4384));
    assert_eq!(hello.size, Some(11));
    assert_eq!(hello.data_size, 11);
    assert_eq!(hello.data_range, Some(ByteRange::new(60, 11).unwrap()));
    assert_eq!(hello.attributes, 0o100_644);
    assert_eq!(hello.mtime_unix, Some(1_704_132_245));
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap(),
        b"hello rar5\n"
    );

    let nested = &entries[1];
    assert_eq!(nested.name, "dir/nested.bin");
    assert_eq!(nested.size, Some(266));
    assert_eq!(nested.crc32, Some(0xf03e_e96a));
    assert_eq!(nested.header_offset, 71);
    assert_eq!(nested.data_range, Some(ByteRange::new(112, 266).unwrap()));
    let extracted = archive.extract(RarEntryId(1), &limits).unwrap();
    assert_eq!(extracted, nested_bytes());
    assert_eq!(crc32(&extracted), 0xf03e_e96a);

    let empty = &entries[2];
    assert_eq!(empty.name, "empty.txt");
    assert_eq!(empty.size, Some(0));
    assert_eq!(empty.crc32, Some(0));
    assert_eq!(empty.header_offset, 378);
    assert_eq!(empty.data_size, 0);
    assert_eq!(empty.data_range, Some(ByteRange::new(414, 0).unwrap()));
    assert!(archive.extract(RarEntryId(2), &limits).unwrap().is_empty());

    let unicode = &entries[3];
    assert_eq!(unicode.name, "unicode/日本語.txt");
    assert_eq!(unicode.raw_name, "unicode/日本語.txt".as_bytes());
    assert_eq!(unicode.size, Some(19));
    assert_eq!(unicode.crc32, Some(0x5215_6d34));
    assert_eq!(unicode.header_offset, 414);
    assert_eq!(unicode.data_range, Some(ByteRange::new(462, 19).unwrap()));
    assert_eq!(
        archive.extract(RarEntryId(3), &limits).unwrap(),
        "日本語の内容\n".as_bytes()
    );

    let directory = &entries[4];
    assert_eq!(directory.name, "empty-dir");
    assert_eq!(directory.kind, RarEntryKind::Directory);
    assert_eq!(directory.flags, 0x0001);
    assert_eq!(directory.header_flags, 0x0003);
    assert_eq!(directory.size, Some(0));
    assert_eq!(directory.crc32, None);
    assert_eq!(directory.mtime_unix, None);
    assert_eq!(directory.attributes, 0o40755);
    assert_eq!(directory.data_size, 0);
    assert_eq!(directory.data_range, Some(ByteRange::new(519, 0).unwrap()));
    assert_eq!(
        archive.extract(RarEntryId(4), &limits).unwrap_err(),
        RarError::NotExtractable {
            id: RarEntryId(4),
            kind: RarEntryKind::Directory,
        }
    );

    assert!(archive.entry(RarEntryId(5)).is_none());
    assert_eq!(
        archive.extract(RarEntryId(5), &limits).unwrap_err(),
        RarError::UnknownEntry(RarEntryId(5))
    );
}

#[test]
fn mixed_archive_lists_compressed_and_stored_entries_and_only_store_decodes() {
    let bytes = corpus("rar5_mixed.rar");
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let limits = RarLimits::default();

    assert!(!archive.is_solid());
    assert!(!archive.is_multivolume());
    assert_eq!(archive.entries().len(), 2);

    let compressed = &archive.entries()[0];
    assert_eq!(compressed.name, "repeat.txt");
    assert_eq!(compressed.kind, RarEntryKind::File);
    assert_eq!(compressed.method, RarMethod::Compressed(3));
    assert_eq!(compressed.method.as_u8(), 3);
    assert_eq!(compressed.compression.raw, 0x0180);
    assert_eq!(compressed.compression.algorithm_version, 0);
    assert!(!compressed.compression.solid);
    assert_eq!(compressed.compression.dictionary_size, 128 * 1024);
    assert_eq!(compressed.size, Some(7200));
    assert_eq!(compressed.data_size, 62);
    assert_eq!(compressed.crc32, Some(0x4eb3_cbd2));
    assert_eq!(compressed.data_range, Some(ByteRange::new(61, 62).unwrap()));
    let error = archive.extract(RarEntryId(0), &limits).unwrap_err();
    assert_eq!(
        error,
        RarError::Unsupported(RarUnsupported::CompressionMethod { method: 3 })
    );
    assert!(error.to_string().contains("compression method 3"));
    assert!(error.to_string().contains("only Store (method 0)"));

    let stored = &archive.entries()[1];
    assert_eq!(stored.name, "random.bin");
    assert_eq!(stored.method, RarMethod::Store);
    assert_eq!(stored.compression.raw, 0);
    assert_eq!(stored.size, Some(2048));
    assert_eq!(stored.data_size, 2048);
    assert_eq!(stored.crc32, Some(0xcb4b_5628));
    assert_eq!(stored.data_range, Some(ByteRange::new(160, 2048).unwrap()));
    let extracted = archive.extract(RarEntryId(1), &limits).unwrap();
    assert_eq!(extracted, random_bytes());
    assert_eq!(crc32(&extracted), 0xcb4b_5628);
}

#[test]
fn rar5_compression_methods_one_through_five_remain_listed_with_original_method() {
    assert_eq!(crc32(&repeat_text()), 0x4eb3_cbd2);
    for method in 1u8..=5 {
        let bytes = corpus(&format!("rar5_method{method}.rar"));
        let input = BytesInput::new(bytes);
        let archive = parse(&input).unwrap();
        assert_eq!(archive.entries().len(), 1);
        let entry = &archive.entries()[0];
        assert_eq!(entry.name, "repeat.txt");
        assert_eq!(entry.kind, RarEntryKind::File);
        assert_eq!(entry.method, RarMethod::Compressed(method));
        assert_eq!(entry.method.as_u8(), method);
        assert_eq!(entry.compression.raw, u64::from(method) << 7);
        assert_eq!(entry.compression.algorithm_version, 0);
        assert!(!entry.compression.solid);
        assert_eq!(entry.compression.dictionary_size, 128 * 1024);
        assert_eq!(entry.size, Some(7200));
        let expected_packed = if method == 1 { 63 } else { 62 };
        assert_eq!(entry.data_size, expected_packed);
        assert_eq!(entry.crc32, Some(0x4eb3_cbd2));
        let error = archive
            .extract(RarEntryId(0), &RarLimits::default())
            .unwrap_err();
        assert_eq!(
            error,
            RarError::Unsupported(RarUnsupported::CompressionMethod { method })
        );
        let message = error.to_string();
        assert!(message.contains(&format!("compression method {method}")));
        assert!(message.contains("not supported"));
        assert!(message.contains("only Store (method 0)"));
    }
}

#[test]
fn solid_archive_is_listed_but_extraction_is_explicitly_unsupported() {
    let bytes = corpus("rar5_solid.rar");
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let limits = RarLimits::default();

    assert!(archive.main_header().is_solid());
    assert_eq!(archive.main_header().flags, 0x0004);
    assert!(archive.is_solid());
    assert!(!archive.is_multivolume());
    assert_eq!(archive.entries().len(), 2);

    let first = &archive.entries()[0];
    assert_eq!(first.name, "solid_a.txt");
    assert_eq!(first.method, RarMethod::Compressed(3));
    assert_eq!(first.compression.raw, 0x0d80);
    assert!(!first.is_solid());
    assert_eq!(first.compression.dictionary_size, 1024 * 1024);
    assert_eq!(first.size, Some(6600));
    assert_eq!(first.crc32, Some(0xe2d6_e422));

    let second = &archive.entries()[1];
    assert_eq!(second.name, "solid_b.txt");
    assert_eq!(second.method, RarMethod::Compressed(3));
    assert_eq!(second.compression.raw, 0x0dc0);
    assert!(second.is_solid());
    assert!(second.compression.solid);
    assert_eq!(second.compression.dictionary_size, 1024 * 1024);
    assert_eq!(second.size, Some(6619));
    assert_eq!(second.crc32, Some(0xbf76_4ec5));

    for id in [RarEntryId(0), RarEntryId(1)] {
        let error = archive.extract(id, &limits).unwrap_err();
        assert_eq!(error, RarError::Unsupported(RarUnsupported::Solid));
        assert!(error.to_string().contains("solid"));
        assert!(error.to_string().contains("not supported"));
    }
}

#[test]
fn encrypted_headers_are_rejected_and_encrypted_entry_is_listed_but_not_decrypted() {
    let headers_bytes = corpus("rar5_encrypted_headers.rar");
    let headers_input = BytesInput::new(headers_bytes);
    let error = parse(&headers_input).unwrap_err();
    assert_eq!(
        error,
        RarError::Unsupported(RarUnsupported::EncryptedHeaders)
    );
    assert!(error.to_string().contains("encrypted headers"));
    assert!(error.to_string().contains("not supported"));

    let entry_bytes = corpus("rar5_encrypted_entry.rar");
    let entry_input = BytesInput::new(entry_bytes);
    let archive = parse(&entry_input).unwrap();
    assert_eq!(archive.entries().len(), 1);
    let entry = &archive.entries()[0];
    assert_eq!(entry.name, "hello.txt");
    assert_eq!(entry.kind, RarEntryKind::File);
    assert_eq!(entry.method, RarMethod::Store);
    assert!(entry.encrypted);
    assert!(entry.is_encrypted());
    assert_eq!(entry.header_flags, 0x0003);
    assert_eq!(entry.data_size, 16);
    assert_eq!(entry.size, Some(11));
    // The header CRC is a tweaked checksum for encrypted entries; it is
    // preserved as metadata but never used for a plain CRC check.
    assert_eq!(entry.crc32, Some(0x33f0_7018));
    let encryption = entry.encryption.as_ref().unwrap();
    assert_eq!(encryption.version, 0);
    assert_eq!(encryption.flags, 0x0003);
    assert_eq!(encryption.kdf_count, 15);
    assert_eq!(encryption.salt.len(), 16);
    assert_eq!(encryption.iv.len(), 16);
    assert_ne!(encryption.salt, [0u8; 16]);
    assert_ne!(encryption.iv, [0u8; 16]);

    let error = archive
        .extract(RarEntryId(0), &RarLimits::default())
        .unwrap_err();
    assert_eq!(error, RarError::Unsupported(RarUnsupported::EncryptedEntry));
    assert!(error.to_string().contains("encrypted"));
    assert!(error.to_string().contains("decryption is not supported"));
}

#[test]
fn service_headers_are_parsed_separately_from_file_entries() {
    let bytes = corpus("rar5_services.rar");
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let limits = RarLimits::default();

    assert!(archive.main_header().has_recovery_record());
    assert_eq!(archive.main_header().flags, 0x0008);
    assert!(!archive.is_solid());
    assert!(!archive.is_multivolume());
    assert_eq!(archive.entries().len(), 1);
    assert_eq!(archive.services().len(), 2);

    let hello = &archive.entries()[0];
    assert_eq!(hello.id, RarEntryId(0));
    assert_eq!(hello.name, "hello.txt");
    assert_eq!(hello.kind, RarEntryKind::File);
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap(),
        b"hello rar5\n"
    );

    let comment = &archive.services()[0];
    assert_eq!(comment.id, RarEntryId(0));
    assert_eq!(comment.name, "CMT");
    assert_eq!(comment.raw_name, b"CMT");
    assert_eq!(comment.kind, RarEntryKind::Service);
    assert_eq!(comment.method, RarMethod::Store);
    assert_eq!(comment.flags, 0x0004);
    assert_eq!(comment.header_flags, 0x0002);
    assert_eq!(comment.size, Some(28));
    assert_eq!(comment.data_size, 28);
    assert_eq!(comment.crc32, Some(0xf24f_acaf));
    assert_eq!(comment.attributes, 0);
    assert_eq!(comment.mtime_unix, None);
    assert_eq!(comment.data_range, Some(ByteRange::new(50, 28).unwrap()));
    assert_eq!(
        archive.extract_entry(comment, &limits).unwrap_err(),
        RarError::NotExtractable {
            id: RarEntryId(0),
            kind: RarEntryKind::Service,
        }
    );

    let recovery = &archive.services()[1];
    assert_eq!(recovery.id, RarEntryId(1));
    assert_eq!(recovery.name, "RR");
    assert_eq!(recovery.kind, RarEntryKind::Service);
    assert_eq!(recovery.method, RarMethod::Store);
    assert_eq!(recovery.flags, 0);
    assert_eq!(recovery.header_flags, 0x0007);
    assert_eq!(recovery.size, Some(206));
    assert_eq!(recovery.data_size, 206);
    assert_eq!(recovery.crc32, None);
    assert_eq!(recovery.attributes, 0);
    assert_eq!(recovery.data_range, Some(ByteRange::new(148, 206).unwrap()));
    assert_eq!(
        archive.extract_entry(recovery, &limits).unwrap_err(),
        RarError::NotExtractable {
            id: RarEntryId(1),
            kind: RarEntryKind::Service,
        }
    );

    // Service data is not addressable as a file entry ID.
    assert_eq!(archive.entries().len(), 1);
    assert_eq!(
        archive.extract(RarEntryId(1), &limits).unwrap_err(),
        RarError::UnknownEntry(RarEntryId(1))
    );
}

#[test]
fn quick_open_service_header_and_large_store_entries_are_handled() {
    let bytes = corpus("rar5_quickopen.rar");
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let limits = RarLimits::default();

    assert!(!archive.is_solid());
    assert!(!archive.is_multivolume());
    assert_eq!(archive.entries().len(), 2);
    assert_eq!(archive.services().len(), 1);

    let first = &archive.entries()[0];
    assert_eq!(first.name, "solid_a.txt");
    assert_eq!(first.method, RarMethod::Store);
    assert_eq!(first.size, Some(6600));
    assert_eq!(first.crc32, Some(0xe2d6_e422));
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), solid_a());

    let second = &archive.entries()[1];
    assert_eq!(second.name, "solid_b.txt");
    assert_eq!(second.method, RarMethod::Store);
    assert_eq!(second.size, Some(6619));
    assert_eq!(second.crc32, Some(0xbf76_4ec5));
    assert_eq!(archive.extract(RarEntryId(1), &limits).unwrap(), solid_b());

    let quick_open = &archive.services()[0];
    assert_eq!(quick_open.name, "QO");
    assert_eq!(quick_open.kind, RarEntryKind::Service);
    assert_eq!(quick_open.method, RarMethod::Store);
    assert_eq!(quick_open.header_flags, 0x0006);
    assert_eq!(quick_open.flags, 0);
    assert_eq!(quick_open.size, Some(94));
    assert_eq!(quick_open.data_size, 94);
    assert_eq!(quick_open.crc32, None);
    assert_eq!(quick_open.attributes, 0);
    assert!(quick_open.data_range.is_some());
}

#[test]
fn links_are_classified_from_redirection_records_and_never_extracted() {
    let bytes = corpus("rar5_links.rar");
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let limits = RarLimits::default();
    assert_eq!(archive.entries().len(), 3);
    assert!(archive.services().is_empty());

    let target = &archive.entries()[0];
    assert_eq!(target.name, "links/target.txt");
    assert_eq!(target.kind, RarEntryKind::File);
    assert!(target.redirection.is_none());
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap(),
        b"link target contents\n"
    );

    let symlink = &archive.entries()[1];
    assert_eq!(symlink.name, "links/symlink.txt");
    assert_eq!(symlink.kind, RarEntryKind::Symlink);
    assert_eq!(symlink.method, RarMethod::Store);
    assert_eq!(symlink.size, Some(10));
    assert_eq!(symlink.data_size, 0);
    assert_eq!(symlink.crc32, Some(0));
    assert_eq!(symlink.mtime_unix, None);
    assert_eq!(symlink.attributes, 0o120_755);
    let redirection = symlink.redirection.as_ref().unwrap();
    assert_eq!(redirection.kind, RarRedirectionType::UnixSymlink);
    assert_eq!(redirection.flags, 0);
    assert!(!redirection.target_is_directory);
    assert_eq!(redirection.target, "target.txt");
    let error = archive.extract(RarEntryId(1), &limits).unwrap_err();
    assert_eq!(
        error,
        RarError::NotExtractable {
            id: RarEntryId(1),
            kind: RarEntryKind::Symlink,
        }
    );
    assert!(error.to_string().contains("symbolic link"));
    assert!(error.to_string().contains("cannot be extracted"));

    let hardlink = &archive.entries()[2];
    assert_eq!(hardlink.name, "links/hardlink.txt");
    assert_eq!(hardlink.kind, RarEntryKind::HardLink);
    assert_eq!(hardlink.size, Some(21));
    assert_eq!(hardlink.data_size, 0);
    let redirection = hardlink.redirection.as_ref().unwrap();
    assert_eq!(redirection.kind, RarRedirectionType::HardLink);
    assert_eq!(redirection.flags, 0);
    assert!(!redirection.target_is_directory);
    assert_eq!(redirection.target, "links/target.txt");
    assert_eq!(
        archive.extract(RarEntryId(2), &limits).unwrap_err(),
        RarError::NotExtractable {
            id: RarEntryId(2),
            kind: RarEntryKind::HardLink,
        }
    );
}

#[test]
fn multi_volume_parts_are_listed_but_never_extracted() {
    let limits = RarLimits::default();

    let part1_bytes = corpus("rar5_multi.part1.rar");
    let part1_input = BytesInput::new(part1_bytes);
    let part1 = parse(&part1_input).unwrap();
    assert!(part1.is_multivolume());
    assert!(part1.main_header().is_volume());
    assert_eq!(part1.main_header().flags, 0x0001);
    assert_eq!(part1.main_header().volume_number, None);
    assert_eq!(part1.entries().len(), 1);
    let entry = &part1.entries()[0];
    assert_eq!(entry.name, "big.bin");
    assert_eq!(entry.kind, RarEntryKind::File);
    assert_eq!(entry.method, RarMethod::Store);
    assert_eq!(entry.size, Some(3000));
    assert_eq!(entry.data_size, 1911);
    assert_eq!(entry.header_flags, 0x0012);
    assert!(entry.is_split());
    assert_eq!(entry.data_range, Some(ByteRange::new(58, 1911).unwrap()));
    assert_eq!(part1.end_offset(), 1977);
    assert_eq!(part1.trailing_bytes(), 71);
    let error = part1.extract(RarEntryId(0), &limits).unwrap_err();
    assert_eq!(error, RarError::Unsupported(RarUnsupported::MultiVolume));
    assert!(error.to_string().contains("multi-volume"));
    assert!(error.to_string().contains("not supported"));

    let part2_bytes = corpus("rar5_multi.part2.rar");
    let part2_input = BytesInput::new(part2_bytes);
    let part2 = parse(&part2_input).unwrap();
    assert!(part2.is_multivolume());
    assert!(part2.main_header().is_volume());
    assert_eq!(part2.main_header().flags, 0x0003);
    assert_eq!(part2.main_header().volume_number, Some(1));
    assert_eq!(part2.entries().len(), 1);
    let entry = &part2.entries()[0];
    assert_eq!(entry.name, "big.bin");
    assert_eq!(entry.method, RarMethod::Store);
    assert_eq!(entry.size, Some(3000));
    assert_eq!(entry.data_size, 1089);
    assert_eq!(entry.header_flags, 0x000a);
    assert!(entry.is_split());
    assert_eq!(entry.data_range.unwrap().len(), 1089);
    assert_eq!(part2.trailing_bytes(), 0);
    assert_eq!(
        part2.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::Unsupported(RarUnsupported::MultiVolume)
    );
}

// ---------------------------------------------------------------------------
// Limits and corruption of real fixtures
// ---------------------------------------------------------------------------

#[test]
fn limits_are_enforced_before_allocation() {
    let bytes = corpus("rar5_store.rar");
    let input = BytesInput::new(bytes);
    let default_limits = RarLimits::default();
    assert_eq!(default_limits.max_entries, 10_000);
    assert_eq!(default_limits.max_header_bytes, 2 * 1024 * 1024);
    assert_eq!(default_limits.max_metadata_bytes, 16 * 1024 * 1024);
    assert_eq!(default_limits.max_name_bytes, 4096);
    assert_eq!(default_limits.max_extra_bytes, 1024 * 1024);
    assert_eq!(default_limits.max_data_bytes, 512 * 1024 * 1024);
    assert!(RarArchive::parse(&input, &default_limits).is_ok());

    let mut limits = RarLimits {
        max_entries: 2,
        ..RarLimits::default()
    };
    assert!(matches!(
        RarArchive::parse(&input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "entries",
            limit: 2,
            ..
        }
    ));
    limits.max_entries = 4;
    assert!(RarArchive::parse(&input, &limits).is_err());
    limits.max_entries = 5;
    assert!(RarArchive::parse(&input, &limits).is_ok());

    let mut limits = RarLimits {
        max_header_bytes: 16,
        ..RarLimits::default()
    };
    assert!(matches!(
        RarArchive::parse(&input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "header",
            limit: 16,
            offset: 24,
        }
    ));
    limits.max_header_bytes = 43;
    assert!(RarArchive::parse(&input, &limits).is_ok());

    let mut limits = RarLimits {
        max_metadata_bytes: 40,
        ..RarLimits::default()
    };
    assert!(matches!(
        RarArchive::parse(&input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "metadata",
            limit: 40,
            offset: 24,
        }
    ));
    limits.max_metadata_bytes = 222;
    assert!(matches!(
        RarArchive::parse(&input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "metadata",
            limit: 222,
            offset: 519,
        }
    ));
    limits.max_metadata_bytes = 223;
    assert!(RarArchive::parse(&input, &limits).is_ok());

    let mut limits = RarLimits {
        max_name_bytes: 8,
        ..RarLimits::default()
    };
    assert!(matches!(
        RarArchive::parse(&input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "name",
            limit: 8,
            ..
        }
    ));
    limits.max_name_bytes = 20;
    assert!(matches!(
        RarArchive::parse(&input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "name",
            limit: 20,
            ..
        }
    ));
    limits.max_name_bytes = 21;
    assert!(RarArchive::parse(&input, &limits).is_ok());

    let mut limits = RarLimits {
        max_extra_bytes: 10,
        ..RarLimits::default()
    };
    assert!(matches!(
        RarArchive::parse(&input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "extra",
            limit: 10,
            offset: 481,
        }
    ));
    limits.max_extra_bytes = 11;
    assert!(RarArchive::parse(&input, &limits).is_ok());

    let mut limits = RarLimits {
        max_data_bytes: 10,
        ..RarLimits::default()
    };
    let archive = RarArchive::parse(&input, &limits).unwrap();
    assert!(matches!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "data",
            limit: 10,
            ..
        }
    ));
    assert!(archive.extract(RarEntryId(2), &limits).unwrap().is_empty());
    limits.max_data_bytes = 11;
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap(),
        b"hello rar5\n"
    );
    assert!(matches!(
        archive.extract(RarEntryId(1), &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "data",
            limit: 11,
            ..
        }
    ));
    limits.max_data_bytes = 266;
    assert_eq!(
        archive.extract(RarEntryId(1), &limits).unwrap(),
        nested_bytes()
    );

    let encrypted_bytes = corpus("rar5_encrypted_entry.rar");
    let encrypted_input = BytesInput::new(encrypted_bytes);
    let mut limits = RarLimits {
        max_extra_bytes: 48,
        ..RarLimits::default()
    };
    assert!(matches!(
        RarArchive::parse(&encrypted_input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "extra",
            limit: 48,
            ..
        }
    ));
    limits.max_extra_bytes = 49;
    assert!(RarArchive::parse(&encrypted_input, &limits).is_ok());
}

#[test]
fn corruption_of_header_crc_and_data_is_detected() {
    let original = corpus("rar5_store.rar");
    let limits = RarLimits::default();

    // Flip a byte inside the main header body: CRC covers size field + body.
    let mut bytes = original.clone();
    bytes[16] ^= 0x01; // archive flags 0 -> 1
    let expected = crc32(&bytes[12..24]);
    let input = BytesInput::new(bytes);
    let error = parse(&input).unwrap_err();
    assert_eq!(
        error,
        RarError::HeaderCrcMismatch {
            offset: 8,
            expected: 0xeb82_e1f3,
            actual: expected,
        }
    );
    assert!(error.to_string().contains("CRC32 mismatch"));

    // Flip a byte inside the first file header body.
    let mut bytes = original.clone();
    bytes[30] ^= 0x01;
    let expected = crc32(&bytes[28..60]);
    let input = BytesInput::new(bytes);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::HeaderCrcMismatch {
            offset: 24,
            expected: 0x38fb_5141,
            actual: expected,
        }
    );

    // Flip a stored CRC byte itself.
    let mut bytes = original.clone();
    bytes[24] ^= 0x01;
    let input = BytesInput::new(bytes);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::HeaderCrcMismatch {
            offset: 24,
            expected: 0x38fb_5140,
            actual: 0x38fb_5141,
        }
    );

    // Flip a byte in the main extra area (locator record).
    let mut bytes = original.clone();
    bytes[17] ^= 0x01;
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::HeaderCrcMismatch { offset: 8, .. }
    ));

    // Flip one byte of hello.txt data. Headers stay valid; extraction reports
    // the CRC mismatch and the other entries remain extractable.
    let mut bytes = original.clone();
    bytes[60] ^= 0x20; // 'h' -> 'H'
    let actual = crc32(&bytes[60..71]);
    assert_ne!(actual, 0xe406_4384);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let error = archive.extract(RarEntryId(0), &limits).unwrap_err();
    assert_eq!(
        error,
        RarError::DataCrcMismatch {
            id: RarEntryId(0),
            expected: 0xe406_4384,
            actual,
        }
    );
    assert!(error.to_string().contains("data CRC32 mismatch"));
    assert_eq!(
        archive.extract(RarEntryId(1), &limits).unwrap(),
        nested_bytes()
    );
    assert_eq!(
        archive.extract(RarEntryId(3), &limits).unwrap(),
        "日本語の内容\n".as_bytes()
    );

    // Flip a byte in the nested binary data.
    let mut bytes = original.clone();
    bytes[112] ^= 0x80;
    let actual = crc32(&bytes[112..378]);
    assert_ne!(actual, 0xf03e_e96a);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert_eq!(
        archive.extract(RarEntryId(1), &limits).unwrap_err(),
        RarError::DataCrcMismatch {
            id: RarEntryId(1),
            expected: 0xf03e_e96a,
            actual,
        }
    );
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap(),
        b"hello rar5\n"
    );
}

#[test]
fn truncation_and_missing_end_marker_are_reported() {
    let original = corpus("rar5_store.rar");
    assert_eq!(original.len(), 527);

    for cut in [0usize, 1, 6] {
        let input = BytesInput::new(original[..cut].to_vec());
        assert_eq!(parse(&input).unwrap_err(), RarError::NotRar);
    }
    for cut in [9usize, 12, 13, 16, 23] {
        let input = BytesInput::new(original[..cut].to_vec());
        assert!(
            matches!(parse(&input).unwrap_err(), RarError::UnexpectedEof { .. }),
            "cut {cut}"
        );
    }
    let input = BytesInput::new(original[..8].to_vec());
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("main archive header is missing")
    ));

    // Cuts inside headers, data areas, and before/inside the end marker.
    for cut in [
        24usize, 28, 40, 59, 60, 70, 71, 100, 377, 378, 413, 414, 480, 481, 518, 519, 520, 526,
    ] {
        let input = BytesInput::new(original[..cut].to_vec());
        let error = parse(&input).unwrap_err();
        assert!(
            matches!(error, RarError::UnexpectedEof { .. }),
            "cut {cut} produced {error:?}"
        );
    }
    let input = BytesInput::new(original[..519].to_vec());
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::UnexpectedEof {
            offset: 519,
            needed: 4,
        }
    );

    // Extra bytes after the end header are allowed by the RAR5 note and are
    // counted but never interpreted.
    let mut with_trailing = original.clone();
    with_trailing.extend_from_slice(b"third-party signature bytes");
    let trailing_len = with_trailing.len() as u64 - 527;
    let input = BytesInput::new(with_trailing);
    let archive = parse(&input).unwrap();
    assert_eq!(archive.end_offset(), 527);
    assert_eq!(archive.trailing_bytes(), trailing_len);
    assert_eq!(archive.entries().len(), 5);
    assert_eq!(
        archive
            .extract(RarEntryId(0), &RarLimits::default())
            .unwrap(),
        b"hello rar5\n"
    );
}

// ---------------------------------------------------------------------------
// Spec-derived synthetic archives
// ---------------------------------------------------------------------------

#[test]
fn synthetic_store_archive_handles_optional_crc_unknown_size_and_mismatches() {
    let limits = RarLimits::default();

    let bytes = archive_with(&[FileSpec::new(b"a.txt", b"abc")]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.kind, RarEntryKind::File);
    assert_eq!(entry.method, RarMethod::Store);
    assert_eq!(entry.size, Some(3));
    assert_eq!(entry.crc32, Some(crc32(b"abc")));
    assert_eq!(entry.mtime_unix, Some(1_704_132_245));
    assert_eq!(entry.attributes, 0o100_644);
    assert_eq!(entry.host_os, RarHostOs::Unix);
    assert_eq!(entry.flags, 0x0006);
    assert_eq!(entry.header_flags, 0x0002);
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"abc");

    // Without CRC32 or time flags there is nothing to verify; extraction
    // returns the stored bytes and reports crc32 = None.
    let bytes = archive_with(&[FileSpec::new(b"nocrc", b"raw").flags(0)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.crc32, None);
    assert_eq!(entry.mtime_unix, None);
    assert_eq!(entry.size, Some(3));
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"raw");

    // Unknown unpacked size is preserved as None and refused on extraction.
    let bytes = archive_with(&[FileSpec::new(b"unknown", b"abc").flags(0x0008).size(999)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.size, None);
    assert_eq!(entry.data_size, 3);
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::Unsupported(RarUnsupported::UnknownUnpackedSize)
    );

    // Declared unpacked size differs from the Store data length.
    let bytes = archive_with(&[FileSpec::new(b"short", b"abc").flags(0).size(5)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.size, Some(5));
    assert_eq!(entry.data_size, 3);
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::SizeMismatch {
            id: RarEntryId(0),
            declared: 5,
            actual: 3,
        }
    );

    // A nonzero declared size without a data area.
    let bytes = archive_with(&[FileSpec::new(b"nodata", b"")
        .flags(0)
        .size(3)
        .no_data_area()]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.data_range, None);
    assert_eq!(entry.data_size, 0);
    assert_eq!(entry.size, Some(3));
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::MissingData { id: RarEntryId(0) }
    );

    // Zero-length file without a data area is valid.
    let bytes = archive_with(&[FileSpec::new(b"zero", b"").flags(0).no_data_area()]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert_eq!(archive.entries()[0].data_range, None);
    assert_eq!(archive.entries()[0].size, Some(0));
    assert!(archive.extract(RarEntryId(0), &limits).unwrap().is_empty());

    // Zero-length file with an empty data area and CRC32 0.
    let bytes = archive_with(&[FileSpec::new(b"zero-data", b"")]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.data_size, 0);
    assert_eq!(entry.data_range.unwrap().len(), 0);
    assert_eq!(entry.crc32, Some(0));
    assert!(archive.extract(RarEntryId(0), &limits).unwrap().is_empty());

    // Explicit wrong CRC32.
    let bytes = archive_with(&[FileSpec::new(b"badcrc", b"abc")
        .flags(0x0004)
        .crc(0xdead_beef)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let error = archive.extract(RarEntryId(0), &limits).unwrap_err();
    assert_eq!(
        error,
        RarError::DataCrcMismatch {
            id: RarEntryId(0),
            expected: 0xdead_beef,
            actual: crc32(b"abc"),
        }
    );
    assert!(error.to_string().contains("data CRC32 mismatch"));

    // Reserved methods 6 and 7 stay listed and fail with their original
    // method number.
    for method in 6u8..=7 {
        let bytes =
            archive_with(&[FileSpec::new(b"reserved", b"abc").comp_info(u64::from(method) << 7)]);
        let input = BytesInput::new(bytes);
        let archive = parse(&input).unwrap();
        let entry = &archive.entries()[0];
        assert_eq!(entry.method, RarMethod::Reserved(method));
        assert_eq!(entry.method.as_u8(), method);
        assert_eq!(
            archive.extract(RarEntryId(0), &limits).unwrap_err(),
            RarError::Unsupported(RarUnsupported::CompressionMethod { method })
        );
    }
}

#[test]
fn synthetic_compression_info_preserves_version_one_dictionary_and_solid_bits() {
    let limits = RarLimits::default();
    let raw = 1u64 | (5u64 << 7) | (4u64 << 10) | (8u64 << 15) | (1u64 << 20);
    let bytes = archive_with(&[FileSpec::new(b"v1", b"abc").comp_info(raw)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.compression.raw, raw);
    assert_eq!(entry.compression.algorithm_version, 1);
    assert!(!entry.compression.solid);
    assert_eq!(entry.method, RarMethod::Compressed(5));
    assert_eq!(entry.compression.dictionary_size, 2_621_440);
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::Unsupported(RarUnsupported::CompressionMethod { method: 5 })
    );

    // A file with the solid bit marks the archive solid even if the main
    // header forgot the archive-level flag; Store extraction is refused.
    let solid_raw = 0x40 | (3u64 << 7);
    let bytes = archive_with(&[FileSpec::new(b"solid", b"abc").comp_info(solid_raw)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert!(archive.is_solid());
    assert!(archive.entries()[0].is_solid());
    assert_eq!(archive.entries()[0].method, RarMethod::Compressed(3));
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::Unsupported(RarUnsupported::Solid)
    );

    // Store data stays decodable regardless of unused dictionary bits.
    let bytes = archive_with(&[FileSpec::new(b"store-bigdict", b"abc").comp_info(5u64 << 10)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, RarMethod::Store);
    assert_eq!(entry.compression.dictionary_size, 4 * 1024 * 1024);
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"abc");
}

#[test]
fn synthetic_extra_records_are_validated_and_parsed() {
    let limits = RarLimits::default();

    let mut hash_record = vint(0);
    hash_record.extend_from_slice(&[0xab; 32]);
    let mut version_record = vint(0);
    version_record.extend_from_slice(&vint(7));
    let mut owner_record = vint(0x000f);
    owner_record.extend_from_slice(&vint(5));
    owner_record.extend_from_slice(b"alice");
    owner_record.extend_from_slice(&vint(5));
    owner_record.extend_from_slice(b"staff");
    owner_record.extend_from_slice(&vint(1000));
    owner_record.extend_from_slice(&vint(100));
    let mut time_record = vint(0x001f);
    for seconds in [100u32, 200, 300] {
        time_record.extend_from_slice(&seconds.to_le_bytes());
    }
    for nanos in [1u32, 2, 3] {
        time_record.extend_from_slice(&nanos.to_le_bytes());
    }
    let extra = extra_area(&[
        extra_record(0x7e, &[1, 2, 3]),
        extra_record(0x02, &hash_record),
        extra_record(0x04, &version_record),
        extra_record(0x06, &owner_record),
        extra_record(0x03, &time_record),
    ]);
    let bytes = archive_with(&[FileSpec::new(b"extras", b"payload").extra(extra)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.kind, RarEntryKind::File);
    assert_eq!(entry.header_flags, 0x0003);
    assert_eq!(entry.blake2sp, Some([0xab; 32]));
    assert_eq!(entry.file_version, Some(7));
    assert!(entry.encryption.is_none());
    assert!(entry.redirection.is_none());
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"payload");

    // Encryption record without password-check data: version 0, flags 0,
    // KDF byte, 16-byte salt, 16-byte IV.
    let mut encryption_record = vint(0);
    encryption_record.extend_from_slice(&vint(0));
    encryption_record.push(9);
    encryption_record.extend_from_slice(&[0x11; 16]);
    encryption_record.extend_from_slice(&[0x22; 16]);
    let extra = extra_area(&[extra_record(0x01, &encryption_record)]);
    let bytes = archive_with(&[FileSpec::new(b"enc", b"abc").extra(extra)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.encrypted);
    let encryption = entry.encryption.as_ref().unwrap();
    assert_eq!(encryption.version, 0);
    assert_eq!(encryption.flags, 0);
    assert_eq!(encryption.kdf_count, 9);
    assert_eq!(encryption.salt, [0x11; 16]);
    assert_eq!(encryption.iv, [0x22; 16]);
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::Unsupported(RarUnsupported::EncryptedEntry)
    );

    // Unknown hash type is skipped without claiming a BLAKE2sp digest.
    let extra = extra_area(&[extra_record(0x02, &vint(3))]);
    let bytes = archive_with(&[FileSpec::new(b"other-hash", b"abc").extra(extra)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert!(archive.entries()[0].blake2sp.is_none());
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"abc");
}

#[test]
fn synthetic_malformed_extra_records_are_rejected() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("record exceeds extra area", vec![0x05, 0x7e, 0x00, 0x00]),
        ("zero record size", vec![0x00]),
        ("record size vint truncated", vec![0x80]),
    ];
    for (label, extra) in cases {
        let bytes = archive_with(&[FileSpec::new(b"bad-extra", b"abc").extra(extra)]);
        let input = BytesInput::new(bytes);
        let error = parse(&input).unwrap_err();
        assert!(
            matches!(
                error,
                RarError::InvalidHeader { .. } | RarError::MalformedVint { .. }
            ),
            "{label}: {error:?}"
        );
    }

    // Record length one byte containing only a continuation byte for the
    // record type: the type vint is truncated inside the record.
    let extra = vec![0x01, 0x80];
    let bytes = archive_with(&[FileSpec::new(b"trunc-type", b"abc").extra(extra)]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::MalformedVint {
            entry: Some(RarEntryId(0)),
            reason: RarVintIssue::Truncated,
            ..
        }
    ));

    // Duplicate redirection records.
    let mut extra = extra_record(0x05, &redirection_data(1, 0, b"target"));
    extra.extend_from_slice(&extra_record(0x05, &redirection_data(1, 0, b"other")));
    let bytes = archive_with(&[FileSpec::new(b"dup-link", b"").extra(extra)]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("duplicate")
    ));

    // Invalid UTF-8 link target.
    let extra = extra_record(0x05, &redirection_data(1, 0, &[0xff, 0xfe]));
    let bytes = archive_with(&[FileSpec::new(b"bad-link", b"").extra(extra)]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("UTF-8")
    ));

    // Redirection target length exceeds the record.
    let mut data = vint(1);
    data.extend_from_slice(&vint(0));
    data.extend_from_slice(&vint(100));
    data.extend_from_slice(b"short");
    let bytes = archive_with(&[FileSpec::new(b"long-link", b"").extra(extra_record(0x05, &data))]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("truncated")
    ));

    // Service data record inside a file header.
    let bytes =
        archive_with(&[FileSpec::new(b"svc-in-file", b"abc").extra(extra_record(0x07, &[1]))]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("service data")
    ));

    // Unknown encryption flags.
    let mut data = vint(0);
    data.extend_from_slice(&vint(0x0004));
    data.push(0);
    data.extend_from_slice(&[0u8; 32]);
    let bytes = archive_with(&[FileSpec::new(b"bad-enc", b"abc").extra(extra_record(0x01, &data))]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("encryption flags")
    ));

    // Encryption record missing the IV bytes.
    let mut data = vint(0);
    data.extend_from_slice(&vint(0));
    data.push(0);
    data.extend_from_slice(&[0u8; 20]);
    let bytes =
        archive_with(&[FileSpec::new(b"short-enc", b"abc").extra(extra_record(0x01, &data))]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("truncated")
    ));

    // BLAKE2sp record with fewer than 32 hash bytes.
    let mut data = vint(0);
    data.extend_from_slice(&[0u8; 31]);
    let bytes =
        archive_with(&[FileSpec::new(b"short-hash", b"abc").extra(extra_record(0x02, &data))]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("truncated")
    ));

    // File version flags other than zero.
    let mut data = vint(1);
    data.extend_from_slice(&vint(1));
    let bytes =
        archive_with(&[FileSpec::new(b"bad-version", b"abc").extra(extra_record(0x04, &data))]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("version flags")
    ));

    // Time nanoseconds must be below one second.
    let mut data = vint(0x0013);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&1_000_000_000u32.to_le_bytes());
    let bytes =
        archive_with(&[FileSpec::new(b"bad-time", b"abc").extra(extra_record(0x03, &data))]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("nanoseconds")
    ));

    // Unix owner record whose user-name length exceeds the record.
    let mut data = vint(0x0001);
    data.extend_from_slice(&vint(50));
    data.extend_from_slice(b"bob");
    let bytes =
        archive_with(&[FileSpec::new(b"bad-owner", b"abc").extra(extra_record(0x06, &data))]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("truncated")
    ));

    // Extra size larger than the header body.
    let mut body = vint(2);
    body.extend_from_slice(&vint(0x0001));
    body.extend_from_slice(&vint(100));
    body.extend_from_slice(&vint(0));
    body.extend_from_slice(&vint(0));
    body.extend_from_slice(&vint(0));
    body.extend_from_slice(&vint(0));
    body.extend_from_slice(&vint(1));
    body.push(b'a');
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&main_header_with(0, None, &[]));
    bytes.extend_from_slice(&header_from_body(&body));
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("extra area exceeds")
    ));
}

#[test]
fn synthetic_redirection_types_are_classified_and_refused() {
    let limits = RarLimits::default();
    let cases = [
        (1u64, RarRedirectionType::UnixSymlink, RarEntryKind::Symlink),
        (2, RarRedirectionType::WindowsSymlink, RarEntryKind::Symlink),
        (
            3,
            RarRedirectionType::WindowsJunction,
            RarEntryKind::Special,
        ),
        (4, RarRedirectionType::HardLink, RarEntryKind::HardLink),
        (5, RarRedirectionType::FileCopy, RarEntryKind::Special),
        (9, RarRedirectionType::Unknown(9), RarEntryKind::Special),
    ];
    for (raw_type, expected_type, expected_kind) in cases {
        let flags = if raw_type == 3 { 1 } else { 0 };
        let extra = extra_record(0x05, &redirection_data(raw_type, flags, b"../target"));
        let bytes = archive_with(&[FileSpec::new(b"link-entry", b"").flags(0).extra(extra)]);
        let input = BytesInput::new(bytes);
        let archive = parse(&input).unwrap();
        let entry = &archive.entries()[0];
        assert_eq!(entry.kind, expected_kind, "raw type {raw_type}");
        let redirection = entry.redirection.as_ref().unwrap();
        assert_eq!(redirection.kind, expected_type);
        assert_eq!(redirection.flags, flags);
        assert_eq!(redirection.target_is_directory, flags == 1);
        assert_eq!(redirection.target, "../target");
        assert_eq!(
            archive.extract(RarEntryId(0), &limits).unwrap_err(),
            RarError::NotExtractable {
                id: RarEntryId(0),
                kind: expected_kind,
            }
        );
    }

    // Redirection takes precedence over the directory file flag, so a link to
    // a directory is still classified as a link and refused.
    let extra = extra_record(0x05, &redirection_data(1, 1, b"dir-target"));
    let bytes = archive_with(&[FileSpec::new(b"dirlink", b"").flags(0x0001).extra(extra)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert_eq!(archive.entries()[0].kind, RarEntryKind::Symlink);
    assert!(
        archive.entries()[0]
            .redirection
            .as_ref()
            .unwrap()
            .target_is_directory
    );

    // A directory flag without redirection.
    let bytes = archive_with(&[FileSpec::new(b"plain-dir", b"")
        .flags(0x0001)
        .no_data_area()]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert_eq!(archive.entries()[0].kind, RarEntryKind::Directory);
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::NotExtractable {
            id: RarEntryId(0),
            kind: RarEntryKind::Directory,
        }
    );
}

#[test]
fn synthetic_names_are_validated_as_utf8_without_path_policy() {
    let limits = RarLimits::default();

    // Path policy belongs to the extraction layer: raw traversal-like names
    // are preserved and listed here, never normalized or written.
    for name in [&b"../evil/name"[..], b"/absolute", b"C:\\dir\\file.txt"] {
        let bytes = archive_with(&[FileSpec::new(name, b"x").host_os(0).attributes(0x20)]);
        let input = BytesInput::new(bytes);
        let archive = parse(&input).unwrap();
        let entry = &archive.entries()[0];
        assert_eq!(entry.raw_name, name);
        assert_eq!(entry.name.as_bytes(), name);
        assert_eq!(entry.host_os, RarHostOs::Windows);
        assert_eq!(entry.attributes, 0x20);
        assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"x");
    }

    let bytes = archive_with(&[FileSpec::new(b"host", b"x").host_os(7)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert_eq!(archive.entries()[0].host_os, RarHostOs::Other(7));

    for (name, expected_reason) in [
        (&b"\xff\xfe"[..], "UTF-8"),
        (b"", "empty"),
        (b"a\0b", "NUL"),
    ] {
        let bytes = archive_with(&[FileSpec::new(name, b"x")]);
        let input = BytesInput::new(bytes);
        let error = parse(&input).unwrap_err();
        assert!(
            matches!(error, RarError::InvalidHeader { entry: Some(RarEntryId(0)), reason, .. } if reason.contains(expected_reason)),
            "{name:?}: {error:?}"
        );
    }

    // Name limit is checked against the raw byte length.
    let bytes = archive_with(&[FileSpec::new("日本語".as_bytes(), b"x")]);
    let input = BytesInput::new(bytes);
    let mut limits = RarLimits {
        max_name_bytes: 8,
        ..RarLimits::default()
    };
    assert!(matches!(
        RarArchive::parse(&input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "name",
            limit: 8,
            ..
        }
    ));
    limits.max_name_bytes = 9;
    assert!(RarArchive::parse(&input, &limits).is_ok());
}

#[test]
fn synthetic_vints_and_header_size_edges_are_rejected() {
    // Truncated file-flags vint inside a valid, CRC-correct header.
    let body = [0x02, 0x02, 0x00, 0x80];
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&main_header_with(0, None, &[]));
    bytes.extend_from_slice(&header_from_body(&body));
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::MalformedVint {
            entry: Some(RarEntryId(0)),
            reason: RarVintIssue::Truncated,
            ..
        }
    ));

    // Ten-byte vint whose last byte still has the continuation bit.
    let mut body = vec![0x02, 0x02, 0x00];
    body.extend_from_slice(&[0x80; 10]);
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&main_header_with(0, None, &[]));
    bytes.extend_from_slice(&header_from_body(&body));
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::MalformedVint {
            entry: Some(RarEntryId(0)),
            reason: RarVintIssue::TooLong,
            ..
        }
    ));

    // Ten-byte vint whose last byte is 0x02: overflows u64.
    let mut body = vec![0x02, 0x02, 0x00];
    body.extend_from_slice(&[0x80; 9]);
    body.push(0x02);
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&main_header_with(0, None, &[]));
    bytes.extend_from_slice(&header_from_body(&body));
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::MalformedVint {
            entry: Some(RarEntryId(0)),
            reason: RarVintIssue::Overflow,
            ..
        }
    ));

    // A maximum u64 vint is accepted for a non-flag field (compression info).
    let max_vint = {
        let mut encoded = vec![0xffu8; 9];
        encoded.push(0x01);
        encoded
    };
    let mut fields = vint(0); // file flags
    fields.extend_from_slice(&vint(0)); // unpacked size
    fields.extend_from_slice(&vint(0)); // attributes
    fields.extend_from_slice(&max_vint); // compression info
    fields.extend_from_slice(&vint(1)); // host OS
    fields.extend_from_slice(&vint(1)); // name length
    fields.push(b'x');
    let mut body = vint(2);
    body.extend_from_slice(&vint(0x0002));
    body.extend_from_slice(&vint(0));
    body.extend_from_slice(&fields);
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&main_header_with(0, None, &[]));
    bytes.extend_from_slice(&header_from_body(&body));
    bytes.extend_from_slice(&end_header(false));
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.name, "x");
    assert_eq!(entry.compression.raw, u64::MAX);
    assert_eq!(entry.compression.algorithm_version, 63);
    assert!(entry.compression.solid);
    assert_eq!(entry.method, RarMethod::Reserved(7));
    assert_eq!(entry.compression.dictionary_size, 128 * 1024 * (1u64 << 31));

    // Non-canonical (preallocated) vints are accepted: 6 encoded as
    // 0x86 0x80 0x00.
    let mut fields = vec![0x86, 0x80, 0x00];
    fields.extend_from_slice(&vint(3)); // unpacked size
    fields.extend_from_slice(&vint(0)); // attributes
    fields.extend_from_slice(&1_704_132_245u32.to_le_bytes()); // mtime
    fields.extend_from_slice(&crc32(b"abc").to_le_bytes()); // data CRC32
    fields.extend_from_slice(&vint(0)); // compression info
    fields.extend_from_slice(&vint(1)); // host OS
    fields.extend_from_slice(&vint(1));
    fields.push(b'y');
    let mut body = vint(2);
    body.extend_from_slice(&vint(0x0002));
    body.extend_from_slice(&vint(3));
    body.extend_from_slice(&fields);
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&main_header_with(0, None, &[]));
    bytes.extend_from_slice(&header_from_body(&body));
    bytes.extend_from_slice(b"abc");
    bytes.extend_from_slice(&end_header(false));
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.flags, 0x0006);
    assert_eq!(entry.crc32, Some(crc32(b"abc")));
    assert_eq!(
        archive
            .extract(RarEntryId(0), &RarLimits::default())
            .unwrap(),
        b"abc"
    );

    // Header size vint longer than three bytes.
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&[0u8; 4]);
    bytes.extend_from_slice(&[0x80, 0x80, 0x80, 0x00]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { offset: 8, reason, .. } if reason.contains("longer than 3 bytes")
    ));

    // Header size vint truncated at EOF.
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&[0u8; 4]);
    bytes.push(0x80);
    let input = BytesInput::new(bytes);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::UnexpectedEof {
            offset: 13,
            needed: 1,
        }
    );

    // Header size smaller than the two mandatory vints.
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&[0u8; 4]);
    bytes.extend_from_slice(&[0x01, 0x01]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { offset: 8, reason, .. } if reason.contains("too small")
    ));

    // Header size larger than the configured header limit.
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(&[0u8; 4]);
    bytes.extend_from_slice(&vint(20));
    bytes.extend_from_slice(&[0u8; 20]);
    let input = BytesInput::new(bytes);
    let limits = RarLimits {
        max_header_bytes: 19,
        ..RarLimits::default()
    };
    assert!(matches!(
        RarArchive::parse(&input, &limits).unwrap_err(),
        RarError::LimitExceeded {
            resource: "header",
            limit: 19,
            offset: 8,
        }
    ));

    // Header body truncated despite a complete size vint.
    let mut bytes = RAR5_SIGNATURE.to_vec();
    bytes.extend_from_slice(
        &crc32(&{
            let mut input = vint(10);
            input.extend_from_slice(&[0u8; 5]);
            input
        })
        .to_le_bytes(),
    );
    bytes.extend_from_slice(&vint(10));
    bytes.extend_from_slice(&[0u8; 5]);
    let input = BytesInput::new(bytes);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::UnexpectedEof {
            offset: 13,
            needed: 10,
        }
    );
}

#[test]
fn synthetic_header_order_unknown_types_and_archive_flags() {
    let limits = RarLimits::default();
    let main = main_header_with(0, None, &[]);
    let end = end_header(false);
    let file = FileSpec::new(b"f", b"x").build();

    // File before main.
    let bytes = archive_from_parts(&[file.clone(), main.clone(), end.clone()]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("must precede")
    ));

    // Duplicate main.
    let bytes = archive_from_parts(&[main.clone(), main.clone(), end.clone()]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("duplicate")
    ));

    // End before main.
    let bytes = archive_from_parts(&[end.clone(), main.clone()]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("must precede")
    ));

    // Encryption header first: encrypted headers, even with no fields.
    let encryption = header(4, 0, &[], None, &[]);
    let bytes = archive_from_parts(std::slice::from_ref(&encryption));
    let input = BytesInput::new(bytes);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::Unsupported(RarUnsupported::EncryptedHeaders)
    );

    // Encryption header after main is structurally invalid.
    let bytes = archive_from_parts(&[main.clone(), encryption, end.clone()]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("encryption header")
    ));

    // Unknown header type without the skip-if-unknown flag.
    let unknown = header(9, 0x0002, &[], Some(3), &[]);
    let mut parts = vec![main.clone(), unknown];
    parts.push(b"abc".to_vec());
    parts.push(end.clone());
    let bytes = archive_from_parts(&parts);
    let input = BytesInput::new(bytes);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::Unsupported(RarUnsupported::UnknownHeaderType(9))
    );

    // Unknown header type with the skip-if-unknown flag is skipped together
    // with its data area, and following entries remain parseable.
    let unknown_skip = header(9, 0x0006, &[], Some(3), &[]);
    let mut parts = vec![main.clone(), unknown_skip];
    parts.push(b"abc".to_vec());
    parts.push(file.clone());
    parts.push(end.clone());
    let bytes = archive_from_parts(&parts);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert_eq!(archive.entries().len(), 1);
    assert_eq!(archive.entries()[0].name, "f");
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"x");

    // Unknown common header flags.
    let bad_main = header(1, 0x0084, &[], None, &vint(0));
    let bytes = archive_from_parts(&[bad_main, end.clone()]);
    let input = BytesInput::new(bytes);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::Unsupported(RarUnsupported::UnknownHeaderFlags(0x0084))
    );

    // Unknown file flags.
    let mut body = vint(2);
    body.extend_from_slice(&vint(0x0002));
    body.extend_from_slice(&vint(0)); // data size
    body.extend_from_slice(&vint(0x0010)); // unknown file flag
    let parts = vec![main.clone(), header_from_body(&body), end.clone()];
    let bytes = archive_from_parts(&parts);
    let input = BytesInput::new(bytes);
    assert_eq!(
        parse(&input).unwrap_err(),
        RarError::Unsupported(RarUnsupported::UnknownFileFlags(0x0010))
    );

    // Unknown end-of-archive flags.
    let bad_end = header(5, 0x0004, &[], None, &vint(0x0002));
    let bytes = archive_from_parts(&[main.clone(), bad_end]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("end of archive flags")
    ));

    // Archive flags: recovery record and lock are metadata only.
    let bytes = archive_from_parts(&[
        main_header_with(0x0008 | 0x0010, None, &[]),
        file.clone(),
        end.clone(),
    ]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert!(archive.main_header().has_recovery_record());
    assert!(archive.main_header().is_locked());
    assert!(!archive.main_header().is_solid());
    assert!(!archive.main_header().is_volume());
    assert!(!archive.is_multivolume());
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"x");

    // Volume number field without the volume flag still marks the archive as
    // multi-volume and refuses extraction.
    let bytes = archive_from_parts(&[
        main_header_with(0x0003, Some(4), &[]),
        file.clone(),
        end.clone(),
    ]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert!(archive.is_multivolume());
    assert!(archive.main_header().is_volume());
    assert_eq!(archive.main_header().volume_number, Some(4));
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::Unsupported(RarUnsupported::MultiVolume)
    );

    // Split header flags alone also mark the archive multi-volume.
    let split_file = FileSpec::new(b"split", b"x")
        .header_extra_flags(0x0010)
        .build();
    let bytes = archive_from_parts(&[main.clone(), split_file, end.clone()]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert!(archive.is_multivolume());
    assert!(archive.entries()[0].is_split());
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::Unsupported(RarUnsupported::MultiVolume)
    );

    // End-of-archive flag pointing at a next volume marks multi-volume.
    let bytes = archive_from_parts(&[main.clone(), file.clone(), end_header(true)]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert!(archive.is_multivolume());
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::Unsupported(RarUnsupported::MultiVolume)
    );

    // A Store entry in an archive whose main header is solid is refused.
    let bytes = archive_from_parts(&[
        main_header_with(0x0004, None, &[]),
        file.clone(),
        end.clone(),
    ]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert!(archive.is_solid());
    assert_eq!(archive.entries()[0].method, RarMethod::Store);
    assert_eq!(
        archive.extract(RarEntryId(0), &limits).unwrap_err(),
        RarError::Unsupported(RarUnsupported::Solid)
    );

    // Valid generic main-header extra records are bounds-checked and skipped.
    let mut locator = vint(0x0001);
    locator.extend_from_slice(&vint(0));
    let main_extra = extra_area(&[extra_record(0x01, &locator), extra_record(0x55, &[1, 2])]);
    let bytes = archive_from_parts(&[
        main_header_with(0, None, &main_extra),
        file.clone(),
        end.clone(),
    ]);
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"x");

    // Malformed main-header extra record is rejected.
    let bad_extra = vec![0x05, 0x01, 0x00];
    let bytes = archive_from_parts(&[
        main_header_with(0, None, &bad_extra),
        file.clone(),
        end.clone(),
    ]);
    let input = BytesInput::new(bytes);
    assert!(matches!(
        parse(&input).unwrap_err(),
        RarError::InvalidHeader { reason, .. } if reason.contains("extra record exceeds")
    ));

    // Trailing data after the end header is counted and ignored.
    let mut bytes = archive_from_parts(&[main, file, end]);
    bytes.extend_from_slice(b"tail");
    let input = BytesInput::new(bytes);
    let archive = parse(&input).unwrap();
    assert_eq!(archive.trailing_bytes(), 4);
    assert_eq!(archive.extract(RarEntryId(0), &limits).unwrap(), b"x");
}

#[test]
fn input_adapter_failures_are_reported_as_input_errors() {
    struct FailingInput;
    impl ArchiveInput for FailingInput {
        fn len(&self) -> u64 {
            8
        }

        fn read_exact_at(&self, offset: u64, _buffer: &mut [u8]) -> Result<(), InputError> {
            Err(InputError {
                offset,
                message: "simulated read failure".to_owned(),
            })
        }
    }

    let input = FailingInput;
    let error = RarArchive::parse(&input, &RarLimits::default()).unwrap_err();
    assert_eq!(
        error,
        RarError::Input {
            offset: 0,
            message: "simulated read failure".to_owned(),
        }
    );
    assert!(error.to_string().contains("simulated read failure"));
}
