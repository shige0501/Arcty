use std::path::PathBuf;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    ArchiveIndex, ArchiveInput, ByteRange, BytesInput, CompressionMethod, DescriptorKind, EntryId,
    EntryKind, FormatError, FormatErrorKind, IndexLimits, InputError, NameEncoding,
    UnicodePathState,
};

const EOCD_SIG: u32 = 0x0605_4B50;
const CENTRAL_SIG: u32 = 0x0201_4B50;
const LOCAL_SIG: u32 = 0x0403_4B50;
const DESCRIPTOR_SIG: u32 = 0x0807_4B50;

fn corpus(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus")
        .join(name);
    std::fs::read(path).expect("read corpus fixture")
}

fn parse(bytes: &[u8]) -> Result<ArchiveIndex, FormatError> {
    ArchiveIndex::parse_zip(&BytesInput::new(bytes.to_vec()), &IndexLimits::default())
}

#[test]
fn parses_the_design_corpus_without_trusting_extensions_or_prefixes() {
    let bytes = corpus("archive-design-examples.zip");
    let index = parse(&bytes).unwrap();
    assert_eq!(index.entries().len(), 5);
    let expected = [
        (
            "archive-design-examples/README.md",
            0u64,
            1138u64,
            1791u64,
            0x4E7A_3A31u32,
        ),
        (
            "archive-design-examples/Backref.lean",
            1201,
            919,
            2111,
            0x1A9F_39BE,
        ),
        (
            "archive-design-examples/extraction.qnt",
            2186,
            496,
            1463,
            0xC0B8_7E84,
        ),
        (
            "archive-design-examples/backref.rs",
            2750,
            881,
            2483,
            0x67EE_C247,
        ),
        (
            "archive-design-examples/overlap.zip",
            3695,
            61,
            113,
            0xB18E_E14F,
        ),
    ];
    for (position, (name, offset, compressed, uncompressed, crc)) in
        expected.into_iter().enumerate()
    {
        let entry = index.entry(EntryId(position as u32)).unwrap();
        assert_eq!(entry.id, EntryId(position as u32));
        assert_eq!(entry.raw_name, name.as_bytes());
        assert_eq!(entry.name_encoding, NameEncoding::Ascii);
        assert_eq!(entry.method, CompressionMethod::Deflate);
        assert_eq!(entry.kind, EntryKind::File);
        assert_eq!(entry.flags, 0);
        assert_eq!(entry.local_header_offset, offset);
        assert_eq!(entry.compressed_size, compressed);
        assert_eq!(entry.uncompressed_size, uncompressed);
        assert_eq!(entry.crc32, crc);
        assert_eq!(entry.data_range.len(), compressed);
        assert_eq!(
            entry.data_range.offset(),
            offset + 30 + entry.raw_name.len() as u64
        );
        assert_eq!(
            entry.data_range.end(),
            entry.data_range.offset() + compressed
        );
        assert!(entry.data_range.end() <= 4227);
        assert_eq!(entry.unicode_path, UnicodePathState::Absent);
    }
    assert!(index.entry(EntryId(5)).is_none());
}

#[test]
fn byte_range_uses_checked_arithmetic_and_half_open_overlap() {
    let range = ByteRange::new(10, 5).unwrap();
    assert_eq!(range.offset(), 10);
    assert_eq!(range.len(), 5);
    assert_eq!(range.end(), 15);
    assert_eq!(ByteRange::new(u64::MAX, 1), None);
    assert_eq!(ByteRange::new(u64::MAX, 0).unwrap().end(), u64::MAX);
    assert!(range.contains(10));
    assert!(range.contains(14));
    assert!(!range.contains(15));
    let adjacent = ByteRange::new(15, 5).unwrap();
    assert!(!range.overlaps(&adjacent));
    let overlapping = ByteRange::new(14, 5).unwrap();
    assert!(range.overlaps(&overlapping));
    assert!(overlapping.overlaps(&range));
    let empty = ByteRange::new(12, 0).unwrap();
    assert!(!range.overlaps(&empty));
    assert!(!empty.overlaps(&range));
}

#[test]
fn parses_store_and_directory_entries_and_classifies_unix_modes() {
    let mut symlink = Entry::new(b"link".to_vec(), b"target".to_vec());
    symlink.ext_attr = 0o120_777 << 16;
    let mut special = Entry::new(b"fifo".to_vec(), Vec::new());
    special.ext_attr = 0o010_644 << 16;
    let entries = [
        Entry::new(b"hello.txt".to_vec(), b"hello".to_vec()).store(),
        Entry::new(b"dir/".to_vec(), Vec::new()).store().directory(),
        symlink.store(),
        special.store(),
    ];
    let built = build_zip(&entries, b"");
    let index = parse(&built.bytes).unwrap();
    let parsed = index.entries();
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0].method, CompressionMethod::Store);
    assert_eq!(parsed[0].kind, EntryKind::File);
    assert_eq!(parsed[0].compressed_size, 5);
    assert_eq!(parsed[0].uncompressed_size, 5);
    assert_eq!(parsed[0].crc32, crc32(b"hello"));
    assert_eq!(parsed[1].kind, EntryKind::Directory);
    assert_eq!(parsed[2].kind, EntryKind::Symlink);
    assert_eq!(parsed[3].kind, EntryKind::Special);
}

#[test]
fn parses_utf8_names_and_classifies_unknown_legacy_names_without_decoding() {
    let mut utf8 = Entry::new("日本語/予定表.csv".as_bytes().to_vec(), b"a,b\n".to_vec()).store();
    utf8.flags = 0x0800;
    let legacy = Entry::new(
        vec![0x97, 0x5C, 0x92, 0x63, 0x95, 0x5C, b'.', b'c', b's', b'v'],
        b"x".to_vec(),
    )
    .store();
    let built = build_zip(&[utf8, legacy], b"");
    let index = parse(&built.bytes).unwrap();
    assert_eq!(index.entries()[0].name_encoding, NameEncoding::Utf8);
    assert_eq!(index.entries()[0].raw_name, "日本語/予定表.csv".as_bytes());
    assert_eq!(index.entries()[1].name_encoding, NameEncoding::Unknown);
    assert_eq!(index.entries()[1].raw_name[..4], [0x97, 0x5C, 0x92, 0x63]);
}

#[test]
fn empty_archive_is_valid_and_a_comment_is_included_in_the_eocd_search() {
    let built = build_zip(
        &[],
        b"a comment with PK\x05\x06 inside but not matching length",
    );
    let index = parse(&built.bytes).unwrap();
    assert!(index.entries().is_empty());

    let mut without_comment = build_zip(&[], b"").bytes;
    without_comment.extend_from_slice(b"trailing garbage");
    assert!(matches!(
        parse(&without_comment),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
    assert!(matches!(
        parse(&[0u8; 21]),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

#[test]
fn rejects_ambiguous_eocd_candidates_and_comment_length_mismatch() {
    let mut built = build_zip(&[], b"");
    // Put a second complete-looking EOCD 20 bytes into a 64-byte comment.
    // Its own comment length (22) also makes it end exactly at EOF.
    let mut comment = vec![b'c'; 64];
    let fake_relative = 20usize;
    let fake_offset = built.bytes.len() + 22 + fake_relative;
    let fake_comment_len = (built.bytes.len() + 22 + comment.len() - (fake_offset + 22)) as u16;
    assert_eq!(fake_comment_len, 22);
    comment[fake_relative..fake_relative + 4].copy_from_slice(&EOCD_SIG.to_le_bytes());
    comment[fake_relative + 4..fake_relative + 20].fill(0);
    comment[fake_relative + 20..fake_relative + 22]
        .copy_from_slice(&fake_comment_len.to_le_bytes());
    write_u16(
        &mut built.bytes,
        built.eocd_offset + 20,
        comment.len() as u16,
    );
    built.bytes.extend_from_slice(&comment);
    assert!(matches!(
        parse(&built.bytes),
        Err(FormatError { kind: FormatErrorKind::InvalidHeader(reason), .. }) if reason.contains("ambiguous")
    ));

    let mut built = build_zip(&[], b"");
    write_u16(&mut built.bytes, built.eocd_offset + 20, 5);
    assert!(matches!(
        parse(&built.bytes),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

#[test]
fn rejects_eocd_counts_ranges_and_gaps() {
    let entry = Entry::new(b"a".to_vec(), b"a".to_vec()).store();
    let built = build_zip(&[entry], b"");
    let eocd = built.eocd_offset;

    let mut bad = built.bytes.clone();
    write_u16(&mut bad, eocd + 10, 2);
    write_u16(&mut bad, eocd + 8, 2);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, eocd + 12, built.cd_size as u32 + 1);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, eocd + 16, built.cd_offset as u32 + 1);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, eocd + 16, 0);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, eocd + 12, built.cd_size as u32 + 1000);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

#[test]
fn identifies_missing_zip64_records_and_multi_disk_as_unsupported() {
    let entry = Entry::new(b"a".to_vec(), b"a".to_vec()).store();
    let built = build_zip(&[entry], b"");
    let eocd = built.eocd_offset;
    for field in [12usize, 16] {
        let mut bad = built.bytes.clone();
        write_u32(&mut bad, eocd + field, u32::MAX);
        assert!(matches!(
            parse(&bad),
            Err(FormatError {
                kind: FormatErrorKind::InvalidHeader(_),
                ..
            })
        ));
    }
    for field in [10usize, 8] {
        let mut bad = built.bytes.clone();
        write_u16(&mut bad, eocd + field, 0xFFFF);
        assert!(matches!(
            parse(&bad),
            Err(FormatError {
                kind: FormatErrorKind::InvalidHeader(_),
                ..
            })
        ));
    }
    for field in [4usize, 6] {
        let mut bad = built.bytes.clone();
        write_u16(&mut bad, eocd + field, 1);
        assert!(matches!(
            parse(&bad),
            Err(FormatError {
                kind: FormatErrorKind::MultiDiskUnsupported,
                ..
            })
        ));
    }
    let mut bad = built.bytes.clone();
    write_u16(&mut bad, eocd + 8, 0);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::MultiDiskUnsupported,
            ..
        })
    ));

    let mut entry = Entry::new(b"a".to_vec(), b"a".to_vec()).store();
    entry.disk_start = 1;
    let built = build_zip(&[entry], b"");
    assert!(matches!(
        parse(&built.bytes),
        Err(FormatError {
            kind: FormatErrorKind::MultiDiskUnsupported,
            ..
        })
    ));
}

#[test]
fn accepts_empty_zip64_extra_and_rejects_unresolved_sentinels() {
    let mut entry = Entry::new(b"a".to_vec(), b"a".to_vec()).store();
    entry.central_extra = vec![0x01, 0x00, 0x00, 0x00];
    let built = build_zip(&[entry], b"");
    let index = parse(&built.bytes).unwrap();
    assert!(index.entries()[0].zip64);

    let mut entry = Entry::new(b"a".to_vec(), b"a".to_vec()).store();
    entry.local_extra = vec![0x01, 0x00, 0x00, 0x00];
    let built = build_zip(&[entry], b"");
    let index = parse(&built.bytes).unwrap();
    assert!(!index.entries()[0].zip64);

    let mut entry = Entry::new(b"a".to_vec(), b"a".to_vec()).store();
    entry.compressed_size = u32::MAX;
    let built = build_zip(&[entry], b"");
    assert!(matches!(
        parse(&built.bytes),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

#[test]
fn rejects_local_header_name_method_flags_and_size_mismatches() {
    let entry = Entry::new(b"alpha.txt".to_vec(), b"hello".to_vec()).store();
    let built = build_zip(&[entry], b"");
    let local = built.local_offsets[0];
    let central = built.cd_offset;
    let name_start = local + 30;

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, local, 0xDEAD_BEEF);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    bad[name_start] = b'X';
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u16(&mut bad, local + 8, 8);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u16(&mut bad, local + 6, 0x0800);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, local + 14, 123);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, local + 18, 4);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, central, 0xDEAD_BEEF);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

#[test]
fn rejects_truncated_and_overlapping_ranges_and_management_overlap() {
    let first = Entry::new(b"a.txt".to_vec(), b"AAAA".to_vec()).store();
    let second = Entry::new(b"b.txt".to_vec(), b"BBBB".to_vec()).store();
    let built = build_zip(&[first, second], b"");
    let central = built.cd_offset;
    let second_central = central + 46 + 5;
    let second_local = built.local_offsets[1] as u32;

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, second_central + 42, built.local_offsets[0] as u32);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, central + 20, 100);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let mut bad = built.bytes.clone();
    write_u32(&mut bad, second_central + 42, second_local + 1);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    // A central-directory record overlapping another local record's data is
    // already impossible by construction; move the second local header into
    // the first entry's data region while keeping its own fields intact.
    let mut bad = built.bytes.clone();
    let first_data = built.data_offsets[0];
    let second_record_len = built.cd_offset - built.local_offsets[1];
    bad[first_data..first_data + second_record_len]
        .copy_from_slice(&built.bytes[built.local_offsets[1]..built.cd_offset]);
    write_u32(&mut bad, second_central + 42, first_data as u32);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

#[test]
fn store_requires_equal_compressed_and_uncompressed_sizes() {
    let mut entry = Entry::new(b"a".to_vec(), b"hello".to_vec()).store();
    entry.compressed_size = 4;
    let built = build_zip(&[entry], b"");
    assert!(matches!(
        parse(&built.bytes),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

#[test]
fn data_descriptors_with_and_without_signature_are_fully_checked() {
    let mut with_sig = Entry::new(b"a.txt".to_vec(), b"hello".to_vec()).store();
    with_sig.flags = 0x0008;
    with_sig.descriptor = Some(true);
    let mut without_sig = Entry::new(b"b.txt".to_vec(), b"world!".to_vec()).store();
    without_sig.flags = 0x0008;
    without_sig.descriptor = Some(false);
    let built = build_zip(&[with_sig, without_sig], b"");
    let index = parse(&built.bytes).unwrap();
    assert_eq!(index.entries().len(), 2);
    assert_eq!(index.entries()[0].kind, EntryKind::File);
    assert_eq!(index.entries()[0].compressed_size, 5);
    assert_eq!(index.entries()[1].compressed_size, 6);
    assert!(built.descriptor_offsets[0].unwrap() + 16 <= built.local_offsets[1]);
    assert_eq!(
        index.entries()[1].data_range.end(),
        built.descriptor_offsets[1].unwrap() as u64
    );

    // A wrong CRC in either descriptor form is rejected.
    for (descriptor_pos, descriptor_len) in [
        (built.descriptor_offsets[0].unwrap(), 16),
        (built.descriptor_offsets[1].unwrap(), 12),
    ] {
        let mut bad = built.bytes.clone();
        let crc_offset = descriptor_pos + if descriptor_len == 16 { 4 } else { 0 };
        write_u32(&mut bad, crc_offset, 0xDEAD_BEEF);
        assert!(matches!(
            parse(&bad),
            Err(FormatError {
                kind: FormatErrorKind::InvalidHeader(_),
                ..
            })
        ));
    }
    let mut bad = built.bytes.clone();
    write_u32(&mut bad, built.descriptor_offsets[0].unwrap() + 8, 4);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
    let mut bad = built.bytes.clone();
    write_u32(&mut bad, built.descriptor_offsets[1].unwrap() + 8, 7);
    assert!(matches!(
        parse(&bad),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

#[test]
fn descriptor_signature_coinciding_with_crc_and_signature_bytes_in_data_are_handled_at_known_end() {
    // CRC field equals the descriptor signature value. With signature present,
    // the 16-byte candidate is valid while the 12-byte interpretation is not.
    let mut signed = Entry::new(b"a".to_vec(), b"ABCD".to_vec()).store();
    signed.flags = 0x0008;
    signed.descriptor = Some(true);
    signed.crc_override = Some(DESCRIPTOR_SIG);
    signed.local_nonzero = true;
    let built = build_zip(&[signed], b"");
    let index = parse(&built.bytes).unwrap();
    assert_eq!(index.entries()[0].crc32, DESCRIPTOR_SIG);

    // No-signature descriptor whose CRC happens to equal the signature bytes.
    let mut unsigned = Entry::new(b"a".to_vec(), b"ABCD".to_vec()).store();
    unsigned.flags = 0x0008;
    unsigned.descriptor = Some(false);
    unsigned.crc_override = Some(DESCRIPTOR_SIG);
    let built = build_zip(&[unsigned], b"");
    let index = parse(&built.bytes).unwrap();
    assert_eq!(index.entries()[0].crc32, DESCRIPTOR_SIG);

    // Store data containing the signature is never searched for a descriptor.
    let payload = b"before\x50\x4b\x07\x08after".to_vec();
    let mut tricky = Entry::new(b"a".to_vec(), payload.clone()).store();
    tricky.flags = 0x0008;
    tricky.descriptor = Some(true);
    let built = build_zip(&[tricky], b"");
    let index = parse(&built.bytes).unwrap();
    assert_eq!(index.entries()[0].compressed_size, payload.len() as u64);
    assert_eq!(index.entries()[0].data_range.len(), payload.len() as u64);
}

#[test]
fn descriptor_must_not_extend_into_central_directory() {
    let mut entry = Entry::new(b"a".to_vec(), b"hello".to_vec()).store();
    entry.flags = 0x0008;
    entry.descriptor = Some(true);
    let mut built = build_zip(&[entry], b"");
    let eocd = built.eocd_offset;
    let cd = built.cd_offset;
    // Remove the last byte of the descriptor and make the central directory
    // begin there instead; all remaining offsets shift down by one.
    built.bytes.remove(cd - 1);
    write_u32(&mut built.bytes, eocd - 1 + 16, (cd - 1) as u32);
    // The CD content itself now starts one byte earlier and the descriptor is
    // truncated, so either overlap or a short descriptor must be rejected.
    assert!(matches!(
        parse(&built.bytes),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

#[test]
fn parses_and_marks_unicode_path_extra_fields() {
    let raw = b"legacy.txt";
    let utf8 = "日本語.txt".as_bytes();
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x7075u16.to_le_bytes());
    extra.extend_from_slice(&((1 + 4 + utf8.len()) as u16).to_le_bytes());
    extra.push(1);
    extra.extend_from_slice(&crc32(raw).to_le_bytes());
    extra.extend_from_slice(utf8);
    let mut entry = Entry::new(raw.to_vec(), b"x".to_vec()).store();
    entry.central_extra = extra.clone();
    let built = build_zip(&[entry], b"");
    let index = parse(&built.bytes).unwrap();
    assert_eq!(
        index.entries()[0].unicode_path,
        UnicodePathState::Valid(utf8.to_vec())
    );

    // Bad CRC, bad version, invalid UTF-8 and a malformed inner length all
    // become Invalid states, not silent acceptance or replacement characters.
    let mut bad_crc = extra.clone();
    bad_crc[5] ^= 0xFF;
    let mut bad_version = extra.clone();
    bad_version[4] = 2;
    let mut bad_utf8 = extra.clone();
    let last = bad_utf8.len() - 1;
    bad_utf8[last] = 0xFF;
    for bad_extra in [
        bad_crc,
        bad_version,
        bad_utf8,
        vec![0x75, 0x70, 0x02, 0x00, 1, 0],
    ] {
        let mut entry = Entry::new(raw.to_vec(), b"x".to_vec()).store();
        entry.central_extra = bad_extra;
        let built = build_zip(&[entry], b"");
        let index = parse(&built.bytes).unwrap();
        assert!(matches!(
            index.entries()[0].unicode_path,
            UnicodePathState::Invalid(_)
        ));
    }
}

#[test]
fn rejects_malformed_extra_structure_and_enforces_index_limits() {
    let mut entry = Entry::new(b"a.txt".to_vec(), b"hello".to_vec()).store();
    entry.central_extra = vec![0x34, 0x12, 0x10, 0x00, 0x01];
    let built = build_zip(&[entry], b"");
    assert!(matches!(
        parse(&built.bytes),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));

    let entry = Entry::new(b"a.txt".to_vec(), b"hello".to_vec()).store();
    let built = build_zip(&[entry.clone(), entry.clone()], b"");
    let limits = IndexLimits {
        max_entries: 1,
        ..IndexLimits::default()
    };
    let result = ArchiveIndex::parse_zip(&BytesInput::new(built.bytes.clone()), &limits);
    assert!(matches!(
        result,
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "entries",
                ..
            },
            ..
        })
    ));

    let limits = IndexLimits {
        max_metadata_bytes: 10,
        ..IndexLimits::default()
    };
    let result = ArchiveIndex::parse_zip(&BytesInput::new(built.bytes), &limits);
    assert!(matches!(
        result,
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "metadata",
                ..
            },
            ..
        })
    ));

    let mut entry = Entry::new(b"a.txt".to_vec(), b"hello".to_vec()).store();
    entry.central_extra = vec![0x34, 0x12, 0x04, 0x00, 0x01, 0x02, 0x03, 0x04];
    let built = build_zip(&[entry], b"");
    let limits = IndexLimits {
        max_extra_bytes: 7,
        ..IndexLimits::default()
    };
    let result = ArchiveIndex::parse_zip(&BytesInput::new(built.bytes), &limits);
    assert!(matches!(
        result,
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "extra",
                ..
            },
            ..
        })
    ));

    // Local-header extras count toward the same cumulative metadata budget as
    // central metadata. This archive's central directory is only 51 bytes, so
    // a 60-byte budget passes the early CD check but must reject the 100-byte
    // local extra before allocating or reading it.
    let mut entry = Entry::new(b"a.txt".to_vec(), b"hello".to_vec()).store();
    let mut local_extra = vec![0x34, 0x12, 96, 0x00];
    local_extra.extend_from_slice(&[0u8; 96]);
    entry.local_extra = local_extra;
    let built = build_zip(&[entry], b"");
    let limits = IndexLimits {
        max_metadata_bytes: 60,
        ..IndexLimits::default()
    };
    let result = ArchiveIndex::parse_zip(&BytesInput::new(built.bytes), &limits);
    assert!(matches!(
        result,
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "metadata",
                ..
            },
            entry: Some(EntryId(0)),
            ..
        })
    ));
}

#[test]
fn preserves_unknown_methods_and_encryption_flags_for_planning_to_reject() {
    let mut unknown = Entry::new(b"method12".to_vec(), b"opaque".to_vec()).store();
    unknown.method = 12;
    let mut encrypted = Entry::new(b"secret".to_vec(), b"cipher".to_vec()).store();
    encrypted.flags = 0x0001;
    let mut strong = Entry::new(b"strong".to_vec(), b"cipher".to_vec()).store();
    strong.flags = 0x0041;
    let built = build_zip(&[unknown, encrypted, strong], b"");
    let index = parse(&built.bytes).unwrap();
    assert_eq!(index.entries()[0].method, CompressionMethod::Other(12));
    assert_eq!(index.entries()[1].flags & 1, 1);
    assert_eq!(index.entries()[2].flags & 0x41, 0x41);
}

#[test]
fn input_failures_are_reported_as_io_errors() {
    struct FailingInput;
    impl ArchiveInput for FailingInput {
        fn len(&self) -> u64 {
            100
        }
        fn read_exact_at(&self, offset: u64, _buf: &mut [u8]) -> Result<(), InputError> {
            Err(InputError {
                offset,
                message: "simulated device loss".to_owned(),
            })
        }
    }
    let result = ArchiveIndex::parse_zip(&FailingInput, &IndexLimits::default());
    assert!(matches!(
        result,
        Err(FormatError {
            kind: FormatErrorKind::Io { .. },
            ..
        })
    ));

    let input = BytesInput::new(vec![1, 2, 3]);
    let mut buf = [0u8; 2];
    assert!(input.read_exact_at(2, &mut buf).is_err());
    assert_eq!(input.len(), 3);
    assert_eq!(write_u32(&mut [0u8; 4], 0, 0x1234_5678), 0x1234_5678);
}

#[derive(Clone)]
struct Entry {
    name: Vec<u8>,
    data: Vec<u8>,
    method: u16,
    flags: u16,
    crc_override: Option<u32>,
    compressed_size: u32,
    uncompressed_size: u32,
    central_extra: Vec<u8>,
    local_extra: Vec<u8>,
    descriptor: Option<bool>,
    local_nonzero: bool,
    ext_attr: u32,
    made_by: u16,
    disk_start: u16,
}

impl Entry {
    fn new(name: Vec<u8>, data: Vec<u8>) -> Self {
        let len = data.len() as u32;
        Self {
            name,
            data,
            method: 8,
            flags: 0,
            crc_override: None,
            compressed_size: len,
            uncompressed_size: len,
            central_extra: Vec::new(),
            local_extra: Vec::new(),
            descriptor: None,
            local_nonzero: false,
            ext_attr: 0o100_644 << 16,
            made_by: (3 << 8) | 20,
            disk_start: 0,
        }
    }

    fn store(mut self) -> Self {
        self.method = 0;
        self
    }

    fn directory(mut self) -> Self {
        self.ext_attr = 0o040_755 << 16;
        self
    }
}

struct Built {
    bytes: Vec<u8>,
    eocd_offset: usize,
    cd_offset: usize,
    cd_size: usize,
    local_offsets: Vec<usize>,
    data_offsets: Vec<usize>,
    descriptor_offsets: Vec<Option<usize>>,
}

fn build_zip(entries: &[Entry], comment: &[u8]) -> Built {
    let mut bytes = Vec::new();
    let mut local_offsets = Vec::new();
    let mut data_offsets = Vec::new();
    let mut descriptor_offsets = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let local_offset = bytes.len();
        let crc = entry.crc_override.unwrap_or_else(|| crc32(&entry.data));
        let comp = entry.compressed_size;
        let uncomp = entry.uncompressed_size;
        let with_descriptor = entry.descriptor.is_some();
        let (local_crc, local_comp, local_uncomp) = if with_descriptor && !entry.local_nonzero {
            (0, 0, 0)
        } else {
            (crc, comp, uncomp)
        };
        bytes.extend_from_slice(&LOCAL_SIG.to_le_bytes());
        bytes.extend_from_slice(&20u16.to_le_bytes());
        bytes.extend_from_slice(&entry.flags.to_le_bytes());
        bytes.extend_from_slice(&entry.method.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&local_crc.to_le_bytes());
        bytes.extend_from_slice(&local_comp.to_le_bytes());
        bytes.extend_from_slice(&local_uncomp.to_le_bytes());
        bytes.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&(entry.local_extra.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&entry.name);
        bytes.extend_from_slice(&entry.local_extra);
        let data_offset = bytes.len();
        bytes.extend_from_slice(&entry.data);
        let descriptor_offset = match entry.descriptor {
            Some(true) => {
                let at = bytes.len();
                bytes.extend_from_slice(&DESCRIPTOR_SIG.to_le_bytes());
                bytes.extend_from_slice(&crc.to_le_bytes());
                bytes.extend_from_slice(&comp.to_le_bytes());
                bytes.extend_from_slice(&uncomp.to_le_bytes());
                Some(at)
            }
            Some(false) => {
                let at = bytes.len();
                bytes.extend_from_slice(&crc.to_le_bytes());
                bytes.extend_from_slice(&comp.to_le_bytes());
                bytes.extend_from_slice(&uncomp.to_le_bytes());
                Some(at)
            }
            None => None,
        };
        local_offsets.push(local_offset);
        data_offsets.push(data_offset);
        descriptor_offsets.push(descriptor_offset);

        central.extend_from_slice(&CENTRAL_SIG.to_le_bytes());
        central.extend_from_slice(&entry.made_by.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&entry.flags.to_le_bytes());
        central.extend_from_slice(&entry.method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&comp.to_le_bytes());
        central.extend_from_slice(&uncomp.to_le_bytes());
        central.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&(entry.central_extra.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&entry.disk_start.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&entry.ext_attr.to_le_bytes());
        central.extend_from_slice(&(local_offset as u32).to_le_bytes());
        central.extend_from_slice(&entry.name);
        central.extend_from_slice(&entry.central_extra);
    }
    let cd_offset = bytes.len();
    let cd_size = central.len();
    bytes.extend_from_slice(&central);
    let eocd_offset = bytes.len();
    bytes.extend_from_slice(&EOCD_SIG.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&(cd_size as u32).to_le_bytes());
    bytes.extend_from_slice(&(cd_offset as u32).to_le_bytes());
    bytes.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    bytes.extend_from_slice(comment);
    Built {
        bytes,
        eocd_offset,
        cd_offset,
        cd_size,
        local_offsets,
        data_offsets,
        descriptor_offsets,
    }
}

fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) -> u32 {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    value
}

#[test]
fn parses_zip64_eocd_extra_fields_and_store_ranges() {
    let bytes = build_zip64_store(b"big.txt", b"hello", false);
    let index = parse(&bytes).unwrap();
    let entry = &index.entries()[0];
    assert!(entry.zip64);
    assert_eq!(entry.compressed_size, 5);
    assert_eq!(entry.uncompressed_size, 5);
    assert_eq!(entry.local_header_offset, 0);
    assert_eq!(entry.data_range.offset(), 30 + 7 + 20);
    assert_eq!(entry.data_range.len(), 5);
    assert_eq!(entry.descriptor_kind, DescriptorKind::None);
}

#[test]
fn parses_zip64_data_descriptor_with_64bit_sizes() {
    let bytes = build_zip64_store(b"streamed.txt", b"hello", true);
    let index = parse(&bytes).unwrap();
    let entry = &index.entries()[0];
    assert!(entry.zip64);
    assert_eq!(entry.flags & 0x0008, 0x0008);
    assert_eq!(entry.compressed_size, 5);
    assert_eq!(entry.uncompressed_size, 5);
    assert_eq!(entry.descriptor_kind, DescriptorKind::WithoutSignature);
    assert_eq!(entry.data_range.len(), 5);
}

fn build_zip64_store(name: &[u8], data: &[u8], descriptor: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    let crc = crc32(data);
    let len = data.len() as u64;
    let flags = if descriptor { 0x0008u16 } else { 0 };
    bytes.extend_from_slice(&LOCAL_SIG.to_le_bytes());
    bytes.extend_from_slice(&45u16.to_le_bytes());
    bytes.extend_from_slice(&flags.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&(if descriptor { 0 } else { crc }).to_le_bytes());
    bytes.extend_from_slice(&(if descriptor { 0 } else { u32::MAX }).to_le_bytes());
    bytes.extend_from_slice(&(if descriptor { 0 } else { u32::MAX }).to_le_bytes());
    bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
    let local_extra_len: u16 = if descriptor { 0 } else { 20 };
    bytes.extend_from_slice(&local_extra_len.to_le_bytes());
    bytes.extend_from_slice(name);
    if !descriptor {
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&16u16.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
    }
    bytes.extend_from_slice(data);
    if descriptor {
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
    }
    let cd_offset = bytes.len() as u64;
    let mut central = Vec::new();
    central.extend_from_slice(&CENTRAL_SIG.to_le_bytes());
    central.extend_from_slice(&((3u16 << 8) | 45).to_le_bytes());
    central.extend_from_slice(&45u16.to_le_bytes());
    central.extend_from_slice(&flags.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&crc.to_le_bytes());
    central.extend_from_slice(&u32::MAX.to_le_bytes());
    central.extend_from_slice(&u32::MAX.to_le_bytes());
    central.extend_from_slice(&(name.len() as u16).to_le_bytes());
    central.extend_from_slice(&28u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&(0o100_644u32 << 16).to_le_bytes());
    central.extend_from_slice(&u32::MAX.to_le_bytes());
    central.extend_from_slice(name);
    central.extend_from_slice(&1u16.to_le_bytes());
    central.extend_from_slice(&24u16.to_le_bytes());
    central.extend_from_slice(&len.to_le_bytes());
    central.extend_from_slice(&len.to_le_bytes());
    central.extend_from_slice(&0u64.to_le_bytes());
    let cd_size = central.len() as u64;
    bytes.extend_from_slice(&central);
    let zip64_eocd_offset = bytes.len() as u64;
    bytes.extend_from_slice(&0x0606_4B50u32.to_le_bytes());
    bytes.extend_from_slice(&44u64.to_le_bytes());
    bytes.extend_from_slice(&((3u16 << 8) | 45).to_le_bytes());
    bytes.extend_from_slice(&45u16.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&cd_size.to_le_bytes());
    bytes.extend_from_slice(&cd_offset.to_le_bytes());
    bytes.extend_from_slice(&0x0706_4B50u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&zip64_eocd_offset.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&EOCD_SIG.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}
