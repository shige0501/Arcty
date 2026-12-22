//! LHA header and decode integration tests.
//!
//! Real archives in `tests/fixtures/lha` were produced by LHa for Unix
//! 1.14i-ac20261125 and independently checked with Lhasa 0.6.0 and, where
//! its own limitations allow, with Python `lhafile`. See the fixture README.

#![allow(clippy::field_reassign_with_default)]

use arcty_codecs::crc16::crc16;
use arcty_codecs::lha::LhaDecodeError;
use arcty_formats::lha::{LhaArchive, LhaErrorKind, LhaLimits, LhaMethod, LhaTimestamp};
use arcty_formats::{ByteRange, BytesInput, EntryKind};

const HELLO: &[u8] = include_bytes!("fixtures/lha/payload/hello.txt");
const EMPTY: &[u8] = include_bytes!("fixtures/lha/payload/empty.txt");
const REPEAT: &[u8] = include_bytes!("fixtures/lha/payload/repeat.txt");
const RANDOM: &[u8] = include_bytes!("fixtures/lha/payload/random.bin");
const SUB_RANDOM: &[u8] = include_bytes!("fixtures/lha/payload/sub_random.bin");
const DICT: &[u8] = include_bytes!("fixtures/lha/payload/dict.bin");

const FIXED_UNIX_TIME: u32 = 1_767_323_045;

fn parse(bytes: &[u8]) -> LhaArchive {
    LhaArchive::parse(&BytesInput::new(bytes.to_vec()), &LhaLimits::default())
        .expect("fixture must parse")
}

fn slice(input: &[u8], range: ByteRange) -> &[u8] {
    &input[range.offset() as usize..range.end() as usize]
}

fn payload(name: &[u8]) -> &'static [u8] {
    match name {
        b"hello.txt" => HELLO,
        b"empty.txt" => EMPTY,
        b"repeat.txt" => REPEAT,
        b"random.bin" => RANDOM,
        b"sub\xffrandom.bin" | b"sub/random.bin" => SUB_RANDOM,
        b"dict.bin" => DICT,
        other => panic!("unexpected fixture name {other:?}"),
    }
}

#[test]
fn all_real_fixtures_decode_to_the_original_payloads() {
    struct Case {
        bytes: &'static [u8],
        level: u8,
        compressed: Option<LhaMethod>,
        names: &'static [&'static [u8]],
    }
    // LHa for Unix stores members in sorted path order.
    const WITH_SUB: &[&[u8]] = &[b"empty.txt", b"hello.txt", b"repeat.txt", b"sub/random.bin"];
    const WITH_SUB_LEVEL0: &[&[u8]] = &[
        b"empty.txt",
        b"hello.txt",
        b"repeat.txt",
        b"sub\xffrandom.bin",
    ];
    const SMALL: &[&[u8]] = &[b"empty.txt", b"hello.txt", b"repeat.txt"];
    let cases = [
        Case {
            bytes: include_bytes!("fixtures/lha/level0_lh5.lzh"),
            level: 0,
            compressed: Some(LhaMethod::Lh5),
            names: WITH_SUB_LEVEL0,
        },
        Case {
            bytes: include_bytes!("fixtures/lha/level1_lh5.lzh"),
            level: 1,
            compressed: Some(LhaMethod::Lh5),
            names: WITH_SUB,
        },
        Case {
            bytes: include_bytes!("fixtures/lha/level2_lh5.lzh"),
            level: 2,
            compressed: Some(LhaMethod::Lh5),
            names: WITH_SUB,
        },
        Case {
            bytes: include_bytes!("fixtures/lha/level2_lh6.lzh"),
            level: 2,
            compressed: Some(LhaMethod::Lh6),
            names: WITH_SUB,
        },
        Case {
            bytes: include_bytes!("fixtures/lha/level2_lh7.lzh"),
            level: 2,
            compressed: Some(LhaMethod::Lh7),
            names: WITH_SUB,
        },
        Case {
            bytes: include_bytes!("fixtures/lha/level0_lh0.lzh"),
            level: 0,
            compressed: None,
            names: SMALL,
        },
        Case {
            bytes: include_bytes!("fixtures/lha/level1_lh0.lzh"),
            level: 1,
            compressed: None,
            names: SMALL,
        },
        Case {
            bytes: include_bytes!("fixtures/lha/level2_lh0.lzh"),
            level: 2,
            compressed: None,
            names: SMALL,
        },
    ];

    for case in cases {
        let archive = parse(case.bytes);
        assert_eq!(archive.len(), case.names.len());
        let mut expected_offset = 0u64;
        for (index, entry) in archive.entries().iter().enumerate() {
            assert_eq!(entry.id.0 as usize, index);
            assert_eq!(archive.entry(entry.id), Some(entry));
            assert_eq!(entry.header_level, case.level);
            assert_eq!(entry.raw_name, case.names[index]);
            assert_eq!(entry.header_range.offset(), expected_offset);
            assert_eq!(entry.data_range.offset(), entry.header_range.end());
            assert_eq!(entry.compressed_size, entry.data_range.len());
            if case.level == 1 {
                // Level-1 compressed-size fields include the extended
                // header area; the parser subtracts it from compressed_size.
                let header = slice(case.bytes, entry.header_range);
                let base_total = usize::from(header[0]) + 2;
                let ext_total = entry.header_range.len() - base_total as u64;
                assert_eq!(
                    entry.compressed_size + ext_total,
                    u64::from(entry.header_compressed_size)
                );
            } else {
                assert_eq!(
                    entry.compressed_size,
                    u64::from(entry.header_compressed_size)
                );
            }
            assert_eq!(entry.original_size, u64::from(entry.header_original_size));
            assert_eq!(entry.kind, EntryKind::File);
            assert_eq!(entry.os_type, Some(b'U'));
            assert_eq!(entry.attribute, 0x20);
            assert_eq!(entry.unix_permissions, Some(0o100644));
            assert_eq!(entry.unix_uid, Some(501));
            assert_eq!(entry.unix_gid, Some(0));
            assert_eq!(entry.timestamp, LhaTimestamp::Unix(FIXED_UNIX_TIME));
            assert_eq!(entry.method_id, entry.method.id());
            assert!(entry.method.is_supported());

            let expected = payload(&entry.raw_name);
            assert_eq!(entry.original_size, expected.len() as u64);
            assert_eq!(entry.file_crc16, crc16(expected));
            let expected_method = if entry.raw_name == b"repeat.txt" {
                case.compressed.unwrap_or(LhaMethod::Stored)
            } else {
                LhaMethod::Stored
            };
            assert_eq!(
                entry.method,
                expected_method,
                "unexpected method for {}",
                String::from_utf8_lossy(&entry.raw_name)
            );
            match case.level {
                0 => {
                    assert!(entry.header_crc16.is_none());
                    assert!(entry.extended_headers.is_empty());
                    assert_eq!(entry.header_timestamp, 0x5C22_1882);
                }
                1 => {
                    assert!(entry.header_crc16.is_none());
                    let kinds: Vec<u8> = entry
                        .extended_headers
                        .iter()
                        .map(|extra| extra.kind)
                        .collect();
                    if entry.raw_name == b"sub/random.bin" {
                        // A directory-name extended header joins the base
                        // filename "random.bin" into "sub/random.bin".
                        assert_eq!(kinds, [0x02, 0x50, 0x51, 0x54]);
                    } else {
                        assert_eq!(kinds, [0x50, 0x51, 0x54]);
                    }
                    assert_eq!(entry.header_timestamp, 0x5C22_1882);
                }
                2 => {
                    assert!(entry.header_crc16.is_some());
                    let kinds: Vec<u8> = entry
                        .extended_headers
                        .iter()
                        .map(|extra| extra.kind)
                        .collect();
                    if entry.raw_name == b"sub/random.bin" {
                        assert_eq!(kinds, [0x00, 0x01, 0x02, 0x50, 0x51]);
                    } else {
                        assert_eq!(kinds, [0x00, 0x01, 0x50, 0x51]);
                    }
                    assert_eq!(entry.header_timestamp, FIXED_UNIX_TIME);
                }
                _ => unreachable!(),
            }
            // Every recorded extended header range lies inside this header.
            for extra in &entry.extended_headers {
                assert!(extra.data_range.offset() >= entry.header_range.offset());
                assert!(extra.data_range.end() <= entry.header_range.end());
            }

            let compressed = slice(case.bytes, entry.data_range);
            let decoded = entry.decode(compressed).expect("fixture member decodes");
            assert_eq!(decoded, expected, "decoded mismatch for fixture member");
            expected_offset = entry.data_range.end();
        }
        // A single zero byte terminates the archive.
        assert_eq!(case.bytes.len() as u64, expected_offset + 1);
        assert_eq!(case.bytes[expected_offset as usize], 0);
    }
}

#[test]
fn long_distance_lh5_fixture_decodes() {
    let bytes = include_bytes_dict();
    let archive = parse(bytes);
    assert_eq!(archive.len(), 1);
    let entry = &archive.entries()[0];
    assert_eq!(entry.raw_name, b"dict.bin");
    assert_eq!(entry.method, LhaMethod::Lh5);
    assert_eq!(entry.original_size, DICT.len() as u64);
    assert!(entry.compressed_size < entry.original_size);
    assert!(entry.header_crc16.is_some());
    let decoded = entry.decode(slice(bytes, entry.data_range)).unwrap();
    assert_eq!(decoded, DICT);
}

fn include_bytes_dict() -> &'static [u8] {
    include_bytes!("fixtures/lha/level2_dict_lh5.lzh")
}

#[test]
fn meta_fixtures_classify_directories_and_symlinks() {
    let level2 = include_bytes!("fixtures/lha/level2_meta.lzh");
    let archive = parse(level2);
    let summary: Vec<(&[u8], EntryKind, LhaMethod)> = archive
        .entries()
        .iter()
        .map(|entry| (entry.raw_name.as_slice(), entry.kind, entry.method))
        .collect();
    assert_eq!(
        summary,
        [
            (
                b"emptydir/".as_slice(),
                EntryKind::Directory,
                LhaMethod::Directory
            ),
            (b"hello.txt".as_slice(), EntryKind::File, LhaMethod::Stored),
            (
                b"link.txt|hello.txt".as_slice(),
                EntryKind::Symlink,
                LhaMethod::Directory
            ),
            (
                b"sub/".as_slice(),
                EntryKind::Directory,
                LhaMethod::Directory
            ),
            (
                b"sub/random.bin".as_slice(),
                EntryKind::File,
                LhaMethod::Stored
            ),
        ]
    );
    for entry in archive.entries() {
        match entry.kind {
            EntryKind::File => {
                let expected = payload(&entry.raw_name);
                assert_eq!(
                    entry.decode(slice(level2, entry.data_range)).unwrap(),
                    expected
                );
            }
            EntryKind::Directory | EntryKind::Symlink => {
                assert_eq!(entry.method, LhaMethod::Directory);
                assert_eq!(entry.original_size, 0);
                assert_eq!(entry.compressed_size, 0);
                assert!(entry.data_range.is_empty());
                assert_eq!(entry.codec(), None);
                let error = entry.decode(&[]).unwrap_err();
                assert_eq!(error, LhaDecodeError::UnsupportedMethod(*b"-lhd-"));
            }
            EntryKind::Special => panic!("unexpected special entry"),
        }
    }
    // Unix type bits carried by the 0x50 extended header.
    assert_eq!(archive.entries()[0].unix_permissions, Some(0o040755));
    assert_eq!(archive.entries()[2].unix_permissions, Some(0o120755));
    // The symlink target is not interpreted; the raw name keeps `|target`.
    assert_eq!(archive.entries()[2].os_type, Some(b'U'));

    // Level 0 carries the same metadata in its trailing Unix extended area.
    let level0 = include_bytes!("fixtures/lha/level0_meta.lzh");
    let archive0 = parse(level0);
    let names0: Vec<&[u8]> = archive0
        .entries()
        .iter()
        .map(|entry| entry.raw_name.as_slice())
        .collect();
    assert_eq!(
        names0,
        [
            b"emptydir\xff".as_slice(),
            b"hello.txt",
            b"link.txt|hello.txt",
            b"sub\xff",
            b"sub\xffrandom.bin",
        ]
    );
    let kinds0: Vec<EntryKind> = archive0.entries().iter().map(|entry| entry.kind).collect();
    assert_eq!(
        kinds0,
        [
            EntryKind::Directory,
            EntryKind::File,
            EntryKind::Symlink,
            EntryKind::Directory,
            EntryKind::File,
        ]
    );
    for entry in &archive0.entries()[..4] {
        assert_eq!(entry.os_type, Some(b'U'));
        assert_eq!(entry.extended_headers.len(), 0);
    }
    assert_eq!(archive0.entries()[0].unix_permissions, Some(0o040755));
    assert_eq!(archive0.entries()[2].unix_permissions, Some(0o120755));
    assert_eq!(
        archive0.entries()[4]
            .decode(slice(level0, archive0.entries()[4].data_range))
            .unwrap(),
        SUB_RANDOM
    );
}

#[test]
fn lh1_method_decodes_the_real_fixture_members() {
    let bytes = include_bytes!("fixtures/lha/level2_lh1.lzh");
    let archive = parse(bytes);
    assert_eq!(archive.len(), 3);
    let mut saw_lh1 = false;
    for (name, expected) in [
        (b"hello.txt".as_slice(), HELLO),
        (b"empty.txt", b"".as_slice()),
        (b"repeat.txt", REPEAT),
    ] {
        let entry = archive
            .entries()
            .iter()
            .find(|entry| entry.raw_name == name)
            .unwrap();
        let compressed = slice(bytes, entry.data_range);
        if entry.method == LhaMethod::Lh1 {
            saw_lh1 = true;
            assert_eq!(entry.method, LhaMethod::Lh1);
            assert_eq!(entry.method_id, *b"-lh1-");
            assert!(entry.method.is_supported());
            assert_eq!(entry.codec(), Some(arcty_codecs::lha::LhaCodec::Lh1));
            assert_eq!(entry.kind, EntryKind::File);
        } else {
            assert_eq!(entry.method, LhaMethod::Stored, "{name:?}");
        }
        assert_eq!(entry.decode(compressed).unwrap(), expected, "{name:?}");
        // The declared output size is bounded before decoding.
        if entry.original_size > 0 {
            assert!(matches!(
                entry.decode_with_limit(compressed, entry.original_size - 1),
                Err(LhaDecodeError::OutputLimitExceeded { .. })
            ));
        }
    }
    assert!(saw_lh1, "fixture must contain an -lh1- member");
    let lh1 = archive
        .entries()
        .iter()
        .find(|entry| entry.method == LhaMethod::Lh1)
        .unwrap();
    let compressed = slice(bytes, lh1.data_range);
    // A truncated declared size that lands inside a copy command is rejected
    // as an overrun rather than silently returning a shorter member.
    let mut saw_overrun = false;
    for target in 1..lh1.original_size {
        match arcty_codecs::lha::decode_lh1(compressed, target, u64::MAX) {
            Ok(output) => assert_eq!(output.len() as u64, target),
            Err(LhaDecodeError::OutputOverrun { .. }) => {
                saw_overrun = true;
                break;
            }
            Err(other) => panic!("unexpected error for target {target}: {other:?}"),
        }
    }
    assert!(saw_overrun);
    // Every proper prefix of the compressed range is rejected without panicking.
    for prefix in 0..compressed.len() {
        assert!(lh1.decode(&compressed[..prefix]).is_err());
    }
}

// ---------------------------------------------------------------------------
// Synthetic header builders. These construct only headers (and stored data)
// from the documented layout, independent of the parser under test.
// ---------------------------------------------------------------------------

const DOS_STAMP: u32 = 0x5C22_1882;
const UNIX_STAMP: u32 = 0x5C22_1883;

fn level0_header(
    method: &[u8; 5],
    name: &[u8],
    original: u32,
    compressed: u32,
    file_crc: u16,
    extra_area: &[u8],
) -> Vec<u8> {
    let total = 24 + name.len() + extra_area.len();
    assert!(total - 2 <= 255);
    let mut header = vec![0u8; total];
    header[0] = (total - 2) as u8;
    header[2..7].copy_from_slice(method);
    header[7..11].copy_from_slice(&compressed.to_le_bytes());
    header[11..15].copy_from_slice(&original.to_le_bytes());
    header[15..19].copy_from_slice(&DOS_STAMP.to_le_bytes());
    header[19] = 0x20;
    header[20] = 0;
    header[21] = name.len() as u8;
    header[22..22 + name.len()].copy_from_slice(name);
    header[22 + name.len()..24 + name.len()].copy_from_slice(&file_crc.to_le_bytes());
    header[24 + name.len()..].copy_from_slice(extra_area);
    header[1] = header[2..].iter().fold(0u8, |sum, &b| sum.wrapping_add(b));
    header
}

fn level0_archive(
    method: &[u8; 5],
    name: &[u8],
    original: u32,
    compressed: u32,
    file_crc: u16,
    extra_area: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut bytes = level0_header(method, name, original, compressed, file_crc, extra_area);
    bytes.extend_from_slice(data);
    bytes.push(0);
    bytes
}

#[allow(clippy::too_many_arguments)]
fn level1_archive(
    method: &[u8; 5],
    name: &[u8],
    original: u32,
    compressed_data: u32,
    file_crc: u16,
    os_type: u8,
    extended: &[(u8, &[u8])],
    data: &[u8],
) -> Vec<u8> {
    let ext_total: usize = extended.iter().map(|(_, payload)| payload.len() + 3).sum();
    let base_total = 27 + name.len();
    assert!(base_total - 2 <= 255);
    let mut header = vec![0u8; base_total];
    header[0] = (base_total - 2) as u8;
    header[2..7].copy_from_slice(method);
    header[7..11].copy_from_slice(&((compressed_data as usize + ext_total) as u32).to_le_bytes());
    header[11..15].copy_from_slice(&original.to_le_bytes());
    header[15..19].copy_from_slice(&DOS_STAMP.to_le_bytes());
    header[19] = 0x20;
    header[20] = 1;
    header[21] = name.len() as u8;
    header[22..22 + name.len()].copy_from_slice(name);
    header[22 + name.len()..24 + name.len()].copy_from_slice(&file_crc.to_le_bytes());
    header[24 + name.len()] = os_type;
    let first_size = extended.first().map_or(0, |(_, p)| p.len() + 3) as u16;
    header[25 + name.len()..27 + name.len()].copy_from_slice(&first_size.to_le_bytes());
    header[1] = header[2..].iter().fold(0u8, |sum, &b| sum.wrapping_add(b));
    for (index, (kind, payload)) in extended.iter().enumerate() {
        header.push(*kind);
        header.extend_from_slice(payload);
        let next = extended.get(index + 1).map_or(0, |(_, p)| p.len() + 3) as u16;
        header.extend_from_slice(&next.to_le_bytes());
    }
    header.extend_from_slice(data);
    header.push(0);
    header
}

#[allow(clippy::too_many_arguments)]
fn level2_archive(
    method: &[u8; 5],
    filename: Option<&[u8]>,
    dirname: Option<&[u8]>,
    original: u32,
    compressed: u32,
    file_crc: u16,
    with_common_crc: bool,
    extra_blocks: &[(u8, &[u8])],
    padding: usize,
    data: &[u8],
) -> Vec<u8> {
    let mut blocks: Vec<(u8, Vec<u8>)> = Vec::new();
    if with_common_crc {
        blocks.push((0x00, vec![0, 0]));
    }
    if let Some(name) = filename {
        blocks.push((0x01, name.to_vec()));
    }
    if let Some(dir) = dirname {
        blocks.push((0x02, dir.to_vec()));
    }
    for (kind, payload) in extra_blocks {
        blocks.push((*kind, payload.to_vec()));
    }
    let mut header = vec![0u8; 24];
    header[2..7].copy_from_slice(method);
    header[7..11].copy_from_slice(&compressed.to_le_bytes());
    header[11..15].copy_from_slice(&original.to_le_bytes());
    header[15..19].copy_from_slice(&1_700_000_000u32.to_le_bytes());
    header[19] = 0x20;
    header[20] = 2;
    header[21..23].copy_from_slice(&file_crc.to_le_bytes());
    header[23] = b'U';
    for (kind, payload) in &blocks {
        header.extend_from_slice(&((payload.len() + 3) as u16).to_le_bytes());
        header.push(*kind);
        header.extend_from_slice(payload);
    }
    header.extend_from_slice(&0u16.to_le_bytes());
    header.extend(std::iter::repeat_n(0u8, padding));
    let total = header.len() as u16;
    header[0..2].copy_from_slice(&total.to_le_bytes());
    if with_common_crc {
        // Common CRC block is first: size at 24..26, type at 26, CRC at 27..29.
        let crc = crc16(&header);
        header[27..29].copy_from_slice(&crc.to_le_bytes());
    }
    header.extend_from_slice(data);
    header.push(0);
    header
}

fn parsed(bytes: &[u8]) -> LhaArchive {
    LhaArchive::parse(&BytesInput::new(bytes.to_vec()), &LhaLimits::default()).unwrap()
}

fn first_entry(bytes: &[u8]) -> arcty_formats::LhaEntry {
    parsed(bytes).entries()[0].clone()
}

fn parse_err(bytes: &[u8], limits: &LhaLimits) -> arcty_formats::LhaError {
    LhaArchive::parse(&BytesInput::new(bytes.to_vec()), limits).unwrap_err()
}

fn default_parse_err(bytes: &[u8]) -> arcty_formats::LhaError {
    parse_err(bytes, &LhaLimits::default())
}

#[test]
fn synthetic_level0_fields_raw_names_and_data_ranges() {
    let raw_name = b"CP932\x97\x5c.txt";
    let payload_bytes = b"hello";
    let archive_bytes = level0_archive(
        b"-lh0-",
        raw_name,
        5,
        5,
        crc16(payload_bytes),
        &[],
        payload_bytes,
    );
    let header_len = 24 + raw_name.len();
    let archive = parsed(&archive_bytes);
    assert_eq!(archive.len(), 1);
    let entry = &archive.entries()[0];
    assert_eq!(entry.id.0, 0);
    assert_eq!(entry.header_level, 0);
    assert_eq!(entry.method, LhaMethod::Stored);
    assert_eq!(entry.method_id, *b"-lh0-");
    // Raw bytes are preserved: the 0x5C byte inside the CP932 name is not a
    // separator and no replacement decoding is applied.
    assert_eq!(entry.raw_name, raw_name);
    assert_eq!(
        entry.header_range,
        ByteRange::new(0, header_len as u64).unwrap()
    );
    assert_eq!(
        entry.data_range,
        ByteRange::new(header_len as u64, payload_bytes.len() as u64).unwrap()
    );
    assert_eq!(entry.original_size, 5);
    assert_eq!(entry.compressed_size, 5);
    assert_eq!(entry.header_original_size, 5);
    assert_eq!(entry.header_compressed_size, 5);
    assert_eq!(entry.file_crc16, crc16(payload_bytes));
    assert_eq!(entry.header_crc16, None);
    assert_eq!(entry.timestamp, LhaTimestamp::Dos(DOS_STAMP));
    assert_eq!(entry.header_timestamp, DOS_STAMP);
    assert_eq!(entry.attribute, 0x20);
    assert_eq!(entry.os_type, None);
    assert_eq!(entry.unix_permissions, None);
    assert_eq!(entry.unix_uid, None);
    assert_eq!(entry.unix_gid, None);
    assert!(entry.extended_headers.is_empty());
    assert_eq!(entry.kind, EntryKind::File);
    assert_eq!(
        entry
            .decode(slice(&archive_bytes, entry.data_range))
            .unwrap(),
        payload_bytes
    );
}

#[test]
fn synthetic_level0_unix_area_and_trailing_nul_name() {
    let payload_bytes = b"abc";
    // 12-byte Unix area: 'U', 0, unix time, mode, uid, gid.
    let mut area = vec![b'U', 0];
    area.extend_from_slice(&UNIX_STAMP.to_le_bytes());
    area.extend_from_slice(&0o100600u16.to_le_bytes());
    area.extend_from_slice(&1000u16.to_le_bytes());
    area.extend_from_slice(&1001u16.to_le_bytes());
    let archive_bytes = level0_archive(
        b"-lh0-",
        b"a.txt\0",
        3,
        3,
        crc16(payload_bytes),
        &area,
        payload_bytes,
    );
    let entry = &first_entry(&archive_bytes);
    // A single trailing NUL terminator is not part of the logical name.
    assert_eq!(entry.raw_name, b"a.txt");
    assert_eq!(entry.os_type, Some(b'U'));
    assert_eq!(entry.timestamp, LhaTimestamp::Unix(UNIX_STAMP));
    assert_eq!(entry.header_timestamp, DOS_STAMP);
    assert_eq!(entry.unix_permissions, Some(0o100600));
    assert_eq!(entry.unix_uid, Some(1000));
    assert_eq!(entry.unix_gid, Some(1001));
    assert_eq!(entry.kind, EntryKind::File);

    // An unknown trailing area is skipped without affecting the base fields.
    let archive_bytes = level0_archive(
        b"-lh0-",
        b"b.txt",
        3,
        3,
        crc16(payload_bytes),
        b"opaque",
        payload_bytes,
    );
    let entry = &first_entry(&archive_bytes);
    assert_eq!(entry.os_type, None);
    assert_eq!(entry.timestamp, LhaTimestamp::Dos(DOS_STAMP));
    assert_eq!(entry.unix_permissions, None);
    assert_eq!(entry.raw_name, b"b.txt");
}

#[test]
fn synthetic_level1_extended_headers_adjust_sizes_and_preserve_unknowns() {
    let payload_bytes = b"DATA";
    let perms = 0o100600u16.to_le_bytes();
    let ids = [7u16.to_le_bytes(), 8u16.to_le_bytes()].concat();
    let unix_time = UNIX_STAMP.to_le_bytes();
    let archive_bytes = level1_archive(
        b"-lh0-",
        b"base.txt",
        4,
        4,
        crc16(payload_bytes),
        b'U',
        &[
            (0x50, &perms),
            (0x51, &ids),
            (0x54, &unix_time),
            (0x7e, b"opaque vendor"),
        ],
        payload_bytes,
    );
    let base_total = 27 + b"base.txt".len();
    let ext_total = (3 + 2) + (3 + 4) + (3 + 4) + (3 + 13);
    let header_total = base_total + ext_total;
    let archive = parsed(&archive_bytes);
    let entry = &archive.entries()[0];
    assert_eq!(entry.header_level, 1);
    assert_eq!(entry.method, LhaMethod::Stored);
    assert_eq!(entry.raw_name, b"base.txt");
    assert_eq!(entry.header_range.len(), header_total as u64);
    assert_eq!(entry.data_range.offset(), header_total as u64);
    assert_eq!(entry.data_range.len(), 4);
    // Level-1 compressed-size fields include the extended-header area.
    assert_eq!(entry.header_compressed_size as usize, 4 + ext_total);
    assert_eq!(entry.compressed_size, 4);
    assert_eq!(entry.original_size, 4);
    assert_eq!(entry.os_type, Some(b'U'));
    assert_eq!(entry.header_crc16, None);
    assert_eq!(entry.header_timestamp, DOS_STAMP);
    assert_eq!(entry.timestamp, LhaTimestamp::Unix(UNIX_STAMP));
    assert_eq!(entry.unix_permissions, Some(0o100600));
    assert_eq!(entry.unix_gid, Some(7));
    assert_eq!(entry.unix_uid, Some(8));
    let kinds: Vec<u8> = entry.extended_headers.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [0x50, 0x51, 0x54, 0x7e]);
    // Unknown vendor payload is skipped but its exact range is exposed.
    let unknown = entry.extended_headers[3];
    assert_eq!(unknown.kind, 0x7e);
    assert_eq!(slice(&archive_bytes, unknown.data_range), b"opaque vendor");
    assert_eq!(
        entry
            .decode(slice(&archive_bytes, entry.data_range))
            .unwrap(),
        payload_bytes
    );
}

#[test]
fn synthetic_level1_without_extended_headers_and_filename_overrides() {
    let payload_bytes = b"ok";
    let archive_bytes = level1_archive(
        b"-lh0-",
        b"plain.txt",
        2,
        2,
        crc16(payload_bytes),
        b'M',
        &[],
        payload_bytes,
    );
    let archive = parsed(&archive_bytes);
    let entry = &archive.entries()[0];
    assert_eq!(entry.raw_name, b"plain.txt");
    assert_eq!(entry.os_type, Some(b'M'));
    assert_eq!(entry.header_compressed_size, 2);
    assert_eq!(entry.compressed_size, 2);
    assert!(entry.extended_headers.is_empty());
    assert_eq!(entry.timestamp, LhaTimestamp::Dos(DOS_STAMP));

    // Level-1 extended filename and directory headers override the base path.
    let archive_bytes = level1_archive(
        b"-lh0-",
        b"old.txt",
        2,
        2,
        crc16(payload_bytes),
        b'U',
        &[(0x01, b"new.txt"), (0x02, b"dir\xff")],
        payload_bytes,
    );
    let entry = &first_entry(&archive_bytes);
    assert_eq!(entry.raw_name, b"dir/new.txt");
    assert_eq!(entry.compressed_size, 2);
    assert_eq!(entry.extended_headers.len(), 2);
}

#[test]
fn synthetic_level2_fields_extended_name_crc_and_padding() {
    let payload_bytes = b"xyz";
    let perms = 0o100640u16.to_le_bytes();
    let ids = [3u16.to_le_bytes(), 4u16.to_le_bytes()].concat();
    let unix_time = UNIX_STAMP.to_le_bytes();
    let raw_filename = b"\x97\x5c.txt";
    let archive_bytes = level2_archive(
        b"-lh0-",
        Some(raw_filename),
        Some(b"dir\xffsub\xff"),
        3,
        3,
        crc16(payload_bytes),
        true,
        &[
            (0x50, &perms),
            (0x51, &ids),
            (0x54, &unix_time),
            (0x7e, b"vendor"),
        ],
        1,
        payload_bytes,
    );
    let total_header = usize::from(u16::from_le_bytes([archive_bytes[0], archive_bytes[1]]));
    let archive = parsed(&archive_bytes);
    let entry = &archive.entries()[0];
    assert_eq!(entry.header_level, 2);
    assert_eq!(entry.method, LhaMethod::Stored);
    // Only the structural 0xFF directory separator is normalised. The raw
    // filename bytes (including 0x5C and non-ASCII bytes) are untouched.
    assert_eq!(entry.raw_name, b"dir/sub/\x97\x5c.txt");
    assert_eq!(entry.header_range.len(), total_header as u64);
    assert_eq!(entry.data_range.offset(), total_header as u64);
    assert_eq!(entry.data_range.len(), 3);
    assert_eq!(entry.compressed_size, 3);
    assert_eq!(entry.original_size, 3);
    assert_eq!(entry.header_compressed_size, 3);
    assert_eq!(entry.header_original_size, 3);
    assert_eq!(entry.os_type, Some(b'U'));
    assert_eq!(entry.attribute, 0x20);
    assert_eq!(entry.header_timestamp, 1_700_000_000);
    assert_eq!(entry.timestamp, LhaTimestamp::Unix(UNIX_STAMP));
    assert_eq!(entry.unix_permissions, Some(0o100640));
    assert_eq!(entry.unix_gid, Some(3));
    assert_eq!(entry.unix_uid, Some(4));
    assert_eq!(entry.file_crc16, crc16(payload_bytes));
    // The CRC was computed with its own field zero; it is stored at 27..29.
    let mut header_for_crc = archive_bytes[..total_header].to_vec();
    header_for_crc[27..29].fill(0);
    let header_crc = crc16(&header_for_crc);
    assert_eq!(entry.header_crc16, Some(header_crc));
    let kinds: Vec<u8> = entry.extended_headers.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [0x00, 0x01, 0x02, 0x50, 0x51, 0x54, 0x7e]);
    let vendor = entry.extended_headers[6];
    assert_eq!(slice(&archive_bytes, vendor.data_range), b"vendor");
    assert_eq!(
        entry
            .decode(slice(&archive_bytes, entry.data_range))
            .unwrap(),
        payload_bytes
    );
}

#[test]
fn synthetic_level2_directory_symlink_and_missing_crc() {
    // Directory without trailing separator in the 0x02 header gets one.
    let dir = level2_archive(
        b"-lhd-",
        None,
        Some(b"some/dir"),
        0,
        0,
        0,
        true,
        &[(0x50, &0o040755u16.to_le_bytes())],
        0,
        &[],
    );
    let entry = &first_entry(&dir);
    assert_eq!(entry.raw_name, b"some/dir/");
    assert_eq!(entry.kind, EntryKind::Directory);
    assert_eq!(entry.method, LhaMethod::Directory);
    assert!(entry.data_range.is_empty());
    assert!(entry.header_crc16.is_some());

    // Unix symlink: -lhd- plus S_IFLNK permissions and `name|target`.
    let link = level2_archive(
        b"-lhd-",
        Some(b"link.txt|target.txt"),
        None,
        0,
        0,
        0,
        true,
        &[(0x50, &0o120777u16.to_le_bytes())],
        0,
        &[],
    );
    let entry = &first_entry(&link);
    assert_eq!(entry.raw_name, b"link.txt|target.txt");
    assert_eq!(entry.kind, EntryKind::Symlink);
    assert_eq!(entry.method, LhaMethod::Directory);

    // A regular method with S_IFLNK permissions is also not a plain file.
    let odd = level2_archive(
        b"-lh0-",
        Some(b"odd"),
        None,
        0,
        0,
        0,
        false,
        &[(0x50, &0o120777u16.to_le_bytes())],
        0,
        &[],
    );
    let entry = &first_entry(&odd);
    assert_eq!(entry.kind, EntryKind::Symlink);
    assert_eq!(entry.header_crc16, None);

    // FIFO type bits classify as Special; a trailing separator classifies as
    // a directory even without Unix type bits.
    let fifo = level2_archive(
        b"-lh0-",
        Some(b"pipe"),
        None,
        0,
        0,
        0,
        false,
        &[(0x50, &0o010644u16.to_le_bytes())],
        0,
        &[],
    );
    assert_eq!(parsed(&fifo).entries()[0].kind, EntryKind::Special);
    let slash = level2_archive(
        b"-lh0-",
        Some(b"just/a/dir/"),
        None,
        0,
        0,
        0,
        false,
        &[],
        0,
        &[],
    );
    assert_eq!(parsed(&slash).entries()[0].kind, EntryKind::Directory);
}

#[test]
fn synthetic_level2_64bit_size_header_overrides_declared_sizes() {
    let payload_bytes = b"DATA";
    let mut sizes = Vec::new();
    sizes.extend_from_slice(&4u64.to_le_bytes()); // compressed size
    sizes.extend_from_slice(&0x1_0000_0004u64.to_le_bytes()); // original size
    let archive_bytes = level2_archive(
        b"-lh0-",
        Some(b"huge.bin"),
        None,
        0,
        0,
        crc16(payload_bytes),
        true,
        &[(0x42, &sizes)],
        0,
        payload_bytes,
    );
    let archive = parsed(&archive_bytes);
    let entry = &archive.entries()[0];
    assert_eq!(entry.header_compressed_size, 0);
    assert_eq!(entry.header_original_size, 0);
    assert_eq!(entry.compressed_size, 4);
    assert_eq!(entry.original_size, 0x1_0000_0004);
    assert_eq!(entry.data_range.len(), 4);
    // The declared 4 GiB output is rejected before allocation.
    let error = entry
        .decode_with_limit(slice(&archive_bytes, entry.data_range), 1024)
        .unwrap_err();
    assert_eq!(
        error,
        LhaDecodeError::OutputLimitExceeded {
            limit: 1024,
            declared: 0x1_0000_0004
        }
    );
}

#[test]
fn synthetic_checksum_and_header_crc_failures_are_rejected() {
    let payload_bytes = b"abc";

    // Level 0: corrupt the stored 8-bit sum.
    let valid0 = level0_archive(
        b"-lh0-",
        b"a.txt",
        3,
        3,
        crc16(payload_bytes),
        &[],
        payload_bytes,
    );
    let mut bad0 = valid0.clone();
    bad0[1] ^= 0xFF;
    let error = default_parse_err(&bad0);
    assert_eq!(
        error.kind,
        LhaErrorKind::HeaderChecksumMismatch {
            stored: valid0[1] ^ 0xFF,
            computed: valid0[1],
        }
    );
    assert_eq!(error.entry.map(|id| id.0), Some(0));
    assert_eq!(error.offset, Some(0));

    // Level 0: a changed name byte is covered by the header sum.
    let mut bad_name = valid0.clone();
    bad_name[22] ^= 0x01;
    assert!(matches!(
        default_parse_err(&bad_name).kind,
        LhaErrorKind::HeaderChecksumMismatch { .. }
    ));

    // Level 1: corrupt a base-header byte.
    let valid1 = level1_archive(
        b"-lh0-",
        b"a.txt",
        3,
        3,
        crc16(payload_bytes),
        b'U',
        &[(0x50, &0o100644u16.to_le_bytes())],
        payload_bytes,
    );
    let mut bad1 = valid1.clone();
    bad1[22] ^= 0x01;
    match default_parse_err(&bad1).kind {
        LhaErrorKind::HeaderChecksumMismatch { stored, computed } => {
            assert_eq!(stored, valid1[1]);
            assert_ne!(computed, stored);
        }
        other => panic!("unexpected error {other:?}"),
    }

    // Level 2: a filename byte is covered by the common-header CRC-16.
    let valid2 = level2_archive(
        b"-lh0-",
        Some(b"name.txt"),
        None,
        3,
        3,
        crc16(payload_bytes),
        true,
        &[],
        0,
        payload_bytes,
    );
    let stored_crc = u16::from_le_bytes([valid2[27], valid2[28]]);
    let mut bad_name2 = valid2.clone();
    // First block: 24..29; second block size at 29..31, type at 31, name at 32.
    bad_name2[32] ^= 0x01;
    let error = default_parse_err(&bad_name2);
    match error.kind {
        LhaErrorKind::HeaderCrcMismatch { stored, computed } => {
            assert_eq!(stored, stored_crc);
            assert_ne!(computed, stored);
        }
        other => panic!("unexpected error {other:?}"),
    }
    assert_eq!(error.entry.map(|id| id.0), Some(0));
    assert_eq!(error.offset, Some(27));

    // Level 2: corrupting the stored CRC field itself is also detected.
    let mut bad_crc2 = valid2.clone();
    bad_crc2[27] ^= 0x01;
    assert!(matches!(
        default_parse_err(&bad_crc2).kind,
        LhaErrorKind::HeaderCrcMismatch { .. }
    ));

    // Without a common CRC header the same archive is accepted; the parser
    // only reports that no header CRC was available.
    let no_crc = level2_archive(
        b"-lh0-",
        Some(b"name.txt"),
        None,
        3,
        3,
        crc16(payload_bytes),
        false,
        &[],
        0,
        payload_bytes,
    );
    let entry = &first_entry(&no_crc);
    assert_eq!(entry.header_crc16, None);
    assert_eq!(entry.raw_name, b"name.txt");
}

#[test]
fn synthetic_truncation_and_unsupported_levels_are_rejected() {
    let payload_bytes = b"abc";
    let archive0 = level0_archive(
        b"-lh0-",
        b"a.txt",
        3,
        3,
        crc16(payload_bytes),
        &[],
        payload_bytes,
    );
    let header_len0 = 24 + b"a.txt".len();
    // An empty input is an empty archive; any non-empty prefix shorter than
    // the complete member fails as truncated.
    assert!(parsed(&archive0[..0]).is_empty());
    for cut in 1..header_len0 {
        let error = default_parse_err(&archive0[..cut]);
        assert!(
            matches!(error.kind, LhaErrorKind::TruncatedHeader(_)),
            "cut {cut}: {error:?}"
        );
        assert_eq!(error.entry.map(|id| id.0), Some(0));
    }
    // Header present but stored data truncated. A clean EOF after the last
    // data byte (without an explicit end marker) is accepted.
    for cut in header_len0..header_len0 + payload_bytes.len() {
        let error = default_parse_err(&archive0[..cut]);
        assert!(
            matches!(error.kind, LhaErrorKind::InvalidDataRange(_)),
            "cut {cut}: {error:?}"
        );
    }
    assert_eq!(
        parsed(&archive0[..header_len0 + payload_bytes.len()]).len(),
        1
    );
    assert_eq!(parsed(&archive0).len(), 1);

    // Level 1 with extended headers: cut inside the base, inside an extended
    // block, and before a declared extended block.
    let archive1 = level1_archive(
        b"-lh0-",
        b"a.txt",
        3,
        3,
        crc16(payload_bytes),
        b'U',
        &[(0x50, &0o100644u16.to_le_bytes())],
        payload_bytes,
    );
    let base_total = 27 + b"a.txt".len();
    let header_total = base_total + 5;
    for cut in 1..base_total {
        let error = default_parse_err(&archive1[..cut]);
        assert!(
            matches!(error.kind, LhaErrorKind::TruncatedHeader(_)),
            "level1 cut {cut}: {error:?}"
        );
    }
    for cut in base_total..header_total {
        let error = default_parse_err(&archive1[..cut]);
        assert!(
            matches!(error.kind, LhaErrorKind::TruncatedHeader(_)),
            "level1 ext cut {cut}: {error:?}"
        );
    }
    // Truncated compressed data after a complete header.
    let error = default_parse_err(&archive1[..header_total + 2]);
    assert!(matches!(error.kind, LhaErrorKind::InvalidDataRange(_)));

    // Level 2: every cut before the complete header is truncated.
    let archive2 = level2_archive(
        b"-lh0-",
        Some(b"name.txt"),
        None,
        3,
        3,
        crc16(payload_bytes),
        true,
        &[],
        0,
        payload_bytes,
    );
    let total_header = usize::from(u16::from_le_bytes([archive2[0], archive2[1]]));
    for cut in 1..total_header {
        let error = default_parse_err(&archive2[..cut]);
        assert!(
            matches!(error.kind, LhaErrorKind::TruncatedHeader(_)),
            "level2 cut {cut}: {error:?}"
        );
    }
    let error = default_parse_err(&archive2[..archive2.len() - 2]);
    assert!(matches!(error.kind, LhaErrorKind::InvalidDataRange(_)));

    // Unknown header level.
    let mut level4 = archive0.clone();
    level4[20] = 4;
    let error = default_parse_err(&level4);
    assert_eq!(error.kind, LhaErrorKind::UnsupportedHeaderLevel(4));
    assert_eq!(error.offset, Some(20));
    assert_eq!(error.entry.map(|id| id.0), Some(0));

    // Header size too small for level and name length.
    let mut small0 = archive0.clone();
    small0[0] = 5;
    assert!(matches!(
        default_parse_err(&small0).kind,
        LhaErrorKind::InvalidHeader(_)
    ));
    let mut small1 = archive1.clone();
    small1[0] = 10;
    assert!(matches!(
        default_parse_err(&small1).kind,
        LhaErrorKind::InvalidHeader(_)
    ));
    let mut small2 = archive2.clone();
    small2[0..2].copy_from_slice(&25u16.to_le_bytes());
    assert!(matches!(
        default_parse_err(&small2).kind,
        LhaErrorKind::InvalidHeader(_)
    ));
}

#[test]
fn synthetic_trailing_bytes_after_end_marker_must_be_zero() {
    let payload_bytes = b"abc";
    let archive = level0_archive(
        b"-lh0-",
        b"a.txt",
        3,
        3,
        crc16(payload_bytes),
        &[],
        payload_bytes,
    );
    // Zero padding after the end marker is accepted.
    let mut padded = archive.clone();
    padded.extend_from_slice(&[0, 0, 0]);
    assert_eq!(parsed(&padded).len(), 1);
    // Non-zero trailing data is rejected.
    let mut garbage = archive.clone();
    garbage.extend_from_slice(&[0, 1]);
    let error = default_parse_err(&garbage);
    assert!(matches!(error.kind, LhaErrorKind::InvalidHeader(_)));
    assert_eq!(error.offset, Some(archive.len() as u64));
    // Empty and all-zero inputs are empty archives.
    assert!(parsed(&[]).is_empty());
    assert!(parsed(&[0]).is_empty());
    assert!(parsed(&[0; 22]).is_empty());
    // A single non-zero byte is a truncated header.
    assert!(matches!(
        default_parse_err(&[1]).kind,
        LhaErrorKind::TruncatedHeader(_)
    ));
}

#[test]
fn synthetic_malformed_extended_headers_are_rejected() {
    let payload_bytes = b"abc";
    let valid2 = level2_archive(
        b"-lh0-",
        Some(b"name.txt"),
        None,
        3,
        3,
        crc16(payload_bytes),
        true,
        &[],
        0,
        payload_bytes,
    );
    let total_header = usize::from(u16::from_le_bytes([valid2[0], valid2[1]]));

    // Level-2 block size below the 3-byte minimum.
    for bad_size in [1u16, 2] {
        let mut bytes = valid2.clone();
        bytes[24..26].copy_from_slice(&bad_size.to_le_bytes());
        let error = default_parse_err(&bytes);
        assert!(
            matches!(error.kind, LhaErrorKind::InvalidHeader(_)),
            "{error:?}"
        );
    }
    // Level-2 block that runs past the declared total header size.
    let mut oversized = valid2.clone();
    oversized[24..26].copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert!(matches!(
        default_parse_err(&oversized).kind,
        LhaErrorKind::InvalidHeader(_)
    ));

    // Level-2 header with no zero-size terminator.
    let mut no_terminator = valid2[..total_header - 2].to_vec();
    no_terminator[0..2].copy_from_slice(&((total_header - 2) as u16).to_le_bytes());
    let error = default_parse_err(&no_terminator);
    assert!(
        matches!(error.kind, LhaErrorKind::InvalidHeader(_)),
        "{error:?}"
    );

    // Level-2 non-zero padding byte after the terminator.
    let padded2 = level2_archive(
        b"-lh0-",
        Some(b"name.txt"),
        None,
        3,
        3,
        crc16(payload_bytes),
        true,
        &[],
        1,
        payload_bytes,
    );
    let mut bad_padding = padded2.clone();
    let padded_total = usize::from(u16::from_le_bytes([padded2[0], padded2[1]]));
    bad_padding[padded_total - 1] = 0x01;
    assert!(matches!(
        default_parse_err(&bad_padding).kind,
        LhaErrorKind::InvalidHeader(_)
    ));

    // Level-1 block size below three bytes (recompute the base checksum so
    // the extended-header check is reached).
    let mut bad1 = level1_archive(
        b"-lh0-",
        b"a.txt",
        3,
        3,
        crc16(payload_bytes),
        b'U',
        &[(0x50, &0o100644u16.to_le_bytes())],
        payload_bytes,
    );
    let base_total = 27 + b"a.txt".len();
    bad1[base_total - 2..base_total].copy_from_slice(&2u16.to_le_bytes());
    fix_level1_checksum(&mut bad1);
    let error = default_parse_err(&bad1);
    assert!(
        matches!(error.kind, LhaErrorKind::InvalidHeader(_)),
        "{error:?}"
    );

    // Level-1 compressed-size field smaller than the extended-header area.
    let mut too_small = level1_archive(
        b"-lh0-",
        b"a.txt",
        3,
        3,
        crc16(payload_bytes),
        b'U',
        &[(0x50, &0o100644u16.to_le_bytes())],
        payload_bytes,
    );
    too_small[7..11].copy_from_slice(&1u32.to_le_bytes());
    fix_level1_checksum(&mut too_small);
    let error = default_parse_err(&too_small);
    assert!(
        matches!(error.kind, LhaErrorKind::InvalidHeader(_)),
        "{error:?}"
    );

    // Known extended headers with truncated payloads are rejected.
    let short_perms = level2_archive(
        b"-lh0-",
        Some(b"a.txt"),
        None,
        0,
        0,
        0,
        true,
        &[(0x50, &[1])],
        0,
        &[],
    );
    assert!(matches!(
        default_parse_err(&short_perms).kind,
        LhaErrorKind::InvalidHeader(_)
    ));
    let short_sizes = level2_archive(
        b"-lh0-",
        Some(b"a.txt"),
        None,
        0,
        0,
        0,
        true,
        &[(0x42, &[0; 15])],
        0,
        &[],
    );
    assert!(matches!(
        default_parse_err(&short_sizes).kind,
        LhaErrorKind::InvalidHeader(_)
    ));
    let duplicate_crc = level2_archive(
        b"-lh0-",
        Some(b"a.txt"),
        None,
        0,
        0,
        0,
        true,
        &[(0x00, &[0, 0])],
        0,
        &[],
    );
    assert!(matches!(
        default_parse_err(&duplicate_crc).kind,
        LhaErrorKind::InvalidHeader(_)
    ));
}

fn fix_level1_checksum(bytes: &mut [u8]) {
    let base_total = usize::from(bytes[0]) + 2;
    bytes[1] = bytes[2..base_total]
        .iter()
        .fold(0u8, |sum, &byte| sum.wrapping_add(byte));
}

#[test]
fn synthetic_limits_are_checked_before_allocation() {
    let payload_a = b"A";
    let payload_b = b"B";
    let mut two = level0_header(b"-lh0-", b"a", 1, 1, crc16(payload_a), &[]);
    let first_header_len = two.len();
    two.extend_from_slice(payload_a);
    let second_offset = two.len() as u64;
    two.extend_from_slice(&level0_header(b"-lh0-", b"b", 1, 1, crc16(payload_b), &[]));
    two.extend_from_slice(payload_b);
    two.push(0);
    let archive = parsed(&two);
    assert_eq!(archive.len(), 2);
    assert_eq!(archive.entries()[0].id.0, 0);
    assert_eq!(archive.entries()[1].id.0, 1);
    assert_eq!(archive.entries()[1].header_range.offset(), second_offset);
    assert_eq!(
        archive.entry(arcty_formats::EntryId(1)),
        Some(&archive.entries()[1])
    );

    // Entry count: the second entry is refused before its header is read.
    let mut limits = LhaLimits::default();
    limits.max_entries = 1;
    let error = parse_err(&two, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "entries",
            limit: 1
        }
    );
    assert_eq!(error.offset, Some(second_offset));
    assert_eq!(error.entry, None);
    limits.max_entries = 2;
    assert_eq!(
        LhaArchive::parse(&BytesInput::new(two.clone()), &limits)
            .unwrap()
            .len(),
        2
    );

    // Per-header limit.
    let mut limits = LhaLimits::default();
    limits.max_header_bytes = first_header_len - 1;
    let error = parse_err(&two, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "header",
            limit: (first_header_len - 1) as u64
        }
    );
    assert_eq!(error.entry.map(|id| id.0), Some(0));

    // Total metadata limit: first header fits, second would exceed.
    let mut limits = LhaLimits::default();
    limits.max_metadata_bytes = first_header_len as u64;
    let error = parse_err(&two, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "metadata",
            limit: first_header_len as u64
        }
    );
    assert_eq!(error.offset, Some(second_offset));
    assert_eq!(error.entry.map(|id| id.0), Some(1));

    // Name limit.
    let mut limits = LhaLimits::default();
    limits.max_name_bytes = 0;
    let error = parse_err(&two, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "name",
            limit: 0
        }
    );
    assert_eq!(error.entry.map(|id| id.0), Some(0));

    // A huge declared level-2 header is refused by the header limit before
    // any allocation or truncation check. The input is only 22 bytes.
    let mut declared_huge = vec![0u8; 22];
    declared_huge[0..2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    declared_huge[20] = 2;
    let mut limits = LhaLimits::default();
    limits.max_header_bytes = 1024;
    let error = parse_err(&declared_huge, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "header",
            limit: 1024
        }
    );
    assert_eq!(error.entry.map(|id| id.0), Some(0));
    // With the default header limit the same bytes are merely truncated.
    assert!(matches!(
        default_parse_err(&declared_huge).kind,
        LhaErrorKind::TruncatedHeader(_)
    ));
    // Metadata limit is also applied before the truncation check.
    let mut limits = LhaLimits::default();
    limits.max_metadata_bytes = 100;
    let error = parse_err(&declared_huge, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "metadata",
            limit: 100
        }
    );

    // Level-1 extended-header growth is limited while the chain is read.
    let mut limits = LhaLimits::default();
    let big_ext = level1_archive(
        b"-lh0-",
        b"a",
        1,
        1,
        crc16(payload_a),
        b'U',
        &[(0x7e, &[0xAA; 300])],
        payload_a,
    );
    let base_total = 27 + 1;
    limits.max_header_bytes = base_total + 10;
    let error = parse_err(&big_ext, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "header",
            limit: (base_total + 10) as u64
        }
    );
    assert_eq!(error.entry.map(|id| id.0), Some(0));
    assert_eq_parse_ok(&big_ext);

    // Extra-header count limit, for both level 1 and level 2.
    let mut limits = LhaLimits::default();
    limits.max_extra_headers = 0;
    let error = parse_err(&big_ext, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "extended headers",
            limit: 0
        }
    );
    let three_ext = level2_archive(
        b"-lh0-",
        Some(b"a"),
        Some(b"d\xff"),
        1,
        1,
        crc16(payload_a),
        true,
        &[],
        0,
        payload_a,
    );
    let mut limits = LhaLimits::default();
    limits.max_extra_headers = 2;
    let error = parse_err(&three_ext, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "extended headers",
            limit: 2
        }
    );
    limits.max_extra_headers = 3;
    assert_eq!(
        LhaArchive::parse(&BytesInput::new(three_ext.clone()), &limits)
            .unwrap()
            .entries()[0]
            .extended_headers
            .len(),
        3
    );

    // Name limit applies to the joined directory + filename, not only each
    // extended-header payload separately.
    let mut limits = LhaLimits::default();
    limits.max_name_bytes = b"dir/name.txt".len() - 1;
    let joined = level2_archive(
        b"-lh0-",
        Some(b"name.txt"),
        Some(b"dir\xff"),
        1,
        1,
        crc16(payload_a),
        true,
        &[],
        0,
        payload_a,
    );
    let error = parse_err(&joined, &limits);
    assert_eq!(
        error.kind,
        LhaErrorKind::LimitExceeded {
            resource: "name",
            limit: (b"dir/name.txt".len() - 1) as u64
        }
    );
    limits.max_name_bytes = b"dir/name.txt".len();
    assert_eq!(
        LhaArchive::parse(&BytesInput::new(joined.clone()), &limits)
            .unwrap()
            .entries()[0]
            .raw_name,
        b"dir/name.txt"
    );
}

fn assert_eq_parse_ok(bytes: &[u8]) {
    let parsed = parsed(bytes);
    assert!(!parsed.is_empty());
}

#[test]
fn synthetic_decode_entry_checks_sizes_crc_and_methods() {
    let payload_bytes = b"abc";
    let mut bytes = level0_archive(
        b"-lh0-",
        b"a.txt",
        3,
        3,
        crc16(payload_bytes),
        &[],
        payload_bytes,
    );
    let entry = first_entry(&bytes);
    let data = slice(&bytes, entry.data_range);
    assert_eq!(entry.decode(data).unwrap(), payload_bytes);
    assert_eq!(entry.decode_with_limit(data, 3).unwrap(), payload_bytes);
    assert_eq!(
        entry.decode_with_limit(data, 2).unwrap_err(),
        LhaDecodeError::OutputLimitExceeded {
            limit: 2,
            declared: 3
        }
    );
    assert_eq!(
        entry.decode(&data[..2]).unwrap_err(),
        LhaDecodeError::CompressedSizeMismatch {
            expected: 3,
            actual: 2
        }
    );

    // Corrupt the stored file CRC and repair the header checksum; decoding
    // must fail with the checksum error rather than return bytes.
    let crc_offset = 22 + b"a.txt".len();
    let original_crc = u16::from_le_bytes([bytes[crc_offset], bytes[crc_offset + 1]]);
    bytes[crc_offset] ^= 0x01;
    let header_len = 24 + b"a.txt".len();
    bytes[1] = bytes[2..header_len]
        .iter()
        .fold(0u8, |sum, &byte| sum.wrapping_add(byte));
    let entry = first_entry(&bytes);
    let corrupted_crc = u16::from_le_bytes([bytes[crc_offset], bytes[crc_offset + 1]]);
    let error = entry.decode(slice(&bytes, entry.data_range)).unwrap_err();
    assert_eq!(
        error,
        LhaDecodeError::ChecksumMismatch {
            expected: corrupted_crc,
            actual: crc16(payload_bytes)
        }
    );
    assert_ne!(corrupted_crc, original_crc);

    // Stored member whose declared original size differs from its data size.
    let mismatch = level0_archive(
        b"-lh0-",
        b"a.txt",
        4,
        3,
        crc16(payload_bytes),
        &[],
        payload_bytes,
    );
    let entry = first_entry(&mismatch);
    assert_eq!(
        entry
            .decode(slice(&mismatch, entry.data_range))
            .unwrap_err(),
        LhaDecodeError::SizeMismatch {
            expected: 4,
            actual: 3
        }
    );

    // Unknown and encrypted-looking method IDs stay in metadata and fail
    // explicitly on decode with the exact raw bytes.
    for method in [*b"-lh8-", [0x80, b'e', b'n', b'c', 0x81]] {
        let bytes = level0_archive(
            &method,
            b"mystery",
            3,
            3,
            crc16(payload_bytes),
            &[],
            payload_bytes,
        );
        let entry = first_entry(&bytes);
        assert_eq!(entry.method, LhaMethod::Unsupported(method));
        assert_eq!(entry.method_id, method);
        assert!(!entry.method.is_supported());
        assert_eq!(entry.kind, EntryKind::File);
        assert_eq!(
            entry.decode(slice(&bytes, entry.data_range)).unwrap_err(),
            LhaDecodeError::UnsupportedMethod(method)
        );
        // The archive itself is still fully indexed; the entry was not skipped.
        assert_eq!(parsed(&bytes).len(), 1);
    }
}

#[test]
fn legacy_lzs_lz5_and_lh4_entries_decode_from_synthetic_level0_archives() {
    // Compressed streams generated by the codec test bit writer:
    // -lzs-: literals "ABC" then a 5-byte copy from the written ring region.
    // -lz5-: one bitmap run of eight literals.
    // -lh4-: a literal-only static-Huffman stream in the -lh5- layout.
    let lzs_stream = [160u8, 208, 168, 111, 222, 96];
    let lz5_stream = [255u8, 65, 66, 67, 68, 69, 70, 71, 72];
    let lh4_stream: &[u8] = &[
        0, 23, 132, 144, 146, 73, 36, 146, 73, 0, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
        170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
        170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
        170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
        170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
        170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
        170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
        170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 0, 108, 104, 52, 32, 117, 115, 101, 115,
        32, 116, 104, 101, 32, 108, 104, 53, 32, 108, 97, 121, 111, 117, 116,
    ];
    struct LegacyCase<'a> {
        method_id: &'static [u8; 5],
        name: &'static [u8],
        expected: &'static [u8],
        compressed: &'a [u8],
    }
    let cases = [
        LegacyCase {
            method_id: b"-lzs-",
            name: b"legacy.lzs",
            expected: b"ABCABCAB",
            compressed: &lzs_stream,
        },
        LegacyCase {
            method_id: b"-lz5-",
            name: b"legacy.lz5",
            expected: b"ABCDEFGH",
            compressed: &lz5_stream,
        },
        LegacyCase {
            method_id: b"-lh4-",
            name: b"legacy.lh4",
            expected: b"lh4 uses the lh5 layout",
            compressed: lh4_stream,
        },
    ];
    for LegacyCase {
        method_id,
        name,
        expected,
        compressed,
    } in cases
    {
        let bytes = level0_archive(
            method_id,
            name,
            expected.len() as u32,
            compressed.len() as u32,
            crc16(expected),
            &[],
            compressed,
        );
        let archive = parsed(&bytes);
        assert_eq!(archive.len(), 1);
        let entry = first_entry(&bytes);
        let method = LhaMethod::from_id(*method_id);
        assert_eq!(entry.method, method);
        assert_eq!(entry.method_id, *method_id);
        assert!(entry.method.is_supported());
        assert_eq!(
            entry.codec(),
            arcty_codecs::lha::LhaCodec::from_method_id(method_id)
        );
        assert_eq!(entry.decode(compressed).unwrap(), expected);
        if !expected.is_empty() {
            assert!(matches!(
                entry.decode_with_limit(compressed, expected.len() as u64 - 1),
                Err(LhaDecodeError::OutputLimitExceeded { .. })
            ));
        }
    }
    assert_eq!(
        LhaMethod::from_id(*b"-lh8-"),
        LhaMethod::Unsupported(*b"-lh8-")
    );
    assert!(!LhaMethod::from_id(*b"-lh8-").is_supported());
}

#[test]
fn corrupt_lh1_fixture_streams_never_panic() {
    let bytes = include_bytes!("fixtures/lha/level2_lh1.lzh");
    let archive = parse(bytes);
    let entry = archive
        .entries()
        .iter()
        .find(|entry| entry.method == LhaMethod::Lh1)
        .unwrap();
    let compressed = slice(bytes, entry.data_range).to_vec();
    for prefix in 0..compressed.len() {
        let _ = arcty_codecs::lha::decode_lh1(&compressed[..prefix], entry.original_size, u64::MAX);
    }
    for index in 0..compressed.len() {
        for bit in 0..8u8 {
            let mut mutated = compressed.clone();
            mutated[index] ^= 1 << bit;
            if let Ok(output) =
                arcty_codecs::lha::decode_lh1(&mutated, entry.original_size, u64::MAX)
            {
                assert_eq!(output.len() as u64, entry.original_size);
            }
        }
    }
}

#[test]
fn level3_header_with_extended_filename_and_directory_decodes() {
    let bytes = include_bytes!("fixtures/lha/level3_lh5.lzh");
    let archive = parse(bytes);
    assert_eq!(archive.len(), 1);
    let entry = &archive.entries()[0];
    assert_eq!(entry.header_level, 3);
    assert_eq!(entry.method, LhaMethod::Lh5);
    assert_eq!(entry.raw_name, b"dir/repeat.txt");
    assert_eq!(entry.original_size, REPEAT.len() as u64);
    assert_eq!(entry.compressed_size, 87);
    assert_eq!(entry.file_crc16, 0xf6bf);
    assert_eq!(entry.header_crc16, None);
    assert_eq!(entry.extended_headers.len(), 2);
    assert_eq!(entry.extended_headers[0].kind, 1);
    assert_eq!(entry.extended_headers[1].kind, 2);
    let compressed = slice(bytes, entry.data_range);
    assert_eq!(entry.decode(compressed).unwrap(), REPEAT);
}

#[test]
fn malformed_level3_headers_never_panic() {
    let good = include_bytes!("fixtures/lha/level3_lh5.lzh");
    let limits = LhaLimits::default();
    for cut in 0..good.len() {
        let _ = LhaArchive::parse(&BytesInput::new(good[..cut].to_vec()), &limits);
    }
    for index in 0..good.len().min(64) {
        for bit in 0..8u8 {
            let mut mutated = good.to_vec();
            mutated[index] ^= 1 << bit;
            let _ = LhaArchive::parse(&BytesInput::new(mutated), &limits);
        }
    }
}

#[test]
fn level2_lh2_fixture_decodes_with_compcol() {
    let bytes = include_bytes!("fixtures/lha/level2_lh2.lzh");
    let archive = parse(bytes);
    assert_eq!(archive.len(), 1);
    let entry = &archive.entries()[0];
    assert_eq!(entry.header_level, 2);
    assert_eq!(entry.method, LhaMethod::Lh2);
    assert_eq!(entry.raw_name, b"repeat.txt");
    assert_eq!(entry.original_size, REPEAT.len() as u64);
    assert_eq!(entry.compressed_size, 88);
    assert_eq!(entry.file_crc16, 0xf6bf);
    assert!(entry.header_crc16.is_some());
    let compressed = slice(bytes, entry.data_range);
    assert_eq!(entry.decode(compressed).unwrap(), REPEAT);
}

#[test]
fn malformed_lh2_fixture_never_panics() {
    let good = include_bytes!("fixtures/lha/level2_lh2.lzh");
    let limits = LhaLimits::default();
    for cut in 0..good.len() {
        if let Ok(archive) = LhaArchive::parse(&BytesInput::new(good[..cut].to_vec()), &limits) {
            for entry in archive.entries() {
                let input = &good[..cut];
                let start = (entry.data_range.offset() as usize).min(input.len());
                let end = (entry.data_range.end() as usize).min(input.len());
                let _ = entry.decode(&input[start..end]);
            }
        }
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.to_vec();
            mutated[index] ^= 1 << bit;
            if let Ok(archive) = LhaArchive::parse(&BytesInput::new(mutated.clone()), &limits) {
                for entry in archive.entries() {
                    let start = (entry.data_range.offset() as usize).min(mutated.len());
                    let end = (entry.data_range.end() as usize).min(mutated.len());
                    let _ = entry.decode(&mutated[start..end]);
                }
            }
        }
    }
}

#[test]
fn level2_lh3_fixture_decodes_static_huffman() {
    let bytes = include_bytes!("fixtures/lha/level2_lh3.lzh");
    let archive = parse(bytes);
    assert_eq!(archive.len(), 1);
    let entry = &archive.entries()[0];
    assert_eq!(entry.header_level, 2);
    assert_eq!(entry.method, LhaMethod::Lh3);
    assert_eq!(entry.raw_name, b"match.txt");
    assert_eq!(entry.original_size, 8);
    assert_eq!(entry.compressed_size, 404);
    assert_eq!(entry.file_crc16, 0x1ba3);
    let compressed = slice(bytes, entry.data_range);
    assert_eq!(entry.decode(compressed).unwrap(), b"AAAABBBB");
}
