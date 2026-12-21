use arcty_formats::tar::TarArchive;
use arcty_formats::{EntryKind, TarError, TarLimits, TarResource};

const BLOCK: usize = 512;

fn put(field: &mut [u8], bytes: &[u8]) {
    assert!(bytes.len() <= field.len(), "field overflow");
    field[..bytes.len()].copy_from_slice(bytes);
}

fn octal_field(value: u64, width: usize) -> Vec<u8> {
    let mut text = format!("{value:0width$o}", width = width - 1).into_bytes();
    assert_eq!(text.len(), width - 1, "value does not fit in field");
    text.push(0);
    text
}

fn base_header(name: &[u8], typeflag: u8, size: u64) -> [u8; BLOCK] {
    let mut header = [0u8; BLOCK];
    put(&mut header[0..100], name);
    put(&mut header[100..108], &octal_field(0o644, 8));
    put(&mut header[108..116], &octal_field(1000, 8));
    put(&mut header[116..124], &octal_field(1001, 8));
    put(&mut header[124..136], &octal_field(size, 12));
    put(&mut header[136..148], &octal_field(0o1234567, 12));
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    put(&mut header[265..297], b"user");
    put(&mut header[297..329], b"group");
    header
}

fn gnu_sparse_header(
    name: &[u8],
    stored_size: u64,
    extents: &[(u64, u64)],
    real_size: u64,
    extended: bool,
) -> [u8; BLOCK] {
    let mut header = base_header(name, b'S', stored_size);
    header[257..265].copy_from_slice(b"ustar  \0");
    for (index, &(offset, length)) in extents.iter().take(4).enumerate() {
        let base = 386 + index * 24;
        put(&mut header[base..base + 12], &octal_field(offset, 12));
        put(&mut header[base + 12..base + 24], &octal_field(length, 12));
    }
    header[482] = u8::from(extended);
    put(&mut header[483..495], &octal_field(real_size, 12));
    finish(header, false)
}

fn gnu_sparse_extension(extents: &[(u64, u64)], more: bool) -> [u8; BLOCK] {
    let mut block = [0u8; BLOCK];
    for (index, &(offset, length)) in extents.iter().take(21).enumerate() {
        let base = index * 24;
        put(&mut block[base..base + 12], &octal_field(offset, 12));
        put(&mut block[base + 12..base + 24], &octal_field(length, 12));
    }
    block[504] = u8::from(more);
    block
}

fn append_sparse_data(out: &mut Vec<u8>, stored: &[u8]) {
    out.extend_from_slice(stored);
    let padding = (BLOCK - stored.len() % BLOCK) % BLOCK;
    out.extend(std::iter::repeat_n(0u8, padding));
}

fn expected_sparse(size: usize, extents: &[(u64, u64)], chunks: &[&[u8]]) -> Vec<u8> {
    let mut output = vec![0u8; size];
    for (&(offset, _), chunk) in extents.iter().zip(chunks.iter()) {
        let start = offset as usize;
        output[start..start + chunk.len()].copy_from_slice(chunk);
    }
    output
}

fn append_pax_sparse_00(
    out: &mut Vec<u8>,
    name: &[u8],
    real_size: u64,
    extents: &[(u64, u64)],
    stored: &[u8],
) {
    let mut records = Vec::new();
    records.extend_from_slice(&pax_record(b"GNU.sparse.name", name));
    records.extend_from_slice(&pax_record(
        b"GNU.sparse.size",
        real_size.to_string().as_bytes(),
    ));
    records.extend_from_slice(&pax_record(
        b"GNU.sparse.numblocks",
        extents.len().to_string().as_bytes(),
    ));
    for &(offset, length) in extents {
        records.extend_from_slice(&pax_record(
            b"GNU.sparse.offset",
            offset.to_string().as_bytes(),
        ));
        records.extend_from_slice(&pax_record(
            b"GNU.sparse.numbytes",
            length.to_string().as_bytes(),
        ));
    }
    append_pax(out, b'x', &records);
    let header = header(b"1/GNUSparseFile.1/placeholder", b'0', stored.len() as u64);
    append_raw(out, &header, stored);
}

fn append_pax_sparse_01(
    out: &mut Vec<u8>,
    name: &[u8],
    real_size: u64,
    extents: &[(u64, u64)],
    stored: &[u8],
) {
    let mut records = Vec::new();
    records.extend_from_slice(&pax_record(b"GNU.sparse.name", name));
    records.extend_from_slice(&pax_record(
        b"GNU.sparse.size",
        real_size.to_string().as_bytes(),
    ));
    records.extend_from_slice(&pax_record(
        b"GNU.sparse.numblocks",
        extents.len().to_string().as_bytes(),
    ));
    let map = extents
        .iter()
        .flat_map(|&(offset, length)| [offset.to_string(), length.to_string()])
        .collect::<Vec<_>>()
        .join(",");
    records.extend_from_slice(&pax_record(b"GNU.sparse.map", map.as_bytes()));
    append_pax(out, b'x', &records);
    let header = header(b"1/GNUSparseFile.1/placeholder", b'0', stored.len() as u64);
    append_raw(out, &header, stored);
}

fn append_pax_sparse_10(
    out: &mut Vec<u8>,
    name: &[u8],
    real_size: u64,
    extents: &[(u64, u64)],
    stored: &[u8],
) {
    let mut records = Vec::new();
    records.extend_from_slice(&pax_record(b"GNU.sparse.name", name));
    records.extend_from_slice(&pax_record(b"GNU.sparse.major", b"1"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.minor", b"0"));
    records.extend_from_slice(&pax_record(
        b"GNU.sparse.realsize",
        real_size.to_string().as_bytes(),
    ));
    append_pax(out, b'x', &records);
    let mut map = format!("{}\n", extents.len()).into_bytes();
    for &(offset, length) in extents {
        map.extend_from_slice(format!("{offset}\n{length}\n").as_bytes());
    }
    let map_padding = (BLOCK - map.len() % BLOCK) % BLOCK;
    map.extend(std::iter::repeat_n(0u8, map_padding));
    let mut payload = map;
    payload.extend_from_slice(stored);
    let header = header(b"1/GNUSparseFile.1/placeholder", b'0', payload.len() as u64);
    append_raw(out, &header, &payload);
}

fn set_checksum(header: &mut [u8; BLOCK], signed: bool) {
    let mut unsigned = 0u32;
    let mut signed_sum = 0i64;
    for (index, &byte) in header.iter().enumerate() {
        let value = if (148..156).contains(&index) {
            b' '
        } else {
            byte
        };
        unsigned += u32::from(value);
        signed_sum += i64::from(value as i8);
    }
    assert!(
        signed_sum >= 0,
        "test helper only writes positive signed sums"
    );
    let sum = if signed {
        signed_sum as u64
    } else {
        u64::from(unsigned)
    };
    let field = format!("{sum:06o}\0 ");
    assert_eq!(field.len(), 8);
    header[148..156].copy_from_slice(field.as_bytes());
}

fn finish(mut header: [u8; BLOCK], signed: bool) -> [u8; BLOCK] {
    set_checksum(&mut header, signed);
    header
}

fn header(name: &[u8], typeflag: u8, size: u64) -> [u8; BLOCK] {
    finish(base_header(name, typeflag, size), false)
}

fn append_raw(out: &mut Vec<u8>, header: &[u8; BLOCK], data: &[u8]) {
    out.extend_from_slice(header);
    out.extend_from_slice(data);
    let padding = (BLOCK - data.len() % BLOCK) % BLOCK;
    out.extend(std::iter::repeat_n(0u8, padding));
}

fn append_entry(out: &mut Vec<u8>, name: &[u8], typeflag: u8, data: &[u8]) {
    let header = header(name, typeflag, data.len() as u64);
    append_raw(out, &header, data);
}

fn append_end(out: &mut Vec<u8>) {
    out.extend(std::iter::repeat_n(0u8, BLOCK * 2));
}

fn pax_record(key: &[u8], value: &[u8]) -> Vec<u8> {
    let body_len = key.len() + value.len() + 3; // space, '=', newline
    let mut total = body_len + 1;
    loop {
        let next = body_len + total.to_string().len();
        if next == total {
            break;
        }
        total = next;
    }
    let mut record = Vec::new();
    record.extend_from_slice(total.to_string().as_bytes());
    record.push(b' ');
    record.extend_from_slice(key);
    record.push(b'=');
    record.extend_from_slice(value);
    record.push(b'\n');
    assert_eq!(record.len(), total);
    record
}

fn append_pax(out: &mut Vec<u8>, typeflag: u8, payload: &[u8]) {
    let name: &[u8] = if typeflag == b'g' {
        b"PaxHeaders/global"
    } else {
        b"PaxHeaders/entry"
    };
    let header = header(name, typeflag, payload.len() as u64);
    append_raw(out, &header, payload);
}

fn append_gnu_long(out: &mut Vec<u8>, typeflag: u8, value: &[u8], trailing_nuls: usize) {
    let mut payload = value.to_vec();
    payload.extend(std::iter::repeat_n(0u8, 1 + trailing_nuls));
    let header = header(b"././@LongLink", typeflag, payload.len() as u64);
    append_raw(out, &header, &payload);
}

fn parse(bytes: &[u8]) -> Result<TarArchive, TarError> {
    TarArchive::parse(bytes, &TarLimits::default())
}

#[test]
fn empty_archive_with_two_zero_blocks_has_no_entries() {
    let bytes = vec![0u8; 1024];
    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 0);
    assert!(archive.is_empty());
    assert_eq!(archive.entries(), &[]);
    assert_eq!(archive.entry(0), None);
    assert_eq!(archive.iter().count(), 0);
    assert_eq!((&archive).into_iter().count(), 0);

    // An empty input also has no entries. A single zero block is accepted as
    // an end marker; trailing padding after it is ignored.
    assert!(parse(&[]).unwrap().is_empty());
    assert!(parse(&[0u8; 512]).unwrap().is_empty());
    let mut padded = vec![0u8; 1024];
    padded.extend_from_slice(&[0u8; 777]);
    assert!(parse(&padded).unwrap().is_empty());
}

#[test]
fn parses_ustar_regular_files_directories_and_exact_data_ranges() {
    let mut bytes = Vec::new();
    append_entry(&mut bytes, b"hello.txt", b'0', b"hello world");
    append_entry(&mut bytes, b"legacy.txt", 0, b"legacy");
    append_entry(&mut bytes, b"dir/", b'5', b"");
    append_entry(&mut bytes, b"empty.txt", b'0', b"");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 4);
    assert_eq!(archive.iter().count(), 4);

    let expected = [
        (b"hello.txt".as_slice(), EntryKind::File, 11usize, 0usize),
        (b"legacy.txt".as_slice(), EntryKind::File, 6, 1024),
        (b"dir/".as_slice(), EntryKind::Directory, 0, 2048),
        (b"empty.txt".as_slice(), EntryKind::File, 0, 2560),
    ];
    for (index, (name, kind, size, header_offset)) in expected.into_iter().enumerate() {
        let entry = archive.entry(index).unwrap();
        assert_eq!(entry.raw_name, name);
        assert_eq!(entry.kind, kind, "entry {index}");
        assert_eq!(entry.size, size as u64);
        assert_eq!(entry.header_offset, header_offset);
        assert_eq!(
            entry.data_range,
            header_offset + BLOCK..header_offset + BLOCK + size
        );
        assert_eq!(entry.data(&bytes).unwrap().len(), size);
        assert_eq!(entry.mode, 0o644);
        assert_eq!(entry.uid, 1000);
        assert_eq!(entry.gid, 1001);
        assert_eq!(entry.mtime, 0o1234567);
        assert!(entry.link_name.is_empty());
        assert_eq!(
            &bytes[entry.data_range.clone()],
            entry.data(&bytes).unwrap()
        );
    }
    assert_eq!(
        archive.entry(0).unwrap().data(&bytes).unwrap(),
        b"hello world"
    );
    assert_eq!(archive.entry(1).unwrap().data(&bytes).unwrap(), b"legacy");
    assert_eq!(archive.entry(2).unwrap().data(&bytes).unwrap(), b"");
    assert_eq!(archive.entry(3).unwrap().data(&bytes).unwrap(), b"");
    assert!(archive.entry(4).is_none());

    // `data` borrows only the exact range and refuses an archive that is too short.
    assert_eq!(archive.entry(0).unwrap().data(&bytes[..100]), None);
}

#[test]
fn applies_ustar_prefix_only_for_posix_magic() {
    let mut bytes = Vec::new();

    let mut prefixed = base_header(b"file.txt", b'0', 1);
    put(&mut prefixed[345..500], b"dir/sub");
    append_raw(&mut bytes, &finish(prefixed, false), b"a");

    let mut gnu = base_header(b"gnu.txt", b'0', 1);
    gnu[257..263].copy_from_slice(b"ustar ");
    gnu[263..265].copy_from_slice(b" \0");
    put(&mut gnu[345..500], b"not/a/prefix");
    append_raw(&mut bytes, &finish(gnu, false), b"b");

    let mut v7 = base_header(b"v7.txt", b'0', 1);
    v7[257..263].fill(0);
    v7[263..265].fill(0);
    put(&mut v7[345..500], b"also/not/a/prefix");
    append_raw(&mut bytes, &finish(v7, false), b"c");

    let mut long_prefix = base_header(b"leaf", b'0', 0);
    let prefix = vec![b'p'; 120];
    put(&mut long_prefix[345..500], &prefix);
    append_raw(&mut bytes, &finish(long_prefix, false), b"");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 4);
    assert_eq!(archive.entry(0).unwrap().raw_name, b"dir/sub/file.txt");
    assert_eq!(archive.entry(1).unwrap().raw_name, b"gnu.txt");
    assert_eq!(archive.entry(2).unwrap().raw_name, b"v7.txt");
    let expected_long = [prefix.as_slice(), b"/leaf"].concat();
    assert_eq!(archive.entry(3).unwrap().raw_name, expected_long);
    assert_eq!(archive.entry(0).unwrap().data(&bytes).unwrap(), b"a");
    assert_eq!(archive.entry(1).unwrap().data(&bytes).unwrap(), b"b");
    assert_eq!(archive.entry(2).unwrap().data(&bytes).unwrap(), b"c");
}

#[test]
fn accepts_unsigned_and_legacy_signed_checksums() {
    let raw_name = b"\x80\xFFhigh-bits.txt";
    let unsigned_header = finish(base_header(raw_name, b'0', 0), false);
    let signed_header = finish(base_header(raw_name, b'0', 0), true);
    assert_ne!(
        &unsigned_header[148..156],
        &signed_header[148..156],
        "the signed checksum must differ for high-bit bytes"
    );

    for (label, header_bytes) in [("unsigned", unsigned_header), ("signed", signed_header)] {
        let mut bytes = Vec::new();
        append_raw(&mut bytes, &header_bytes, b"");
        append_end(&mut bytes);
        let archive = parse(&bytes).unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(archive.len(), 1, "{label}");
        assert_eq!(archive.entry(0).unwrap().raw_name, raw_name, "{label}");
        assert_eq!(archive.entry(0).unwrap().kind, EntryKind::File);
    }

    // A high-bit byte changed after checksum calculation must fail.
    let mut corrupted = signed_header;
    corrupted[0] ^= 0x01;
    assert!(matches!(
        parse(&corrupted),
        Err(TarError::InvalidChecksum { offset: 0, .. })
    ));
}

#[test]
fn rejects_bad_stored_and_computed_checksums() {
    let mut bytes = Vec::new();
    append_entry(&mut bytes, b"hello.txt", b'0', b"hello");
    append_end(&mut bytes);

    let mut changed_payload = bytes.clone();
    changed_payload[0] = b'j'; // changes the name, not the stored checksum
    let error = parse(&changed_payload).unwrap_err();
    match error {
        TarError::InvalidChecksum {
            offset,
            stored,
            unsigned,
            signed,
        } => {
            assert_eq!(offset, 0);
            assert_ne_checksum(stored, u64::from(unsigned), signed);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let mut changed_stored = bytes.clone();
    let original_digit = changed_stored[148];
    changed_stored[148] = if original_digit == b'7' { b'6' } else { b'7' };
    assert!(matches!(
        parse(&changed_stored),
        Err(TarError::InvalidChecksum { offset: 0, .. })
    ));

    // All-ASCII header with a checksum that is simply wrong.
    let mut wrong = base_header(b"wrong", b'0', 0);
    wrong[148..156].copy_from_slice(b"000000\0 ");
    assert!(matches!(
        parse(&wrong),
        Err(TarError::InvalidChecksum { offset: 0, .. })
    ));
}

fn assert_ne_checksum(stored: u64, unsigned: u64, signed: i64) {
    assert!(
        stored != unsigned && stored != signed as u64,
        "stored checksum unexpectedly matched a computed value"
    );
}

#[test]
fn rejects_invalid_octal_numeric_fields() {
    let cases: [(&str, usize, &[u8]); 5] = [
        ("size", 124, b"8"),
        ("mode", 100, b"9"),
        ("uid", 108, b"x"),
        ("gid", 116, b"8"),
        ("mtime", 136, b"!"),
    ];
    for (field, offset, bad) in cases {
        let mut header = base_header(b"bad.txt", b'0', 0);
        header[offset] = bad[0];
        set_checksum(&mut header, false);
        let error = parse(&header).unwrap_err();
        assert!(
            matches!(error, TarError::InvalidOctal { offset: actual, field: actual_field } if actual == offset && actual_field == field),
            "{field}: {error:?}"
        );
    }

    // Embedded NUL between octal digits is not accepted as a terminator.
    let mut embedded = base_header(b"bad.txt", b'0', 0);
    embedded[124] = b'1';
    embedded[125] = 0;
    embedded[126] = b'2';
    set_checksum(&mut embedded, false);
    assert!(matches!(
        parse(&embedded),
        Err(TarError::InvalidOctal { field: "size", .. })
    ));

    // The checksum field itself must be octal.
    let mut bad_checksum = base_header(b"bad.txt", b'0', 0);
    bad_checksum[148] = b'8';
    assert!(matches!(
        parse(&bad_checksum),
        Err(TarError::InvalidOctal {
            offset: 148,
            field: "checksum"
        })
    ));

    // Leading spaces, trailing spaces/NULs, and all-blank fields are valid zero.
    let mut spaced = base_header(b"spaced.txt", b'0', 0);
    spaced[124..136].copy_from_slice(b"   00000001\0");
    set_checksum(&mut spaced, false);
    let mut bytes = Vec::new();
    append_raw(&mut bytes, &spaced, b"x");
    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.entry(0).unwrap().size, 1);
    assert_eq!(archive.entry(0).unwrap().data(&bytes).unwrap(), b"x");

    let mut blank_mode = base_header(b"blank.txt", b'0', 0);
    blank_mode[100..108].fill(0);
    let archive = parse(&finish(blank_mode, false)).unwrap();
    assert_eq!(archive.entry(0).unwrap().mode, 0);
}

#[test]
fn rejects_truncated_headers_and_data_but_accepts_complete_block_boundaries() {
    assert!(matches!(
        parse(&vec![0xABu8; 511]),
        Err(TarError::TruncatedHeader {
            offset: 0,
            available: 511
        })
    ));
    assert!(matches!(
        parse(&vec![0u8; 511]),
        Err(TarError::TruncatedHeader {
            offset: 0,
            available: 511
        })
    ));

    let mut partial_after_entry = Vec::new();
    append_entry(&mut partial_after_entry, b"ok.txt", b'0', b"ok");
    let offset = partial_after_entry.len();
    partial_after_entry.extend(std::iter::repeat_n(0x55u8, 100));
    assert!(matches!(
        parse(&partial_after_entry),
        Err(TarError::TruncatedHeader {
            offset: actual,
            available: 100
        }) if actual == offset
    ));

    // Data shorter than declared.
    let mut short_data = header(b"short.bin", b'0', 1000).to_vec();
    short_data.extend(std::iter::repeat_n(b'x', 100));
    assert!(matches!(
        parse(&short_data),
        Err(TarError::TruncatedData {
            offset: 512,
            declared: 1000,
            available: 100
        })
    ));

    // Data complete but its final 512-byte block padding is missing.
    let mut short_padding = header(b"short.bin", b'0', 1000).to_vec();
    short_padding.extend(std::iter::repeat_n(b'x', 1000));
    assert!(matches!(
        parse(&short_padding),
        Err(TarError::TruncatedData {
            offset: 512,
            declared: 1024,
            available: 1000
        })
    ));

    let mut short_small = header(b"three.bin", b'0', 3).to_vec();
    short_small.extend_from_slice(b"abc");
    assert!(matches!(
        parse(&short_small),
        Err(TarError::TruncatedData {
            offset: 512,
            declared: 512,
            available: 3
        })
    ));

    // A complete entry without end markers ends at a block boundary and is
    // accepted; complete data padding followed by no zero block is not an
    // incomplete header.
    let mut complete = Vec::new();
    append_entry(&mut complete, b"complete.bin", b'0', b"abc");
    let archive = parse(&complete).unwrap();
    assert_eq!(archive.len(), 1);
    assert_eq!(archive.entry(0).unwrap().data(&complete).unwrap(), b"abc");

    // Metadata payloads obey the same truncation rules.
    let mut truncated_longname = header(b"././@LongLink", b'L', 20).to_vec();
    truncated_longname.extend_from_slice(b"short");
    assert!(matches!(
        parse(&truncated_longname),
        Err(TarError::TruncatedData {
            offset: 512,
            declared: 20,
            available: 5
        })
    ));

    let mut truncated_pax_padding = header(b"PaxHeaders/x", b'x', 10).to_vec();
    truncated_pax_padding.extend_from_slice(b"0123456789");
    assert!(matches!(
        parse(&truncated_pax_padding),
        Err(TarError::TruncatedData {
            offset: 512,
            declared: 512,
            available: 10
        })
    ));
}

#[test]
fn parses_gnu_longname_and_longlink_and_clears_them_after_one_entry() {
    let long_name = [b"deeply/nested/".as_slice(), &[b'n'; 140], b".txt"].concat();
    let long_target = [b"targets/".as_slice(), &[b't'; 150], b"/final"].concat();

    let mut bytes = Vec::new();
    append_gnu_long(&mut bytes, b'L', &long_name, 0);
    append_entry(&mut bytes, b"truncated-base-name", b'0', b"payload");
    append_entry(&mut bytes, b"normal.txt", b'0', b"normal");

    append_gnu_long(&mut bytes, b'K', &long_target, 2);
    let mut symlink = base_header(b"link", b'2', 0);
    put(&mut symlink[157..257], b"old/target");
    append_raw(&mut bytes, &finish(symlink, false), b"");
    let mut second_link = base_header(b"link2", b'2', 0);
    put(&mut second_link[157..257], b"short/target");
    append_raw(&mut bytes, &finish(second_link, false), b"");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 4);

    let first = archive.entry(0).unwrap();
    assert_eq!(first.raw_name, long_name);
    assert_eq!(first.kind, EntryKind::File);
    assert_eq!(first.data(&bytes).unwrap(), b"payload");

    let second = archive.entry(1).unwrap();
    assert_eq!(second.raw_name, b"normal.txt");
    assert_eq!(second.data(&bytes).unwrap(), b"normal");

    let third = archive.entry(2).unwrap();
    assert_eq!(third.raw_name, b"link");
    assert_eq!(third.link_name, long_target);
    assert_eq!(third.kind, EntryKind::Symlink);
    assert!(third.data(&bytes).unwrap().is_empty());

    let fourth = archive.entry(3).unwrap();
    assert_eq!(fourth.link_name, b"short/target");
    assert_eq!(fourth.kind, EntryKind::Symlink);

    // The GNU metadata headers are not exposed as entries.
    assert!(archive
        .iter()
        .all(|entry| entry.raw_name != b"././@LongLink"));
}

#[test]
fn pax_path_size_linkpath_are_applied_and_headers_are_skipped() {
    let path = "/pax path with spaces/日本語.txt".as_bytes();
    let link = b"pax/link/target/that/is/long";
    let mut records = Vec::new();
    records.extend_from_slice(&pax_record(b"path", path));
    records.extend_from_slice(&pax_record(b"size", b"11"));
    records.extend_from_slice(&pax_record(b"linkpath", link));
    records.extend_from_slice(&pax_record(b"SCHILY.xattr.user.unknown", b"ignored"));
    records.extend_from_slice(&pax_record(b"comment", b"value with = and \n newline"));

    let mut bytes = Vec::new();
    append_pax(&mut bytes, b'x', &records);
    // Header size 0 is intentionally a placeholder; pax size (11) must drive
    // both the reported size and where the next header begins.
    let mut entry_header = base_header(b"fallback-name", b'0', 0);
    put(&mut entry_header[157..257], b"base-link");
    append_raw(&mut bytes, &finish(entry_header, false), b"hello world");
    append_entry(&mut bytes, b"after.txt", b'0', b"after");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 2, "pax header must not become an entry");
    let entry = archive.entry(0).unwrap();
    assert_eq!(entry.raw_name, path);
    assert_eq!(entry.link_name, link);
    assert_eq!(entry.kind, EntryKind::File);
    assert_eq!(entry.size, 11);
    assert_eq!(entry.header_offset, 2 * BLOCK);
    assert_eq!(entry.data_range, 3 * BLOCK..3 * BLOCK + 11);
    assert_eq!(entry.data(&bytes).unwrap(), b"hello world");
    assert_eq!(archive.entry(1).unwrap().raw_name, b"after.txt");
    assert_eq!(archive.entry(1).unwrap().data(&bytes).unwrap(), b"after");

    // Multiple per-entry pax headers merge; later records win. The overrides
    // are consumed by exactly one entry.
    let mut merged = Vec::new();
    append_pax(&mut merged, b'x', &pax_record(b"path", b"first-name"));
    append_pax(&mut merged, b'x', &pax_record(b"size", b"3"));
    append_raw(
        &mut merged,
        &finish(base_header(b"ignored", b'0', 0), false),
        b"abc",
    );
    append_pax(&mut merged, b'x', &pax_record(b"path", b"second-name"));
    append_entry(&mut merged, b"ignored-again", b'0', b"");
    append_end(&mut merged);
    let archive = parse(&merged).unwrap();
    assert_eq!(archive.len(), 2);
    assert_eq!(archive.entry(0).unwrap().raw_name, b"first-name");
    assert_eq!(archive.entry(0).unwrap().size, 3);
    assert_eq!(archive.entry(0).unwrap().data(&merged).unwrap(), b"abc");
    assert_eq!(archive.entry(1).unwrap().raw_name, b"second-name");
    assert_eq!(archive.entry(1).unwrap().size, 0);
}

#[test]
fn global_pax_applies_to_following_entries_and_per_entry_pax_overrides_it() {
    let mut global = Vec::new();
    global.extend_from_slice(&pax_record(b"path", b"global/name.txt"));
    global.extend_from_slice(&pax_record(b"linkpath", b"global/link-target"));

    let mut bytes = Vec::new();
    append_pax(&mut bytes, b'g', &global);

    // Entry 1 uses global path; its header name is ignored.
    append_entry(&mut bytes, b"ignored-one", b'0', b"one");
    // Per-entry pax overrides path for entry 2 only.
    append_pax(&mut bytes, b'x', &pax_record(b"path", b"local/name.txt"));
    append_entry(&mut bytes, b"ignored-two", b'0', b"two");
    // Entry 3 falls back to the global path again.
    append_entry(&mut bytes, b"ignored-three", b'0', b"three");

    // Clear only the global path so the symlinks below keep their own names.
    append_pax(&mut bytes, b'g', &pax_record(b"path", b""));

    // Symlinks receive the global linkpath unless a per-entry linkpath wins.
    let mut symlink = base_header(b"link-a", b'2', 0);
    put(&mut symlink[157..257], b"header-target");
    append_raw(&mut bytes, &finish(symlink, false), b"");
    append_pax(&mut bytes, b'x', &pax_record(b"linkpath", b"local/target"));
    let mut symlink_b = base_header(b"link-b", b'2', 0);
    put(&mut symlink_b[157..257], b"header-target");
    append_raw(&mut bytes, &finish(symlink_b, false), b"");

    // A later global header updates the global path and adds a global size.
    let mut update = Vec::new();
    update.extend_from_slice(&pax_record(b"path", b"updated/name.txt"));
    update.extend_from_slice(&pax_record(b"size", b"4"));
    append_pax(&mut bytes, b'g', &update);
    append_raw(
        &mut bytes,
        &finish(base_header(b"ignored-four", b'0', 0), false),
        b"abcd",
    );
    // A per-entry size overrides the global size for one entry.
    append_pax(&mut bytes, b'x', &pax_record(b"size", b"2"));
    append_raw(
        &mut bytes,
        &finish(base_header(b"ignored-five", b'0', 0), false),
        b"ef",
    );
    // Clearing global path and size with empty values restores header fields.
    let mut clear = Vec::new();
    clear.extend_from_slice(&pax_record(b"path", b""));
    clear.extend_from_slice(&pax_record(b"size", b""));
    clear.extend_from_slice(&pax_record(b"linkpath", b""));
    append_pax(&mut bytes, b'g', &clear);
    append_entry(&mut bytes, b"plain.txt", b'0', b"plain");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 8);
    let names: Vec<&[u8]> = archive
        .iter()
        .map(|entry| entry.raw_name.as_slice())
        .collect();
    assert_eq!(
        names,
        [
            b"global/name.txt".as_slice(),
            b"local/name.txt",
            b"global/name.txt",
            b"link-a",
            b"link-b",
            b"updated/name.txt",
            b"updated/name.txt",
            b"plain.txt",
        ]
    );
    assert_eq!(archive.entry(0).unwrap().data(&bytes).unwrap(), b"one");
    assert_eq!(archive.entry(1).unwrap().data(&bytes).unwrap(), b"two");
    assert_eq!(archive.entry(2).unwrap().data(&bytes).unwrap(), b"three");
    assert_eq!(archive.entry(3).unwrap().link_name, b"global/link-target");
    assert_eq!(archive.entry(4).unwrap().link_name, b"local/target");
    assert_eq!(archive.entry(5).unwrap().size, 4);
    assert_eq!(archive.entry(5).unwrap().data(&bytes).unwrap(), b"abcd");
    assert_eq!(archive.entry(6).unwrap().size, 2);
    assert_eq!(archive.entry(6).unwrap().data(&bytes).unwrap(), b"ef");
    assert_eq!(archive.entry(7).unwrap().size, 5);
    assert_eq!(archive.entry(7).unwrap().data(&bytes).unwrap(), b"plain");
    assert!(archive.entry(7).unwrap().link_name.is_empty());
}

#[test]
fn precedence_is_per_entry_pax_then_gnu_long_then_global_pax_then_header() {
    let mut global = Vec::new();
    global.extend_from_slice(&pax_record(b"path", b"global-name"));
    global.extend_from_slice(&pax_record(b"linkpath", b"global-target"));

    let mut bytes = Vec::new();
    append_pax(&mut bytes, b'g', &global);

    // GNU long name beats the global pax path.
    append_gnu_long(&mut bytes, b'L', b"gnu-name", 0);
    append_entry(&mut bytes, b"base-name", b'0', b"gnu");
    // Per-entry pax path beats the GNU long name.
    append_gnu_long(&mut bytes, b'L', b"gnu-name-2", 0);
    append_pax(&mut bytes, b'x', &pax_record(b"path", b"pax-name"));
    append_entry(&mut bytes, b"base-name-2", b'0', b"pax");

    // Same precedence for link targets on symlinks.
    append_gnu_long(&mut bytes, b'K', b"gnu-target", 0);
    let mut link_a = base_header(b"link-a", b'2', 0);
    put(&mut link_a[157..257], b"header-target");
    append_raw(&mut bytes, &finish(link_a, false), b"");
    append_gnu_long(&mut bytes, b'K', b"gnu-target-2", 0);
    append_pax(&mut bytes, b'x', &pax_record(b"linkpath", b"pax-target"));
    let mut link_b = base_header(b"link-b", b'2', 0);
    put(&mut link_b[157..257], b"header-target");
    append_raw(&mut bytes, &finish(link_b, false), b"");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 4);
    assert_eq!(archive.entry(0).unwrap().raw_name, b"gnu-name");
    assert_eq!(archive.entry(1).unwrap().raw_name, b"pax-name");
    assert_eq!(archive.entry(2).unwrap().link_name, b"gnu-target");
    assert_eq!(archive.entry(3).unwrap().link_name, b"pax-target");
}

#[test]
fn rejects_malformed_pax_records() {
    let valid = pax_record(b"path", b"good.txt");
    assert!(parse(&{
        let mut bytes = Vec::new();
        append_pax(&mut bytes, b'x', &valid);
        append_entry(&mut bytes, b"ignored", b'0', b"");
        append_end(&mut bytes);
        bytes
    })
    .is_ok());

    let malformed: &[(&str, &[u8])] = &[
        ("non-digit length", b"x path=a\n"),
        ("missing space", b"9path=abc\n"),
        ("empty length", b" path=abc\n"),
        ("length past data", b"99 path=x\n"),
        ("zero length", b"0 x\n"),
        ("too short", b"2 \n"),
        ("missing newline", b"9 path=xy"),
        ("missing equals", b"7 path\n"),
        ("empty keyword", b"8 =abcd\n"),
        ("invalid size", b"12 size=abc\n"),
        ("empty per-entry size", b"8 size=\n"),
        ("trailing junk", b"12 path=abc\njunk"),
        (
            "length overflow",
            b"999999999999999999999999999999999999 path=x\n",
        ),
    ];
    for (label, payload) in malformed {
        let mut bytes = Vec::new();
        append_pax(&mut bytes, b'x', payload);
        append_entry(&mut bytes, b"ignored", b'0', b"");
        append_end(&mut bytes);
        let error = parse(&bytes).unwrap_err();
        assert!(
            matches!(error, TarError::InvalidPax { .. }),
            "{label}: {error:?}"
        );
    }

    // The exact framing of a value containing '=' and a newline is valid; the
    // newline is part of the value, not a record terminator.
    let mut complex = Vec::new();
    complex.extend_from_slice(&pax_record(b"path", b"a=b\nc"));
    complex.extend_from_slice(&pax_record(b"unknown-key", b""));
    let mut bytes = Vec::new();
    append_pax(&mut bytes, b'x', &complex);
    append_entry(&mut bytes, b"ignored", b'0', b"");
    append_end(&mut bytes);
    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.entry(0).unwrap().raw_name, b"a=b\nc");
}

#[test]
fn classifies_regular_directories_symlinks_hardlinks_and_special_nodes() {
    let mut bytes = Vec::new();
    append_entry(&mut bytes, b"regular.txt", b'0', b"regular");

    let mut contiguous = header(b"contiguous.txt", b'7', 3);
    contiguous[156] = b'7';
    append_raw(&mut bytes, &contiguous, b"xyz");

    append_entry(&mut bytes, b"slash-directory/", b'0', b"");
    append_entry(&mut bytes, b"type-five-dir", b'5', b"");

    let mut symlink = base_header(b"link", b'2', 0);
    put(&mut symlink[157..257], b"target/file");
    append_raw(&mut bytes, &finish(symlink, false), b"");

    let mut hardlink = base_header(b"hard", b'1', 0);
    put(&mut hardlink[157..257], b"original/file");
    append_raw(&mut bytes, &finish(hardlink, false), b"");

    append_entry(&mut bytes, b"fifo", b'6', b"");
    append_entry(&mut bytes, b"char-device", b'3', b"");
    append_entry(&mut bytes, b"block-device", b'4', b"");
    append_entry(&mut bytes, b"weird-unknown", b'Z', b"abc");
    let mut sparse = header(b"sparse", b'S', 0);
    sparse[156] = b'S';
    append_raw(&mut bytes, &sparse, b"");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 11);
    let expected = [
        (b"regular.txt".as_slice(), EntryKind::File, b'0'),
        (b"contiguous.txt".as_slice(), EntryKind::File, b'7'),
        (b"slash-directory/".as_slice(), EntryKind::Directory, b'0'),
        (b"type-five-dir".as_slice(), EntryKind::Directory, b'5'),
        (b"link".as_slice(), EntryKind::Symlink, b'2'),
        (b"hard".as_slice(), EntryKind::Special, b'1'),
        (b"fifo".as_slice(), EntryKind::Special, b'6'),
        (b"char-device".as_slice(), EntryKind::Special, b'3'),
        (b"block-device".as_slice(), EntryKind::Special, b'4'),
        (b"weird-unknown".as_slice(), EntryKind::Special, b'Z'),
        (b"sparse".as_slice(), EntryKind::File, b'S'),
    ];
    for (index, (name, kind, typeflag)) in expected.into_iter().enumerate() {
        let entry = archive.entry(index).unwrap();
        assert_eq!(entry.raw_name, name, "entry {index}");
        assert_eq!(entry.kind, kind, "entry {index}");
        assert_eq!(entry.typeflag, typeflag, "entry {index}");
    }
    assert_eq!(archive.entry(0).unwrap().data(&bytes).unwrap(), b"regular");
    assert_eq!(archive.entry(1).unwrap().data(&bytes).unwrap(), b"xyz");
    assert_eq!(archive.entry(4).unwrap().link_name, b"target/file");
    assert_eq!(archive.entry(5).unwrap().link_name, b"original/file");
    assert_eq!(archive.entry(9).unwrap().size, 3);
    assert_eq!(archive.entry(9).unwrap().data(&bytes).unwrap(), b"abc");
}

#[test]
fn keeps_raw_unsafe_and_non_utf8_names_for_the_extraction_policy() {
    let names: &[&[u8]] = &[
        b"../escape.txt",
        b"/absolute/path",
        b"dir/../../up",
        b"C:\\windows\\evil",
        b"leading space ",
        b"raw-\xFF-\x80-name",
    ];
    let mut bytes = Vec::new();
    for name in names {
        append_entry(&mut bytes, name, b'0', b"data");
    }
    let mut pax_path = Vec::new();
    pax_path.extend_from_slice(&pax_record(b"path", b"/pax/../\xFF"));
    append_pax(&mut bytes, b'x', &pax_path);
    append_entry(&mut bytes, b"ignored", b'0', b"pax");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), names.len() + 1);
    for (index, name) in names.iter().enumerate() {
        let entry = archive.entry(index).unwrap();
        assert_eq!(entry.raw_name, *name, "entry {index}");
        assert_eq!(entry.kind, EntryKind::File);
        assert_eq!(entry.data(&bytes).unwrap(), b"data");
    }
    assert_eq!(
        archive.entry(names.len()).unwrap().raw_name,
        b"/pax/../\xFF"
    );
    assert_eq!(
        archive.entry(names.len()).unwrap().data(&bytes).unwrap(),
        b"pax"
    );
}

#[test]
fn enforces_max_entries_without_counting_metadata_headers() {
    let mut bytes = Vec::new();
    append_entry(&mut bytes, b"one.txt", b'0', b"1");
    append_entry(&mut bytes, b"two.txt", b'0', b"2");
    append_end(&mut bytes);

    let limits = TarLimits {
        max_entries: 1,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&bytes, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::Entries,
            limit: 1
        }
    );
    let limits = TarLimits {
        max_entries: 2,
        ..TarLimits::default()
    };
    assert_eq!(TarArchive::parse(&bytes, &limits).unwrap().len(), 2);
    let limits = TarLimits {
        max_entries: 0,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&bytes, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::Entries,
            limit: 0
        }
    );
    assert!(TarArchive::parse(&[0u8; 1024], &limits).unwrap().is_empty());

    // Two pax headers plus one entry fit a one-entry limit.
    let mut with_metadata = Vec::new();
    append_pax(
        &mut with_metadata,
        b'x',
        &pax_record(b"path", b"first-pax-name.txt"),
    );
    append_pax(&mut with_metadata, b'x', &pax_record(b"size", b"3"));
    append_raw(
        &mut with_metadata,
        &finish(base_header(b"ignored", b'0', 0), false),
        b"abc",
    );
    append_end(&mut with_metadata);
    let limits = TarLimits {
        max_entries: 1,
        ..TarLimits::default()
    };
    let archive = TarArchive::parse(&with_metadata, &limits).unwrap();
    assert_eq!(archive.len(), 1);
    assert_eq!(archive.entry(0).unwrap().raw_name, b"first-pax-name.txt");
}

#[test]
fn enforces_max_metadata_bytes_for_pax_and_gnu_headers_before_truncation() {
    let path_value = vec![b'p'; 80];
    let pax = pax_record(b"path", &path_value);
    let pax_len = pax.len() as u64;
    let mut bytes = Vec::new();
    append_pax(&mut bytes, b'x', &pax);
    append_entry(&mut bytes, b"ignored", b'0', b"");
    append_end(&mut bytes);

    let limits = TarLimits {
        max_metadata_bytes: pax_len - 1,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&bytes, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::MetadataBytes,
            limit: pax_len - 1
        }
    );
    let limits = TarLimits {
        max_metadata_bytes: pax_len,
        ..TarLimits::default()
    };
    assert_eq!(TarArchive::parse(&bytes, &limits).unwrap().len(), 1);

    // GNU long name/long link payloads count as metadata as well.
    let long_name = vec![b'n'; 120];
    let gnu_payload_len = long_name.len() as u64 + 1;
    let mut gnu = Vec::new();
    append_gnu_long(&mut gnu, b'L', &long_name, 0);
    append_entry(&mut gnu, b"ignored", b'0', b"");
    append_end(&mut gnu);
    let limits = TarLimits {
        max_metadata_bytes: gnu_payload_len - 1,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&gnu, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::MetadataBytes,
            limit: gnu_payload_len - 1
        }
    );

    // Limits are cumulative across metadata headers and checked against the
    // declared size before the payload is examined or allocated.
    let mut cumulative = Vec::new();
    append_gnu_long(&mut cumulative, b'L', &long_name, 0);
    append_pax(&mut cumulative, b'x', &pax);
    append_entry(&mut cumulative, b"ignored", b'0', b"");
    append_end(&mut cumulative);
    let total_metadata = gnu_payload_len + pax_len;
    let limits = TarLimits {
        max_metadata_bytes: total_metadata - 1,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&cumulative, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::MetadataBytes,
            limit: total_metadata - 1
        }
    );
    let limits = TarLimits {
        max_metadata_bytes: total_metadata,
        ..TarLimits::default()
    };
    assert_eq!(TarArchive::parse(&cumulative, &limits).unwrap().len(), 1);

    let declared_only = header(b"PaxHeaders/huge", b'x', 1000);
    let limits = TarLimits {
        max_metadata_bytes: 100,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&declared_only, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::MetadataBytes,
            limit: 100
        }
    );
}

#[test]
fn enforces_max_total_data_bytes_for_declared_entry_sizes() {
    let mut bytes = Vec::new();
    append_entry(&mut bytes, b"four.bin", b'0', b"1234");
    append_entry(&mut bytes, b"six.bin", b'0', b"123456");
    append_end(&mut bytes);

    let limits = TarLimits {
        max_total_data_bytes: 9,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&bytes, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::TotalDataBytes,
            limit: 9
        }
    );
    let limits = TarLimits {
        max_total_data_bytes: 10,
        ..TarLimits::default()
    };
    assert_eq!(TarArchive::parse(&bytes, &limits).unwrap().len(), 2);
    let limits = TarLimits {
        max_total_data_bytes: 0,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&bytes, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::TotalDataBytes,
            limit: 0
        }
    );

    // Zero-size entries fit a zero data budget.
    let mut empty_entries = Vec::new();
    append_entry(&mut empty_entries, b"zero-a", b'0', b"");
    append_entry(&mut empty_entries, b"zero-b", b'5', b"");
    append_end(&mut empty_entries);
    assert_eq!(TarArchive::parse(&empty_entries, &limits).unwrap().len(), 2);

    // Declared size is rejected before truncation is reported.
    let declared = header(b"huge.bin", b'0', 1000);
    let limits = TarLimits {
        max_total_data_bytes: 999,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&declared, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::TotalDataBytes,
            limit: 999
        }
    );

    // Metadata payload bytes are not entry data bytes.
    let mut with_pax = Vec::new();
    let pax = pax_record(b"path", b"pax-name.txt");
    append_pax(&mut with_pax, b'x', &pax);
    append_entry(&mut with_pax, b"ignored", b'0', b"abc");
    append_end(&mut with_pax);
    let limits = TarLimits {
        max_total_data_bytes: 3,
        ..TarLimits::default()
    };
    assert_eq!(TarArchive::parse(&with_pax, &limits).unwrap().len(), 1);
    let limits = TarLimits {
        max_total_data_bytes: 2,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&with_pax, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::TotalDataBytes,
            limit: 2
        }
    );

    // A pax size that overflows the cumulative checked addition is rejected
    // even when the configured limit is u64::MAX.
    let mut overflowing = Vec::new();
    append_entry(&mut overflowing, b"first.bin", b'0', b"a");
    append_pax(
        &mut overflowing,
        b'x',
        &pax_record(b"size", b"18446744073709551615"),
    );
    append_raw(
        &mut overflowing,
        &finish(base_header(b"overflow.bin", b'0', 0), false),
        b"",
    );
    append_end(&mut overflowing);
    let limits = TarLimits {
        max_total_data_bytes: u64::MAX,
        ..TarLimits::default()
    };
    assert_eq!(
        TarArchive::parse(&overflowing, &limits).unwrap_err(),
        TarError::LimitExceeded {
            resource: TarResource::TotalDataBytes,
            limit: u64::MAX
        }
    );
}

#[test]
fn parses_gnu_base256_size_and_rejects_negative_values() {
    let mut h = base_header(b"big.txt", b'0', 0);
    h[124..136].copy_from_slice(&[0u8; 12]);
    h[124] = 0x80;
    h[135] = 5;
    set_checksum(&mut h, false);
    let mut bytes = Vec::new();
    append_raw(&mut bytes, &h, b"hello");
    append_end(&mut bytes);
    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.entries()[0].size, 5);
    assert_eq!(archive.entries()[0].data_range.len(), 5);

    let mut negative = base_header(b"bad.txt", b'0', 0);
    negative[124..136].copy_from_slice(&[0u8; 12]);
    negative[124] = 0xC0;
    negative[135] = 1;
    set_checksum(&mut negative, false);
    let mut bytes = Vec::new();
    append_raw(&mut bytes, &negative, b"");
    append_end(&mut bytes);
    assert!(parse(&bytes).is_err());
}

#[test]
fn old_gnu_sparse_extents_in_header_and_extension_blocks_expand_with_zero_holes() {
    let extents = [(0u64, 3u64), (100, 2), (4096, 4), (8192, 1), (9000, 2)];
    let chunks: [&[u8]; 5] = [b"abc", b"de", b"WXYZ", b"!", b"??"];
    let stored = chunks.concat();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&gnu_sparse_header(
        b"old-sparse.bin",
        12,
        &extents[..4],
        10_000,
        true,
    ));
    bytes.extend_from_slice(&gnu_sparse_extension(&extents[4..], false));
    append_sparse_data(&mut bytes, &stored);
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 1);
    let entry = archive.entry(0).unwrap();
    assert_eq!(entry.raw_name, b"old-sparse.bin");
    assert_eq!(entry.kind, EntryKind::File);
    assert_eq!(entry.typeflag, b'S');
    assert_eq!(entry.size, 10_000);
    assert!(entry.is_sparse());
    assert_eq!(entry.stored_size(), 12);
    assert_eq!(entry.data_range.len(), 12);
    assert_eq!(entry.data(&bytes).unwrap(), stored.as_slice());
    let sparse = entry.sparse.as_ref().unwrap();
    assert_eq!(
        sparse.extents,
        extents
            .iter()
            .map(|&(offset, length)| arcty_formats::tar::TarSparseExtent { offset, length })
            .collect::<Vec<_>>()
    );
    assert_eq!(
        entry.expand_sparse(entry.data(&bytes).unwrap()).unwrap(),
        expected_sparse(10_000, &extents_as_pairs(), &chunks)
    );
    // Expansion is bounded by the exact condensed data length.
    assert!(matches!(
        entry.expand_sparse(&stored[..11]),
        Err(TarError::InvalidSparse { .. })
    ));
    assert!(matches!(
        entry.expand_sparse(&[stored.as_slice(), b"x"].concat()),
        Err(TarError::InvalidSparse { .. })
    ));
}

fn extents_as_pairs() -> Vec<(u64, u64)> {
    vec![(0, 3), (100, 2), (4096, 4), (8192, 1), (9000, 2)]
}

#[test]
fn old_gnu_sparse_multiple_extension_blocks_and_empty_sparse_file() {
    let mut extents = Vec::new();
    for index in 0..30u64 {
        extents.push((index * 1000, 1));
    }
    let chunks: [&[u8]; 30] = [b"x".as_slice(); 30];
    let stored = chunks.concat();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&gnu_sparse_header(
        b"many.bin",
        30,
        &extents[..4],
        30_000,
        true,
    ));
    bytes.extend_from_slice(&gnu_sparse_extension(&extents[4..25], true));
    bytes.extend_from_slice(&gnu_sparse_extension(&extents[25..], false));
    append_sparse_data(&mut bytes, &stored);
    // An empty old GNU sparse file with no extents is a valid regular file.
    bytes.extend_from_slice(&gnu_sparse_header(b"empty-sparse.bin", 0, &[], 0, false));
    append_sparse_data(&mut bytes, b"");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 2);
    let entry = archive.entry(0).unwrap();
    assert_eq!(entry.sparse.as_ref().unwrap().extents.len(), 30);
    assert_eq!(entry.size, 30_000);
    let expanded = entry.expand_sparse(entry.data(&bytes).unwrap()).unwrap();
    assert_eq!(expanded.len(), 30_000);
    for (index, chunk) in chunks.iter().enumerate() {
        assert_eq!(expanded[index * 1000], chunk[0]);
        assert_eq!(expanded[index * 1000 + 1], 0);
    }
    let empty = archive.entry(1).unwrap();
    assert_eq!(empty.kind, EntryKind::File);
    assert_eq!(empty.size, 0);
    assert_eq!(empty.expand_sparse(b"").unwrap(), Vec::<u8>::new());
}

#[test]
fn pax_sparse_00_and_01_apply_sparse_name_and_expand() {
    let extents = [(10u64, 4u64), (200, 3), (5000, 5)];
    let chunks: [&[u8]; 3] = [b"AAAA", b"BBB", b"CCCCC"];
    let stored = chunks.concat();

    let mut bytes = Vec::new();
    append_pax_sparse_00(&mut bytes, b"dir/sparse-00.bin", 6000, &extents, &stored);
    append_pax_sparse_01(&mut bytes, b"dir/sparse-01.bin", 6000, &extents, &stored);
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 2);
    for (index, name) in [b"dir/sparse-00.bin".as_slice(), b"dir/sparse-01.bin"]
        .iter()
        .enumerate()
    {
        let entry = archive.entry(index).unwrap();
        assert_eq!(&entry.raw_name, name);
        assert_eq!(entry.kind, EntryKind::File);
        assert_eq!(entry.size, 6000);
        assert!(entry.is_sparse());
        assert_eq!(entry.stored_size(), stored.len() as u64);
        assert_eq!(entry.data(&bytes).unwrap(), stored.as_slice());
        assert_eq!(entry.sparse.as_ref().unwrap().extents.len(), 3);
        assert_eq!(
            entry.expand_sparse(entry.data(&bytes).unwrap()).unwrap(),
            expected_sparse(6000, &extents, &chunks)
        );
    }
}

#[test]
fn pax_sparse_10_reads_in_band_map_and_skips_it_from_data_range() {
    let extents = [(0u64, 2u64), (1024, 5), (100_000, 1)];
    let chunks: [&[u8]; 3] = [b"hi", b"12345", b"Z"];
    let stored = chunks.concat();
    let mut bytes = Vec::new();
    append_pax_sparse_10(
        &mut bytes,
        b"nested/sparse-10.bin",
        200_000,
        &extents,
        &stored,
    );
    // A second all-hole sparse file whose map contains only the count.
    append_pax_sparse_10(&mut bytes, b"holes.bin", 4096, &[], b"");
    append_end(&mut bytes);

    let archive = parse(&bytes).unwrap();
    assert_eq!(archive.len(), 2);
    let entry = archive.entry(0).unwrap();
    assert_eq!(entry.raw_name, b"nested/sparse-10.bin");
    assert_eq!(entry.kind, EntryKind::File);
    assert_eq!(entry.size, 200_000);
    assert!(entry.is_sparse());
    assert_eq!(entry.stored_size(), stored.len() as u64);
    // The in-band map is not part of the stored payload range.
    assert_eq!(entry.data(&bytes).unwrap(), stored.as_slice());
    assert_eq!(
        entry.expand_sparse(entry.data(&bytes).unwrap()).unwrap(),
        expected_sparse(200_000, &extents, &chunks)
    );
    let holes = archive.entry(1).unwrap();
    assert_eq!(holes.size, 4096);
    assert!(holes.sparse.as_ref().unwrap().extents.is_empty());
    assert_eq!(holes.stored_size(), 0);
    assert_eq!(holes.expand_sparse(b"").unwrap(), vec![0u8; 4096]);
}

#[test]
fn malformed_sparse_headers_are_rejected_without_panicking() {
    // Stored extent sizes do not match the condensed header size.
    let mut mismatch = Vec::new();
    mismatch.extend_from_slice(&gnu_sparse_header(b"bad", 5, &[(0, 4)], 100, false));
    append_sparse_data(&mut mismatch, b"abcd");
    assert!(matches!(
        parse(&mismatch),
        Err(TarError::InvalidSparse { .. })
    ));

    // Overlapping and out-of-order extents.
    let mut overlap = Vec::new();
    overlap.extend_from_slice(&gnu_sparse_header(
        b"bad",
        8,
        &[(10, 5), (12, 3)],
        100,
        false,
    ));
    append_sparse_data(&mut overlap, b"abcdefgh");
    assert!(matches!(
        parse(&overlap),
        Err(TarError::InvalidSparse { .. })
    ));

    // Extent extending past the real size.
    let mut beyond = Vec::new();
    beyond.extend_from_slice(&gnu_sparse_header(b"bad", 10, &[(0, 10)], 5, false));
    append_sparse_data(&mut beyond, b"0123456789");
    assert!(matches!(
        parse(&beyond),
        Err(TarError::InvalidSparse { .. })
    ));

    // Extension flag set but no extension block follows.
    let mut truncated_extension = Vec::new();
    truncated_extension.extend_from_slice(&gnu_sparse_header(b"bad", 1, &[(0, 1)], 10, true));
    assert!(matches!(
        parse(&truncated_extension),
        Err(TarError::TruncatedHeader { .. })
    ));

    // Odd map value count.
    let mut odd_map = Vec::new();
    let mut records = Vec::new();
    records.extend_from_slice(&pax_record(b"GNU.sparse.size", b"10"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.map", b"0,3,4"));
    append_pax(&mut odd_map, b'x', &records);
    append_entry(&mut odd_map, b"placeholder", b'0', b"abc");
    assert!(matches!(parse(&odd_map), Err(TarError::InvalidPax { .. })));

    // Block count mismatch.
    let mut bad_count = Vec::new();
    let mut records = Vec::new();
    records.extend_from_slice(&pax_record(b"GNU.sparse.size", b"10"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.numblocks", b"2"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.map", b"0,3"));
    append_pax(&mut bad_count, b'x', &records);
    append_entry(&mut bad_count, b"placeholder", b'0', b"abc");
    assert!(matches!(
        parse(&bad_count),
        Err(TarError::InvalidSparse { .. })
    ));

    // Unsupported pax sparse version.
    let mut bad_version = Vec::new();
    let mut records = Vec::new();
    records.extend_from_slice(&[]);
    records.extend_from_slice(&pax_record(b"GNU.sparse.major", b"2"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.minor", b"0"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.realsize", b"10"));
    append_pax(&mut bad_version, b'x', &records);
    append_entry(&mut bad_version, b"placeholder", b'0', b"");
    assert!(matches!(
        parse(&bad_version),
        Err(TarError::InvalidSparse { .. })
    ));

    // Truncated in-band map (declared two entries, only one present).
    let mut truncated_map = Vec::new();
    let mut records = Vec::new();
    records.extend_from_slice(&pax_record(b"GNU.sparse.major", b"1"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.minor", b"0"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.realsize", b"100"));
    append_pax(&mut truncated_map, b'x', &records);
    let mut payload = b"2\n0\n3\n".to_vec();
    payload.resize(BLOCK, 0);
    let map_header = header(b"placeholder", b'0', payload.len() as u64);
    append_raw(&mut truncated_map, &map_header, &payload);
    assert!(matches!(
        parse(&truncated_map),
        Err(TarError::InvalidSparse { .. })
    ));

    // Non-zero padding after the in-band map.
    let mut bad_padding = Vec::new();
    let mut records = Vec::new();
    records.extend_from_slice(&pax_record(b"GNU.sparse.major", b"1"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.minor", b"0"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.realsize", b"3"));
    append_pax(&mut bad_padding, b'x', &records);
    let mut payload = b"1\n0\n3\n".to_vec();
    payload.resize(BLOCK, b'!');
    let map_header = header(b"placeholder", b'0', payload.len() as u64);
    append_raw(&mut bad_padding, &map_header, &payload);
    assert!(matches!(
        parse(&bad_padding),
        Err(TarError::InvalidSparse { .. })
    ));

    // In-band map exceeding the metadata budget.
    let mut limited = Vec::new();
    let mut records = Vec::new();
    records.extend_from_slice(&pax_record(b"GNU.sparse.major", b"1"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.minor", b"0"));
    records.extend_from_slice(&pax_record(b"GNU.sparse.realsize", b"0"));
    append_pax(&mut limited, b'x', &records);
    let mut payload = b"0\n".to_vec();
    payload.resize(BLOCK, 0);
    let map_header = header(b"placeholder", b'0', payload.len() as u64);
    append_raw(&mut limited, &map_header, &payload);
    let limits = TarLimits {
        max_metadata_bytes: 200,
        ..TarLimits::default()
    };
    assert!(matches!(
        TarArchive::parse(&limited, &limits),
        Err(TarError::LimitExceeded {
            resource: TarResource::MetadataBytes,
            ..
        })
    ));
}
