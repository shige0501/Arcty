use arcty_formats::{
    ArArchive, ArLimits, BytesInput, CpioArchive, CpioFormat, CpioLimits, EntryKind, FormatError,
    FormatErrorKind,
};

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";

fn ar_header(name: &str, data_len: usize) -> Vec<u8> {
    let mut out = vec![b' '; 60];
    let name_bytes = if name.starts_with('/') || name.starts_with("#1/") {
        name.as_bytes().to_vec()
    } else {
        format!("{name}/").into_bytes()
    };
    out[..name_bytes.len()].copy_from_slice(&name_bytes);
    out[16..28].copy_from_slice(format!("{:<12}", 42).as_bytes());
    out[28..34].copy_from_slice(format!("{:<6}", 0).as_bytes());
    out[34..40].copy_from_slice(format!("{:<6}", 0).as_bytes());
    out[40..48].copy_from_slice(format!("{:<8o}", 0o100_644).as_bytes());
    out[48..58].copy_from_slice(format!("{:<10}", data_len).as_bytes());
    out[58..60].copy_from_slice(b"`\n");
    out
}

fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = ar_header(name, data.len());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

#[test]
fn parses_gnu_long_names_bsd_names_and_skips_symbol_tables() {
    let mut bytes = AR_MAGIC.to_vec();
    bytes.extend_from_slice(&ar_member("/", b"symbols"));
    bytes.extend_from_slice(&ar_member("//", b"long_member_name.txt/\nshort/\n"));
    bytes.extend_from_slice(&ar_member("/0", b"long data"));
    bytes.extend_from_slice(&ar_member("plain.o", b"object"));
    let mut bsd = ar_header("#1/4", 11);
    bsd.extend_from_slice(b"name");
    bsd.extend_from_slice(b"payload");
    bsd.push(b'\n');
    bytes.extend_from_slice(&bsd);
    let archive = ArArchive::parse(&BytesInput::new(bytes), &ArLimits::default()).unwrap();
    assert_eq!(archive.len(), 3);
    assert_eq!(archive.entries()[0].raw_name, b"long_member_name.txt");
    assert_eq!(archive.entries()[0].size, 9);
    assert_eq!(archive.entries()[1].raw_name, b"plain.o");
    assert_eq!(archive.entries()[2].raw_name, b"name");
    assert_eq!(archive.entries()[2].size, 7);
    assert_eq!(archive.entries()[2].data_range.len(), 7);
}

#[test]
fn rejects_truncated_and_bad_ar_headers() {
    let mut mut_bytes = AR_MAGIC.to_vec();
    assert!(
        ArArchive::parse(&BytesInput::new(mut_bytes.clone()), &ArLimits::default())
            .unwrap()
            .is_empty()
    );
    mut_bytes.extend_from_slice(&ar_header("a.txt", 5));
    mut_bytes.extend_from_slice(b"hi");
    assert!(matches!(
        ArArchive::parse(&BytesInput::new(mut_bytes), &ArLimits::default()),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
    let mut bad = AR_MAGIC.to_vec();
    bad.extend_from_slice(&ar_member("a.txt", b"hi"));
    bad[58] = b'X';
    assert!(matches!(
        ArArchive::parse(&BytesInput::new(bad), &ArLimits::default()),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

fn cpio_archive(format: &str, entries: &[(&str, u32, &[u8], u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, mode, data, checksum) in entries {
        let name_bytes = name.as_bytes();
        let mut header = String::new();
        header.push_str(format);
        for value in [
            1u32,
            *mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            (name_bytes.len() + 1) as u32,
            *checksum,
        ] {
            header.push_str(&format!("{value:08x}"));
        }
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(name_bytes);
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    let trailer = "TRAILER!!!";
    let mut header = String::new();
    header.push_str(format);
    for value in [
        0u32,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        (trailer.len() + 1) as u32,
        0,
    ] {
        header.push_str(&format!("{value:08x}"));
    }
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(trailer.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

#[test]
fn parses_newc_and_crc_members_and_verifies_crc_sum() {
    let entries = [
        ("hello.txt", 0o100_644, b"hello".as_slice(), 0),
        ("dir/", 0o040_755, b"".as_slice(), 0),
        ("link", 0o120_777, b"hello.txt".as_slice(), 0),
    ];
    let bytes = cpio_archive("070701", &entries);
    let archive = CpioArchive::parse(&BytesInput::new(bytes), &CpioLimits::default()).unwrap();
    assert_eq!(archive.format(), CpioFormat::Newc);
    assert_eq!(archive.len(), 3);
    assert_eq!(archive.entries()[0].raw_name, b"hello.txt");
    assert_eq!(archive.entries()[0].kind, EntryKind::File);
    assert_eq!(archive.entries()[1].kind, EntryKind::Directory);
    assert_eq!(archive.entries()[2].kind, EntryKind::Symlink);
    assert!(archive.entries()[0].checksum.is_none());

    let sum = b"hello".iter().map(|&byte| u32::from(byte)).sum::<u32>();
    let crc_bytes = cpio_archive("070702", &[("hello.txt", 0o100_644, b"hello", sum)]);
    let archive = CpioArchive::parse(&BytesInput::new(crc_bytes), &CpioLimits::default()).unwrap();
    assert_eq!(archive.format(), CpioFormat::Crc);
    assert_eq!(archive.entries()[0].checksum, Some(sum));
}

#[test]
fn rejects_cpio_crc_mismatch_truncation_and_old_format() {
    let sum = b"hello".iter().map(|&byte| u32::from(byte)).sum::<u32>();
    let bytes = cpio_archive("070702", &[("hello.txt", 0o100_644, b"hello", sum + 1)]);
    assert!(matches!(
        CpioArchive::parse(&BytesInput::new(bytes), &CpioLimits::default()),
        Err(FormatError {
            kind: FormatErrorKind::ChecksumMismatch { .. },
            ..
        })
    ));
    let bytes = cpio_archive("070701", &[("hello.txt", 0o100_644, b"hello", 0)]);
    assert!(matches!(
        CpioArchive::parse(
            &BytesInput::new(bytes[..20].to_vec()),
            &CpioLimits::default()
        ),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
    assert!(matches!(
        CpioArchive::parse(&BytesInput::new(b"070707".to_vec()), &CpioLimits::default()),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
}

fn odc_entry(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
    let name_len = name.len() + 1;
    let mut header = String::new();
    header.push_str("070707");
    for value in [0u32, 1, mode, 0, 0, 1, 0] {
        header.push_str(&format!("{value:06o}"));
    }
    header.push_str(&format!("{:011o}", 0));
    header.push_str(&format!("{name_len:06o}"));
    header.push_str(&format!("{:011o}", data.len()));
    let mut out = header.into_bytes();
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(data);
    out
}

#[test]
fn parses_odc_cpio_and_trailer() {
    let mut bytes = odc_entry("hello.txt", 0o100644, b"odc hello");
    bytes.extend_from_slice(&odc_entry("dir/", 0o040755, b""));
    bytes.extend_from_slice(&odc_entry("TRAILER!!!", 0, b""));
    let archive = CpioArchive::parse(&BytesInput::new(bytes), &CpioLimits::default()).unwrap();
    assert_eq!(archive.format(), CpioFormat::Odc);
    assert_eq!(archive.len(), 2);
    assert_eq!(archive.entries()[0].raw_name, b"hello.txt");
    assert_eq!(archive.entries()[0].size, 9);
    assert_eq!(archive.entries()[1].kind, EntryKind::Directory);
}

fn binary_entry(name: &str, mode: u16, data: &[u8], little: bool) -> Vec<u8> {
    let mut words = vec![
        0o70707u16,
        0,
        1,
        mode,
        0,
        0,
        1,
        0,
        0,
        0,
        (name.len() + 1) as u16,
        (data.len() >> 16) as u16,
        (data.len() & 0xFFFF) as u16,
    ];
    let mut out = Vec::new();
    for word in words.drain(..) {
        out.extend_from_slice(&if little {
            word.to_le_bytes()
        } else {
            word.to_be_bytes()
        });
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    if out.len() % 2 == 1 {
        out.push(0);
    }
    out.extend_from_slice(data);
    if out.len() % 2 == 1 {
        out.push(0);
    }
    out
}

#[test]
fn parses_binary_cpio_little_and_big_endian() {
    for little in [true, false] {
        let mut bytes = binary_entry("a.txt", 0o100644, b"bin cpio\n", little);
        bytes.extend_from_slice(&binary_entry("TRAILER!!!", 0, b"", little));
        let archive = CpioArchive::parse(&BytesInput::new(bytes), &CpioLimits::default()).unwrap();
        assert_eq!(archive.format(), CpioFormat::Binary);
        assert_eq!(archive.len(), 1);
        assert_eq!(archive.entries()[0].raw_name, b"a.txt");
        assert_eq!(archive.entries()[0].size, 9);
        assert_eq!(archive.entries()[0].kind, EntryKind::File);
    }
}
