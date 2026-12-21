//! Integration tests for the self-written 7z reader.
//!
//! All archives in `tests/corpus/sevenz/` were produced with the official
//! 7-Zip 23.01 console binary for macOS arm64 (`7zz`, downloaded from
//! https://www.7-zip.org/a/7z2301-mac.tar.xz into /tmp). The commands used are
//! recorded in `tests/corpus/sevenz/README.md`. Expected plain contents are
//! reconstructed here independently from the payload generator; `random.bin`
//! is stored verbatim under `tests/corpus/sevenz_payload/`.

use std::path::PathBuf;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    ArchiveInput, BytesInput, EntryId, FormatError, FormatErrorKind, SevenZArchive,
    SevenZEntryKind, SevenZLimits, SevenZMethod,
};

fn corpus_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus")
        .join(name)
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(corpus_path("sevenz").join(name)).expect("read 7z fixture")
}

fn open_with(bytes: Vec<u8>, limits: &SevenZLimits) -> Result<SevenZArchive, FormatError> {
    SevenZArchive::open(&BytesInput::new(bytes), limits)
}

fn open(bytes: Vec<u8>) -> SevenZArchive {
    open_with(bytes, &SevenZLimits::default()).expect("open 7z fixture")
}

fn alpha() -> Vec<u8> {
    b"hello, 7z! Copy method stores these bytes verbatim.\n".to_vec()
}

fn beta() -> Vec<u8> {
    b"The quick brown fox jumps over the lazy dog.\nThe quick brown fox jumps over the lazy dog.\n0123456789 0123456789 0123456789\n".to_vec()
}

fn nested() -> Vec<u8> {
    b"nested file\n".to_vec()
}

fn deep() -> Vec<u8> {
    b"deep file\n".to_vec()
}

fn japanese() -> Vec<u8> {
    "日本語のファイル名と内容。\n".as_bytes().to_vec()
}

fn gamma() -> Vec<u8> {
    let mut data = Vec::new();
    for i in 0..64u8 {
        data.extend(std::iter::repeat_n(i % 251, usize::from(i) + 1));
        data.extend_from_slice(format!("Arcty seven-z payload block {i:02}: ").as_bytes());
        for _ in 0..(i % 7 + 1) {
            data.extend_from_slice(b"abc123XYZ");
        }
        data.push(b'\n');
    }
    for _ in 0..4 {
        data.extend_from_slice(&(0u8..=255).collect::<Vec<_>>());
    }
    data
}

fn random_bin() -> Vec<u8> {
    std::fs::read(corpus_path("sevenz_payload/random.bin")).expect("read random.bin payload")
}

fn large_repeat() -> Vec<u8> {
    let block: Vec<u8> = (0..4096usize)
        .map(|i| ((i * 73 + (i >> 5) * 19 + 11) & 0xff) as u8)
        .collect();
    let mut data = Vec::new();
    for j in 0..1100 {
        data.extend_from_slice(&block);
        data.extend_from_slice(format!("chunk-marker-{j:05}-").as_bytes());
    }
    data
}

fn utf16le(name: &str) -> Vec<u8> {
    name.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

struct ExpectedEntry {
    name: &'static str,
    kind: SevenZEntryKind,
    has_stream: bool,
    size: u64,
    crc: Option<u32>,
    folder: Option<usize>,
    offset: u64,
}

fn expected_entries() -> Vec<ExpectedEntry> {
    vec![
        ExpectedEntry {
            name: "dir",
            kind: SevenZEntryKind::Directory,
            has_stream: false,
            size: 0,
            crc: None,
            folder: None,
            offset: 0,
        },
        ExpectedEntry {
            name: "dir/subdir",
            kind: SevenZEntryKind::Directory,
            has_stream: false,
            size: 0,
            crc: None,
            folder: None,
            offset: 0,
        },
        ExpectedEntry {
            name: "empty.txt",
            kind: SevenZEntryKind::File,
            has_stream: false,
            size: 0,
            crc: None,
            folder: None,
            offset: 0,
        },
        ExpectedEntry {
            name: "alpha.txt",
            kind: SevenZEntryKind::File,
            has_stream: true,
            size: 52,
            crc: Some(0x87E5_160D),
            folder: Some(0),
            offset: 0,
        },
        ExpectedEntry {
            name: "beta.txt",
            kind: SevenZEntryKind::File,
            has_stream: true,
            size: 123,
            crc: Some(0x8644_9723),
            folder: Some(1),
            offset: 0,
        },
        ExpectedEntry {
            name: "dir/nested.txt",
            kind: SevenZEntryKind::File,
            has_stream: true,
            size: 12,
            crc: Some(0x2294_5282),
            folder: Some(2),
            offset: 0,
        },
        ExpectedEntry {
            name: "dir/subdir/deep.txt",
            kind: SevenZEntryKind::File,
            has_stream: true,
            size: 10,
            crc: Some(0xB773_0D89),
            folder: Some(3),
            offset: 0,
        },
        ExpectedEntry {
            name: "gamma.bin",
            kind: SevenZEntryKind::File,
            has_stream: true,
            size: 7493,
            crc: Some(0x9E10_944B),
            folder: Some(4),
            offset: 0,
        },
        ExpectedEntry {
            name: "日本語ファイル.txt",
            kind: SevenZEntryKind::File,
            has_stream: true,
            size: 40,
            crc: Some(0xA684_01B6),
            folder: Some(5),
            offset: 0,
        },
    ]
}

fn payloads_in_stream_order() -> Vec<Vec<u8>> {
    vec![alpha(), beta(), nested(), deep(), gamma(), japanese()]
}

fn assert_common_metadata(archive: &SevenZArchive, method: SevenZMethod, solid: bool) {
    let expected = expected_entries();
    assert_eq!(archive.len(), expected.len());
    assert!(!archive.is_empty());
    assert_eq!(archive.folder_count(), if solid { 1 } else { 6 });
    let solid_offsets = [0u64, 52, 175, 187, 197, 7690];
    let mut stream_index = 0usize;
    for (index, want) in expected.iter().enumerate() {
        let entry = archive.entry(EntryId(index as u32)).expect("entry exists");
        assert_eq!(entry.id, EntryId(index as u32));
        assert_eq!(entry.name, want.name);
        assert_eq!(entry.raw_name, utf16le(want.name));
        assert_eq!(entry.kind, want.kind, "kind of {}", want.name);
        assert_eq!(
            entry.has_stream, want.has_stream,
            "stream flag of {}",
            want.name
        );
        assert_eq!(entry.size, want.size, "size of {}", want.name);
        assert_eq!(entry.crc32, want.crc, "CRC of {}", want.name);
        assert_eq!(
            entry.mtime,
            Some(133_486_058_450_000_000),
            "mtime of {}",
            want.name
        );
        assert_eq!(entry.ctime, None);
        assert_eq!(entry.atime, None);
        let expected_attributes = match want.kind {
            SevenZEntryKind::Directory => 0x41ED_8010,
            _ => 0x81A4_8020,
        };
        assert_eq!(
            entry.attributes,
            Some(expected_attributes),
            "attributes of {}",
            want.name
        );
        if want.has_stream {
            assert_eq!(entry.method, Some(method), "method of {}", want.name);
            let folder = if solid { Some(0) } else { want.folder };
            let offset = if solid {
                solid_offsets[stream_index]
            } else {
                want.offset
            };
            assert_eq!(entry.folder_index, folder, "folder of {}", want.name);
            assert_eq!(entry.offset_in_folder, offset, "offset of {}", want.name);
            stream_index += 1;
        } else {
            assert_eq!(entry.method, None);
            assert_eq!(entry.folder_index, None);
            assert_eq!(entry.offset_in_folder, 0);
        }
    }
    assert_eq!(archive.entry(EntryId(99)), None);
}

fn assert_all_entries_readable(archive: &SevenZArchive, input: &dyn ArchiveInput) {
    let payloads = payloads_in_stream_order();
    let mut stream_index = 0usize;
    for index in 0..archive.len() {
        let entry = archive.entry(EntryId(index as u32)).unwrap();
        let bytes = archive
            .read_entry(input, entry.id)
            .unwrap_or_else(|error| panic!("read {}: {error:?}", entry.name));
        if entry.has_stream {
            let expected = &payloads[stream_index];
            assert_eq!(&bytes, expected, "contents of {}", entry.name);
            assert_eq!(crc32(&bytes), entry.crc32.unwrap());
            stream_index += 1;
        } else {
            assert!(bytes.is_empty(), "no data for {}", entry.name);
        }
    }
    assert_eq!(stream_index, payloads.len());
}

#[test]
fn copy_unencoded_header_decodes_metadata_and_data() {
    let bytes = fixture("copy_unencoded.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_common_metadata(&archive, SevenZMethod::Copy, false);
    assert_eq!(archive.folder_unpacked_size(0), Some(52));
    assert_eq!(archive.folder_unpacked_size(4), Some(7493));
    assert_eq!(archive.folder_unpacked_size(6), None);
    assert_all_entries_readable(&archive, &input);
    let payloads = payloads_in_stream_order();
    for (folder, expected) in payloads.iter().enumerate() {
        let decoded = archive.decode_folder(&input, folder).unwrap();
        assert_eq!(&decoded, expected, "folder {folder}");
        assert_eq!(
            archive.folder_unpacked_size(folder),
            Some(decoded.len() as u64)
        );
    }
}

#[test]
fn copy_encoded_header_matches_unencoded_archive() {
    let plain = fixture("copy_unencoded.7z");
    let encoded = fixture("copy_encoded.7z");
    assert_ne!(plain, encoded);
    assert_eq!(
        encoded[32 + next_header_offset(&encoded) as usize],
        0x17,
        "encoded header marker"
    );
    assert_eq!(
        plain[32 + next_header_offset(&plain) as usize],
        0x01,
        "plain header marker"
    );
    let input = BytesInput::new(encoded.clone());
    let archive = open(encoded);
    assert_common_metadata(&archive, SevenZMethod::Copy, false);
    assert_all_entries_readable(&archive, &input);
}

fn next_header_offset(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[12..20].try_into().unwrap())
}

fn next_header_size(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[20..28].try_into().unwrap())
}

fn header_range(bytes: &[u8]) -> (usize, usize) {
    let start = 32usize + usize::try_from(next_header_offset(bytes)).unwrap();
    let size = usize::try_from(next_header_size(bytes)).unwrap();
    (start, size)
}

fn refresh_next_header_crc(bytes: &mut [u8]) {
    let (start, size) = header_range(bytes);
    let crc = crc32(&bytes[start..start + size]);
    bytes[28..32].copy_from_slice(&crc.to_le_bytes());
    // StartHeaderCRC covers NextHeaderOffset, NextHeaderSize and NextHeaderCRC.
    let start_crc = crc32(&bytes[12..32]);
    bytes[8..12].copy_from_slice(&start_crc.to_le_bytes());
}

#[test]
fn lzma_unencoded_and_encoded_headers() {
    for name in ["lzma_unencoded.7z", "lzma_encoded.7z"] {
        let bytes = fixture(name);
        let input = BytesInput::new(bytes.clone());
        let archive = open(bytes);
        assert_common_metadata(&archive, SevenZMethod::Lzma, false);
        assert_all_entries_readable(&archive, &input);
        assert_eq!(archive.decode_folder(&input, 0).unwrap(), alpha());
        assert_eq!(archive.decode_folder(&input, 4).unwrap(), gamma());
    }
    let encoded = fixture("lzma_encoded.7z");
    assert_eq!(encoded[32 + next_header_offset(&encoded) as usize], 0x17);
}

#[test]
fn lzma2_unencoded_and_encoded_headers() {
    for name in ["lzma2_unencoded.7z", "lzma2_encoded.7z"] {
        let bytes = fixture(name);
        let input = BytesInput::new(bytes.clone());
        let archive = open(bytes);
        assert_common_metadata(&archive, SevenZMethod::Lzma2, false);
        assert_all_entries_readable(&archive, &input);
        assert_eq!(archive.decode_folder(&input, 1).unwrap(), beta());
        assert_eq!(archive.decode_folder(&input, 4).unwrap(), gamma());
    }
    let encoded = fixture("lzma2_encoded.7z");
    assert_eq!(encoded[32 + next_header_offset(&encoded) as usize], 0x17);
}

#[test]
fn lzma2_solid_archive_splits_one_folder_into_substreams() {
    let bytes = fixture("lzma2_solid.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_common_metadata(&archive, SevenZMethod::Lzma2, true);
    assert_eq!(archive.folder_unpacked_size(0), Some(7730));
    let whole = archive.decode_folder(&input, 0).unwrap();
    let expected: Vec<u8> = payloads_in_stream_order().concat();
    assert_eq!(whole.len(), 7730);
    assert_eq!(whole, expected);
    assert_eq!(crc32(&whole), 0x4BBE_912C);
    assert_all_entries_readable(&archive, &input);
}

#[test]
fn lzma_solid_archive_splits_one_folder_into_substreams() {
    let bytes = fixture("lzma_solid.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_common_metadata(&archive, SevenZMethod::Lzma, true);
    let whole = archive.decode_folder(&input, 0).unwrap();
    assert_eq!(whole, payloads_in_stream_order().concat());
    assert_all_entries_readable(&archive, &input);
}

#[test]
fn solid_folder_budget_counts_the_whole_decode() {
    let bytes = fixture("lzma2_solid.7z");
    let input = BytesInput::new(bytes);
    let archive = open_with(input.as_slice().to_vec(), &SevenZLimits::default()).unwrap();
    let last = EntryId(8);
    assert_eq!(archive.read_entry(&input, last).unwrap(), japanese());
    // Even a 52-byte first entry needs the 7730-byte solid folder decoded.
    assert!(matches!(
        archive.read_entry_with_budget(&input, EntryId(3), 52),
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "output",
                limit: 52
            },
            entry: Some(EntryId(3)),
            ..
        })
    ));
    assert_eq!(
        archive
            .read_entry_with_budget(&input, EntryId(3), 7730)
            .unwrap(),
        alpha()
    );
    assert!(matches!(
        archive.read_entry_with_budget(&input, last, 7729),
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "output",
                limit: 7729
            },
            entry: Some(EntryId(8)),
            ..
        })
    ));
    assert_eq!(
        archive.read_entry_with_budget(&input, last, 7730).unwrap(),
        japanese()
    );
    // Directory and empty-file reads need no output budget.
    assert!(archive
        .read_entry_with_budget(&input, EntryId(0), 0)
        .unwrap()
        .is_empty());
    assert!(archive
        .read_entry_with_budget(&input, EntryId(2), 0)
        .unwrap()
        .is_empty());
}

#[test]
fn custom_lzma_and_lzma2_properties_decode() {
    for (name, method) in [
        ("lzma2_props.7z", SevenZMethod::Lzma2),
        ("lzma_props.7z", SevenZMethod::Lzma),
    ] {
        let bytes = fixture(name);
        let input = BytesInput::new(bytes.clone());
        let archive = open(bytes);
        assert_eq!(archive.len(), 3);
        assert_eq!(archive.folder_count(), 3);
        for index in 0..3 {
            let entry = archive.entry(EntryId(index)).unwrap();
            assert_eq!(entry.method, Some(method));
            assert_eq!(entry.folder_index, Some(index as usize));
        }
        assert_eq!(archive.read_entry(&input, EntryId(0)).unwrap(), alpha());
        assert_eq!(archive.read_entry(&input, EntryId(1)).unwrap(), beta());
        assert_eq!(archive.read_entry(&input, EntryId(2)).unwrap(), gamma());
    }
}

#[test]
fn lzma2_uncompressed_chunks_decode() {
    let bytes = fixture("lzma2_random.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_eq!(archive.len(), 1);
    let entry = archive.entry(EntryId(0)).unwrap();
    assert_eq!(entry.name, "random.bin");
    assert_eq!(entry.method, Some(SevenZMethod::Lzma2));
    assert_eq!(entry.size, 16384);
    assert_eq!(entry.crc32, Some(0x17CA_8A0F));
    let expected = random_bin();
    assert_eq!(expected.len(), 16384);
    assert_eq!(crc32(&expected), 0x17CA_8A0F);
    assert_eq!(archive.read_entry(&input, EntryId(0)).unwrap(), expected);
}

#[test]
fn lzma2_multiple_chunks_decode() {
    let bytes = fixture("lzma2_large.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_eq!(archive.len(), 1);
    let entry = archive.entry(EntryId(0)).unwrap();
    assert_eq!(entry.name, "large_repeat.bin");
    assert_eq!(entry.method, Some(SevenZMethod::Lzma2));
    assert_eq!(entry.size, 4_526_500);
    assert_eq!(entry.crc32, Some(0xE1C0_0341));
    let expected = large_repeat();
    assert_eq!(expected.len(), 4_526_500);
    assert_eq!(crc32(&expected), 0xE1C0_0341);
    let decoded = archive.read_entry(&input, EntryId(0)).unwrap();
    assert_eq!(decoded.len(), expected.len());
    assert_eq!(decoded, expected);
}

#[test]
fn empty_archive_opens_without_entries() {
    let bytes = fixture("empty_archive.7z");
    assert_eq!(bytes.len(), 32);
    let archive = open(bytes);
    assert_eq!(archive.len(), 0);
    assert!(archive.is_empty());
    assert_eq!(archive.folder_count(), 0);
    assert!(archive.entries().is_empty());
    assert_eq!(archive.entry(EntryId(0)), None);
}

#[test]
fn unsupported_filters_encryption_and_volumes_fail_explicitly() {
    let bcj_bytes = fixture("bcj.7z");
    let bcj_input = BytesInput::new(bcj_bytes.clone());
    let bcj = open(bcj_bytes);
    assert_eq!(bcj.len(), 3);
    assert_eq!(bcj.read_entry(&bcj_input, EntryId(0)).unwrap(), alpha());
    assert_eq!(bcj.read_entry(&bcj_input, EntryId(1)).unwrap(), beta());
    assert_eq!(bcj.read_entry(&bcj_input, EntryId(2)).unwrap(), gamma());

    for name in ["encrypted_data.7z", "encrypted_header.7z"] {
        let error = open_with(fixture(name), &SevenZLimits::default()).unwrap_err();
        assert_eq!(error.kind, FormatErrorKind::Encrypted, "{name}");
        assert!(error.to_string().contains("encrypted"));
    }

    let split = open_with(
        fixture("split_first_volume.7z.001"),
        &SevenZLimits::default(),
    )
    .unwrap_err();
    assert_eq!(split.kind, FormatErrorKind::MissingVolume);
    assert!(split.to_string().contains("multi-volume"));

    // A truncated single-volume file reports the same missing-data condition.
    let mut truncated = fixture("copy_unencoded.7z");
    truncated.truncate(truncated.len() - 1);
    let error = open_with(truncated, &SevenZLimits::default()).unwrap_err();
    assert_eq!(error.kind, FormatErrorKind::MissingVolume);
}

#[test]
fn signature_version_and_start_header_are_validated() {
    let base = fixture("copy_unencoded.7z");

    assert!(matches!(
        open_with(base[..10].to_vec(), &SevenZLimits::default())
            .unwrap_err()
            .kind,
        FormatErrorKind::InvalidHeader(_)
    ));
    let mut bad_signature = base.clone();
    bad_signature[0] = b'x';
    assert!(matches!(
        open_with(bad_signature, &SevenZLimits::default())
            .unwrap_err()
            .kind,
        FormatErrorKind::InvalidHeader(_)
    ));
    let mut bad_version = base.clone();
    bad_version[6] = 1;
    assert!(matches!(
        open_with(bad_version, &SevenZLimits::default())
            .unwrap_err()
            .kind,
        FormatErrorKind::InvalidHeader(_)
    ));
    let mut bad_minor = base.clone();
    bad_minor[7] = 5;
    assert!(matches!(
        open_with(bad_minor, &SevenZLimits::default())
            .unwrap_err()
            .kind,
        FormatErrorKind::InvalidHeader(_)
    ));

    let mut bad_start_crc = base.clone();
    bad_start_crc[12] ^= 1;
    let error = open_with(bad_start_crc, &SevenZLimits::default()).unwrap_err();
    assert!(matches!(
        error.kind,
        FormatErrorKind::ChecksumMismatch { expected, actual } if expected != actual
    ));
    assert_eq!(error.offset, Some(8));

    let mut bad_next_crc = base.clone();
    let (start, size) = header_range(&bad_next_crc);
    bad_next_crc[start + size - 1] ^= 1;
    let error = open_with(bad_next_crc, &SevenZLimits::default()).unwrap_err();
    assert!(matches!(
        error.kind,
        FormatErrorKind::ChecksumMismatch { expected, actual } if expected != actual
    ));
    assert_eq!(error.offset, Some(start as u64));
}

#[test]
fn header_structure_errors_are_rejected() {
    let base = fixture("copy_unencoded.7z");
    let (start, _) = header_range(&base);

    // Unknown next header type, with a valid header CRC.
    let mut unknown = base.clone();
    unknown[start] = 0x02;
    refresh_next_header_crc(&mut unknown);
    assert!(matches!(
        open_with(unknown, &SevenZLimits::default())
            .unwrap_err()
            .kind,
        FormatErrorKind::InvalidHeader(_)
    ));

    // Extra byte after the kHeader terminator, with a valid header CRC.
    let mut trailing = base.clone();
    trailing.push(0);
    let new_size = next_header_size(&trailing) + 1;
    trailing[20..28].copy_from_slice(&new_size.to_le_bytes());
    refresh_next_header_crc(&mut trailing);
    let error = open_with(trailing, &SevenZLimits::default()).unwrap_err();
    assert!(matches!(error.kind, FormatErrorKind::InvalidHeader(_)));
    assert!(error.to_string().contains("trailing bytes"));

    // Packed data area starting beyond the next header.
    let mut bad_pack_pos = base.clone();
    bad_pack_pos[start + 3] = 0x7f; // PackPos 0 -> 127
    refresh_next_header_crc(&mut bad_pack_pos);
    let error = open_with(bad_pack_pos, &SevenZLimits::default()).unwrap_err();
    assert!(matches!(error.kind, FormatErrorKind::InvalidHeader(_)));

    // Unsupported coder ID in the first folder (Copy 0x00 -> 0x04).
    let mut unsupported = base.clone();
    unsupported[start + 0x14] = 0x04;
    refresh_next_header_crc(&mut unsupported);
    assert_eq!(
        open_with(unsupported, &SevenZLimits::default())
            .unwrap_err()
            .kind,
        FormatErrorKind::UnsupportedMethod(vec![0x04])
    );

    // Unpaired UTF-16 surrogate in the first name.
    let mut bad_name = base.clone();
    let needle = b"d\0i\0r\0\0\0";
    let position = bad_name[start..start + 0x100]
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("first name bytes present")
        + start;
    bad_name[position..position + 2].copy_from_slice(&[0x00, 0xD8]);
    refresh_next_header_crc(&mut bad_name);
    let error = open_with(bad_name, &SevenZLimits::default()).unwrap_err();
    assert!(matches!(error.kind, FormatErrorKind::InvalidHeader(_)));
    assert!(error.to_string().contains("UTF-16LE"));
}

#[test]
fn entry_crc_and_compressed_data_corruption_are_detected() {
    let mut copy = fixture("copy_unencoded.7z");
    // Packed stream 0 (alpha.txt) starts immediately after the signature header.
    copy[32] ^= 0x20;
    let input = BytesInput::new(copy.clone());
    let archive = open(copy);
    let error = archive.read_entry(&input, EntryId(3)).unwrap_err();
    assert_eq!(
        error.kind,
        FormatErrorKind::ChecksumMismatch {
            expected: 0x87E5_160D,
            actual: crc32(&{
                let mut bytes = alpha();
                bytes[0] ^= 0x20;
                bytes
            }),
        }
    );
    assert_eq!(error.entry, Some(EntryId(3)));
    // Other folders remain independently readable.
    assert_eq!(archive.read_entry(&input, EntryId(4)).unwrap(), beta());

    let mut lzma = fixture("lzma2_solid.7z");
    // The main folder's packed stream starts right after the signature header;
    // byte 40 is inside its LZMA2 compressed chunks, while the encoded header
    // sits at the end of the file and remains intact.
    lzma[40] ^= 0x01;
    let input = BytesInput::new(lzma.clone());
    let archive = open(lzma);
    let error = archive.read_entry(&input, EntryId(3)).unwrap_err();
    assert!(
        matches!(
            error.kind,
            FormatErrorKind::ChecksumMismatch { .. }
                | FormatErrorKind::InvalidData(_)
                | FormatErrorKind::LimitExceeded { .. }
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn limits_are_enforced_before_allocation_or_decoding() {
    let copy = fixture("copy_unencoded.7z");
    let expect_limit =
        |result: Result<SevenZArchive, FormatError>, resource: &str, limit: u64| match result {
            Err(FormatError {
                kind:
                    FormatErrorKind::LimitExceeded {
                        resource: actual,
                        limit: actual_limit,
                    },
                ..
            }) => {
                assert_eq!(actual, resource);
                assert_eq!(actual_limit, limit);
            }
            other => panic!("expected limit {resource}={limit}, got {other:?}"),
        };

    expect_limit(
        open_with(
            copy.clone(),
            &SevenZLimits {
                max_header_size: 10,
                ..Default::default()
            },
        ),
        "7z header size",
        10,
    );
    expect_limit(
        open_with(
            copy.clone(),
            &SevenZLimits {
                max_entries: 8,
                ..Default::default()
            },
        ),
        "7z entries",
        8,
    );
    expect_limit(
        open_with(
            copy.clone(),
            &SevenZLimits {
                max_folders: 5,
                ..Default::default()
            },
        ),
        "7z folders",
        5,
    );
    expect_limit(
        open_with(
            copy.clone(),
            &SevenZLimits {
                max_coders_per_folder: 0,
                ..Default::default()
            },
        ),
        "7z coders per folder",
        0,
    );
    expect_limit(
        open_with(
            copy.clone(),
            &SevenZLimits {
                max_pack_streams: 5,
                ..Default::default()
            },
        ),
        "7z packed streams",
        5,
    );
    expect_limit(
        open_with(
            copy.clone(),
            &SevenZLimits {
                max_packed_stream_size: 50,
                ..Default::default()
            },
        ),
        "7z packed stream size",
        50,
    );
    expect_limit(
        open_with(
            copy.clone(),
            &SevenZLimits {
                max_unpacked_size: 100,
                ..Default::default()
            },
        ),
        "7z unpacked size",
        100,
    );

    expect_limit(
        open_with(
            fixture("lzma2_unencoded.7z"),
            &SevenZLimits {
                max_dictionary_size: 4096,
                ..Default::default()
            },
        ),
        "7z LZMA dictionary size",
        4096,
    );
    expect_limit(
        open_with(
            fixture("lzma_unencoded.7z"),
            &SevenZLimits {
                max_dictionary_size: 1024,
                ..Default::default()
            },
        ),
        "7z LZMA dictionary size",
        1024,
    );
    expect_limit(
        open_with(
            fixture("lzma_unencoded.7z"),
            &SevenZLimits {
                max_coder_properties_size: 4,
                ..Default::default()
            },
        ),
        "7z coder properties size",
        4,
    );
    expect_limit(
        open_with(
            fixture("lzma2_encoded.7z"),
            &SevenZLimits {
                max_header_unpacked: 100,
                ..Default::default()
            },
        ),
        "7z unpacked size",
        100,
    );

    let input = BytesInput::new(copy.clone());
    let archive = open_with(
        copy,
        &SevenZLimits {
            max_output_size: 100,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(archive.read_entry(&input, EntryId(3)).unwrap(), alpha());
    assert!(matches!(
        archive.read_entry(&input, EntryId(4)),
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "output",
                limit: 100
            },
            entry: Some(EntryId(4)),
            ..
        })
    ));
    assert!(matches!(
        archive.decode_folder(&input, 1),
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "output",
                limit: 100
            },
            ..
        })
    ));
}

#[test]
fn unknown_entry_and_folder_ids_are_rejected() {
    let bytes = fixture("copy_unencoded.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert!(matches!(
        archive.read_entry(&input, EntryId(99)),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            entry: Some(EntryId(99)),
            ..
        })
    ));
    assert!(matches!(
        archive.decode_folder(&input, 6),
        Err(FormatError {
            kind: FormatErrorKind::InvalidHeader(_),
            ..
        })
    ));
    assert!(matches!(
        archive.decode_folder_with_budget(&input, 0, 51),
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "output",
                limit: 51
            },
            ..
        })
    ));
    assert_eq!(
        archive.decode_folder_with_budget(&input, 0, 52).unwrap(),
        alpha()
    );
}

#[test]
fn decodes_7z_bcj_arm_armthumb_powerpc_sparc_and_delta_filters() {
    let mut arm = Vec::new();
    for i in 0..40u8 {
        arm.extend_from_slice(&[
            i.wrapping_mul(7),
            i.wrapping_mul(3),
            i.wrapping_mul(5),
            0xEB,
        ]);
    }
    let mut armthumb = Vec::new();
    for i in 0..40u8 {
        armthumb.extend_from_slice(&[
            i.wrapping_mul(7),
            0xF0 | (i.wrapping_mul(3) & 7),
            i.wrapping_mul(5),
            0xF8 | (i.wrapping_mul(2) & 7),
        ]);
    }
    let mut powerpc = Vec::new();
    let mut sparc = Vec::new();
    for i in 0..40u32 {
        powerpc.extend_from_slice(&(0x48000000 | ((i * 4 + 1) & 0x03FFFFFC) | 1).to_be_bytes());
        sparc.extend_from_slice(&(0x40000000 | ((i * 4) & 0x3FFFFFFF)).to_be_bytes());
    }
    let delta = b"hello delta filter payload\n".repeat(30);
    for (name, expected) in [
        ("arm.7z", arm),
        ("armthumb.7z", armthumb),
        ("powerpc.7z", powerpc),
        ("sparc.7z", sparc),
        ("delta.7z", delta),
    ] {
        let bytes = fixture(name);
        let input = BytesInput::new(bytes.clone());
        let archive = open(bytes);
        assert_eq!(archive.len(), 1, "{name}");
        assert_eq!(
            archive.read_entry(&input, EntryId(0)).unwrap(),
            expected,
            "{name}"
        );
    }
}

#[test]
fn decodes_7z_bzip2_and_deflate_coders() {
    let payload = b"hello 7z bzip2 coder\n".repeat(60);
    let bytes = fixture("bzip2.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_eq!(archive.read_entry(&input, EntryId(0)).unwrap(), payload);

    let payload = b"hello 7z deflate coder\n".repeat(60);
    let bytes = fixture("deflate.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_eq!(archive.read_entry(&input, EntryId(0)).unwrap(), payload);
}

#[test]
fn decodes_7z_ia64_bcj_filter() {
    let mut expected = Vec::new();
    for i in 0..40u32 {
        let mut bundle = [0u8; 16];
        bundle[0] = 0x10;
        let src = ((i * 13 + 7) & 0xFFFFF) | (((i * 7) & 1) << 20);
        let inst = (5u64 << 37) | (u64::from(src) << 13);
        let raw = (inst << 7) & ((1u64 << 48) - 1);
        bundle[10..16].copy_from_slice(&raw.to_le_bytes()[..6]);
        expected.extend_from_slice(&bundle);
    }
    let bytes = fixture("ia64.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_eq!(archive.read_entry(&input, EntryId(0)).unwrap(), expected);
}

#[test]
fn decodes_7z_zstd_coder() {
    let payload = b"hello 7z zstd coder\n".repeat(60);
    let bytes = fixture("zstd.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_eq!(archive.read_entry(&input, EntryId(0)).unwrap(), payload);
}

fn bcj2_payload() -> Vec<u8> {
    let mut output = Vec::new();
    let mut target = 0u32;
    for i in 0..300u32 {
        output.push(0x90);
        let rel = i.wrapping_mul(37).wrapping_sub(target);
        output.push(0xe8);
        output.extend_from_slice(&rel.to_le_bytes());
        for j in 0..17u32 {
            output.push(((i * 13 + j * 7) % 251) as u8);
        }
        output.push(0xe9);
        let rel2 = (i.wrapping_mul(53) + 7).wrapping_sub(target);
        output.extend_from_slice(&rel2.to_le_bytes());
        for _ in 0..3 {
            output.extend_from_slice(b"The quick brown fox jumps over the lazy dog.\n");
        }
        target = output.len() as u32;
    }
    output
}

#[test]
fn decodes_7z_bcj2_folder_with_four_input_streams() {
    let expected = bcj2_payload();
    assert_eq!(expected.len(), 48_900);
    let bytes = fixture("bcj2.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_eq!(archive.len(), 1);
    assert_eq!(archive.entries()[0].method, Some(SevenZMethod::Bcj2));
    assert_eq!(archive.entries()[0].size, expected.len() as u64);
    assert_eq!(archive.read_entry(&input, EntryId(0)).unwrap(), expected);
    assert_eq!(archive.decode_folder(&input, 0).unwrap(), expected);
    // The budget covers every coder output, including BCJ2's intermediate
    // LZMA2 stream, not just the final folder size.
    assert!(matches!(
        archive.decode_folder_with_budget(&input, 0, expected.len() as u64),
        Err(FormatError {
            kind: FormatErrorKind::LimitExceeded {
                resource: "output",
                ..
            },
            ..
        })
    ));
}

#[test]
fn corrupt_bcj2_fixture_never_panics() {
    let good = fixture("bcj2.7z");
    for cut in 0..good.len() {
        let _ = SevenZArchive::open(
            &BytesInput::new(good[..cut].to_vec()),
            &SevenZLimits::default(),
        );
    }
    for index in (0..good.len()).filter(|index| *index < 64 || index % 64 == 0) {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            let input = BytesInput::new(mutated.clone());
            if let Ok(archive) = SevenZArchive::open(&input, &SevenZLimits::default()) {
                if let Ok(output) = archive.read_entry(&input, EntryId(0)) {
                    assert_eq!(output.len(), 48_900);
                }
            }
        }
    }
}

#[test]
fn decodes_7z_ppmd_folder() {
    let expected_binary: Vec<u8> = (0..2000usize)
        .map(|i| ((i * 37 + 11) & 255) as u8)
        .collect();
    let expected_repeat = b"arcty 7z ppmd fixture line\n".repeat(300);
    let bytes = fixture("ppmd.7z");
    let input = BytesInput::new(bytes.clone());
    let archive = open(bytes);
    assert_eq!(archive.len(), 2);
    assert_eq!(archive.entries()[0].method, Some(SevenZMethod::Ppmd));
    assert_eq!(archive.entries()[1].method, Some(SevenZMethod::Ppmd));
    assert_eq!(
        archive.read_entry(&input, EntryId(0)).unwrap(),
        expected_binary
    );
    assert_eq!(
        archive.read_entry(&input, EntryId(1)).unwrap(),
        expected_repeat
    );
    assert_eq!(archive.decode_folder(&input, 0).unwrap().len(), 10_100);
}

#[test]
fn malformed_ppmd_7z_inputs_never_panic() {
    let good = fixture("ppmd.7z");
    let limits = SevenZLimits::default();
    for cut in 0..good.len() {
        let _ = open_with(good[..cut].to_vec(), &limits);
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            let _ = open_with(mutated, &limits);
        }
    }
}

#[test]
fn decrypts_7z_aes_data_and_header_with_password() {
    let password: Vec<u8> = "secret".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let limits = SevenZLimits {
        password: Some(password),
        ..SevenZLimits::default()
    };
    for name in ["encrypted_data.7z", "encrypted_header.7z"] {
        let bytes = fixture(name);
        let input = BytesInput::new(bytes.clone());
        let archive = open_with(bytes, &limits).unwrap();
        assert_eq!(archive.len(), 2, "{name}");
        assert_eq!(
            archive.read_entry(&input, EntryId(0)).unwrap(),
            alpha(),
            "{name}"
        );
        assert_eq!(
            archive.read_entry(&input, EntryId(1)).unwrap(),
            beta(),
            "{name}"
        );
    }
    let wrong_password: Vec<u8> = "wrong".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let wrong = SevenZLimits {
        password: Some(wrong_password),
        ..SevenZLimits::default()
    };
    let data_bytes = fixture("encrypted_data.7z");
    let data_input = BytesInput::new(data_bytes.clone());
    let archive = open_with(data_bytes, &wrong).unwrap();
    assert!(archive.read_entry(&data_input, EntryId(0)).is_err());
    assert!(open_with(fixture("encrypted_header.7z"), &wrong).is_err());
}
