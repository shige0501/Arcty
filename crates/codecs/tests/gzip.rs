#![cfg(feature = "deflate")]

use arcty_codecs::crc32::crc32;
use arcty_codecs::{gunzip, gunzip_with_info, CodecError, GzipError, GzipPhase};

const SIMPLE: &str = "1f8b08000000000000ffcb48cdc9c95748afca2ce00200397c63560b000000";
const ALL_HEADERS: &str = "1f8b081f78563412020308004142020078795a5a706174682f6e616d652e747874006120636f6d6d656e740080572b48acccc94f4c5128cf2cc950482d4b2daa54c82f28c9cccf4bcc51c8484d4c492d5248cb4ccd49e10200c302b37f29000000";
const EMPTY: &str = "1f8b08000000000000ff03000000000000000000";
// Raw DEFLATE stream produced by zlib for the payload generated in
// `dynamic_payload`. Its first byte selects a dynamic-Huffman final block.
const DYNAMIC_DEFLATE: &str = "3d91418e83300c45f79cc2178814db491c1f276d11a08182da225573fa7120c30e39c1ffbf97326f637188f019fb4f7121c3ba4cf7d7fa741815b6f7e43804f8ad67c9333c77a79c601b27871c181efd6c279829c05c96dba3386251f894ddb1f7196ef54716dbdf4d6bdd1f7286d7b8bac8ac16d50fb69752807a4f28f1159fd972ee96a32133f4d664b66952a91d5095606f33bb88309465a9f5fd55243159ea7b1a6c2e8a04e540d528024717646f840688440769f4363848553c7c2ddafb78b2a297ab03937a58761763908354b264e8ce0624097ecab6d5af181baa8938c3453936d389f462e560b56b8344914fd98ab6c84809d3a93b9ad8a63b7326e81aa63d53385a9859397d678aa121a67fdde4b9e9ce62eefe00";

fn from_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn stored_deflate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
        return out;
    }
    let chunks: Vec<&[u8]> = data.chunks(65_535).collect();
    for (index, chunk) in chunks.iter().enumerate() {
        let final_block = index + 1 == chunks.len();
        out.push(u8::from(final_block));
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

#[derive(Default)]
struct HeaderOptions<'a> {
    extra: Option<&'a [u8]>,
    name: Option<&'a [u8]>,
    comment: Option<&'a [u8]>,
    fhcrc: bool,
    ftext: bool,
    mtime: u32,
    xfl: u8,
    os: u8,
}

fn member_with(data: &[u8], options: &HeaderOptions<'_>) -> Vec<u8> {
    let mut flags = 0u8;
    if options.ftext {
        flags |= 0x01;
    }
    if options.fhcrc {
        flags |= 0x02;
    }
    if options.extra.is_some() {
        flags |= 0x04;
    }
    if options.name.is_some() {
        flags |= 0x08;
    }
    if options.comment.is_some() {
        flags |= 0x10;
    }
    let mut out = vec![0x1F, 0x8B, 8, flags];
    out.extend_from_slice(&options.mtime.to_le_bytes());
    out.push(options.xfl);
    out.push(options.os);
    if let Some(extra) = options.extra {
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(extra);
    }
    if let Some(name) = options.name {
        out.extend_from_slice(name);
        out.push(0);
    }
    if let Some(comment) = options.comment {
        out.extend_from_slice(comment);
        out.push(0);
    }
    if options.fhcrc {
        let header_crc = crc32(&out) as u16;
        out.extend_from_slice(&header_crc.to_le_bytes());
    }
    out.extend_from_slice(&stored_deflate(data));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn member(data: &[u8]) -> Vec<u8> {
    member_with(data, &HeaderOptions::default())
}

fn dynamic_payload() -> Vec<u8> {
    let words = [
        "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "iota", "kappa",
        "lambda", "mu", "nu", "xi", "omicron", "pi", "rho", "sigma", "tau", "upsilon", "phi",
        "chi", "psi", "omega",
    ];
    let mut payload = Vec::new();
    for index in 0..50usize {
        payload.extend_from_slice(words[(index * 7 + index / 3) % words.len()].as_bytes());
        payload.push(b'-');
        payload.extend_from_slice(((index * index * 37 + 11) % 10_007).to_string().as_bytes());
        payload.push(b' ');
        if index % 11 == 10 {
            payload.push(b'\n');
        }
    }
    payload
}

#[test]
fn decodes_known_gzip_fixture_and_returns_no_partial_output() {
    let input = from_hex(SIMPLE);
    let expected = b"hello gzip\n";
    assert_eq!(gunzip(&input, expected.len() as u64).unwrap(), expected);
    assert_eq!(gunzip(&input, u64::MAX).unwrap(), expected);
    let info = gunzip_with_info(&input, expected.len() as u64).unwrap();
    assert_eq!(info.data, expected);
    assert_eq!(info.members, 1);
    assert_eq!(info.first_name, None);

    for limit in 0..expected.len() as u64 {
        let error = gunzip(&input, limit).unwrap_err();
        assert!(
            matches!(
                error,
                GzipError::OutputLimitExceeded {
                    limit: reported,
                    produced,
                    ..
                } if reported == limit && produced <= limit
            ),
            "limit {limit}: {error:?}"
        );
    }
}

#[test]
fn decodes_all_optional_header_fields_and_ignores_metadata() {
    let input = from_hex(ALL_HEADERS);
    let expected = b"payload with every optional header field\n";
    let info = gunzip_with_info(&input, 1024).unwrap();
    assert_eq!(info.data, expected);
    assert_eq!(info.members, 1);
    assert_eq!(info.first_name.as_deref(), Some(&b"path/name.txt"[..]));

    let options = HeaderOptions {
        extra: Some(b"anything at all"),
        name: Some(b"name"),
        comment: Some(b"comment"),
        fhcrc: true,
        ftext: true,
        mtime: 0xDEAD_BEEF,
        xfl: 4,
        os: 11,
    };
    let built = member_with(b"metadata does not change the payload", &options);
    let info = gunzip_with_info(&built, 1024).unwrap();
    assert_eq!(info.data, b"metadata does not change the payload");
    assert_eq!(info.first_name.as_deref(), Some(&b"name"[..]));
}

#[test]
fn decodes_dynamic_huffman_payload_from_zlib_fixture() {
    let payload = dynamic_payload();
    assert_eq!(payload.len(), 503);
    assert_eq!(crc32(&payload), 0x7889_069A);
    let mut input = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF];
    input.extend_from_slice(&from_hex(DYNAMIC_DEFLATE));
    input.extend_from_slice(&crc32(&payload).to_le_bytes());
    input.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    assert_eq!((input[10] >> 1) & 3, 2, "fixture must use dynamic Huffman");
    assert_eq!(gunzip(&input, payload.len() as u64).unwrap(), payload);
    assert!(matches!(
        gunzip(&input, payload.len() as u64 - 1),
        Err(GzipError::OutputLimitExceeded { .. })
    ));
}

#[test]
fn rejects_invalid_header_fields_and_truncated_fixed_headers() {
    let simple = from_hex(SIMPLE);
    assert!(matches!(
        gunzip(&[], 10),
        Err(GzipError::UnexpectedEof {
            offset: 0,
            phase: GzipPhase::Header
        })
    ));
    for length in 0..10 {
        let error = gunzip(&simple[..length], 10).unwrap_err();
        assert!(
            matches!(
                error,
                GzipError::UnexpectedEof {
                    offset,
                    phase: GzipPhase::Header
                } if offset == length
            ),
            "length {length}: {error:?}"
        );
    }

    let mut bad_magic = simple.clone();
    bad_magic[0] = 0;
    assert!(matches!(
        gunzip(&bad_magic, 10),
        Err(GzipError::InvalidHeader { offset: 0, .. })
    ));
    let mut bad_magic = simple.clone();
    bad_magic[1] = 0;
    assert!(matches!(
        gunzip(&bad_magic, 10),
        Err(GzipError::InvalidHeader { offset: 0, .. })
    ));

    let mut bad_method = simple.clone();
    bad_method[2] = 9;
    assert!(matches!(
        gunzip(&bad_method, 10),
        Err(GzipError::UnsupportedMethod {
            offset: 2,
            method: 9
        })
    ));
    for method in [0u8, 1, 7, 255] {
        let mut bad_method = simple.clone();
        bad_method[2] = method;
        assert!(matches!(
            gunzip(&bad_method, 10),
            Err(GzipError::UnsupportedMethod { offset: 2, method: actual }) if actual == method
        ));
    }

    for bit in [0x20u8, 0x40, 0x80] {
        let mut reserved = simple.clone();
        reserved[3] |= bit;
        assert!(matches!(
            gunzip(&reserved, 10),
            Err(GzipError::InvalidHeader { offset: 3, .. })
        ));
    }
}

#[test]
fn rejects_truncation_inside_every_optional_header_field() {
    let options = HeaderOptions {
        extra: Some(b"AB\x02\x00xyZZ"),
        name: Some(b"path/name.txt"),
        comment: Some(b"a comment"),
        fhcrc: true,
        ftext: false,
        mtime: 1,
        xfl: 0,
        os: 3,
    };
    let complete = member_with(b"body", &options);
    let header_len = complete.len() - stored_deflate(b"body").len() - 8;
    assert!(header_len > 10);
    for cut in 0..header_len {
        let error = gunzip(&complete[..cut], 100).unwrap_err();
        assert!(
            matches!(
                error,
                GzipError::UnexpectedEof {
                    offset,
                    phase: GzipPhase::Header
                } if offset == cut
            ),
            "cut {cut} of {header_len}: {error:?}"
        );
    }
    assert_eq!(gunzip(&complete, 100).unwrap(), b"body");

    // A declared extra length longer than the remaining header bytes.
    let mut short_extra = vec![0x1F, 0x8B, 8, 0x04, 0, 0, 0, 0, 0, 3, 5, 0, 1, 2];
    assert!(matches!(
        gunzip(&short_extra, 10),
        Err(GzipError::UnexpectedEof {
            phase: GzipPhase::Header,
            ..
        })
    ));
    short_extra.truncate(11);
    assert!(matches!(
        gunzip(&short_extra, 10),
        Err(GzipError::UnexpectedEof {
            phase: GzipPhase::Header,
            ..
        })
    ));
}

#[test]
fn validates_fhcrc_against_every_header_byte() {
    let options = HeaderOptions {
        extra: Some(b"extra"),
        name: Some(b"name.txt"),
        comment: Some(b"comment"),
        fhcrc: true,
        ..HeaderOptions::default()
    };
    let valid = member_with(b"data", &options);
    let header_len = valid.len() - stored_deflate(b"data").len() - 8;
    assert_eq!(gunzip(&valid, 10).unwrap(), b"data");

    let mut bad_stored = valid.clone();
    bad_stored[header_len - 1] ^= 0x01;
    match gunzip(&bad_stored, 10).unwrap_err() {
        GzipError::HeaderCrcMismatch {
            offset,
            expected,
            actual,
        } => {
            assert_eq!(offset, header_len - 2);
            assert_ne!(expected, actual);
            assert_eq!(
                expected,
                u16::from_le_bytes([bad_stored[header_len - 2], bad_stored[header_len - 1]])
            );
            assert_eq!(actual, crc32(&valid[..header_len - 2]) as u16);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Changing a covered byte (the name) without updating FHCRC must fail.
    let name_position = valid
        .windows(8)
        .position(|window| window == b"name.txt")
        .unwrap();
    let mut bad_covered = valid.clone();
    bad_covered[name_position] = b'N';
    assert!(matches!(
        gunzip(&bad_covered, 10),
        Err(GzipError::HeaderCrcMismatch { .. })
    ));

    // Changing MTIME is also covered by FHCRC.
    let mut bad_mtime = valid.clone();
    bad_mtime[4] ^= 0xFF;
    assert!(matches!(
        gunzip(&bad_mtime, 10),
        Err(GzipError::HeaderCrcMismatch { .. })
    ));
}

#[test]
fn rejects_truncated_deflate_streams_and_trailers() {
    let simple = from_hex(SIMPLE);
    let header_len = 10;
    let deflate_len = simple.len() - header_len - 8;
    assert_eq!(deflate_len, 13);
    for cut in header_len..header_len + deflate_len {
        let error = gunzip(&simple[..cut], 100).unwrap_err();
        assert!(
            matches!(
                error,
                GzipError::Deflate {
                    offset: 10,
                    source: CodecError::UnexpectedEof
                }
            ),
            "cut {cut}: {error:?}"
        );
    }
    for cut in header_len + deflate_len..simple.len() {
        let error = gunzip(&simple[..cut], 100).unwrap_err();
        assert!(
            matches!(
                error,
                GzipError::UnexpectedEof {
                    offset,
                    phase: GzipPhase::Trailer
                } if offset == cut
            ),
            "cut {cut}: {error:?}"
        );
    }
}

#[test]
fn rejects_crc32_and_isize_mismatches_with_member_index() {
    let simple = from_hex(SIMPLE);
    let crc_position = simple.len() - 8;
    let size_position = simple.len() - 4;

    let mut bad_crc = simple.clone();
    bad_crc[crc_position] ^= 0x01;
    let expected_crc =
        u32::from_le_bytes(bad_crc[crc_position..crc_position + 4].try_into().unwrap());
    match gunzip(&bad_crc, 100).unwrap_err() {
        GzipError::CrcMismatch {
            member,
            expected,
            actual,
        } => {
            assert_eq!(member, 0);
            assert_eq!(expected, expected_crc);
            assert_eq!(actual, crc32(b"hello gzip\n"));
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let mut bad_size = simple.clone();
    bad_size[size_position] ^= 0x01;
    assert!(matches!(
        gunzip(&bad_size, 100),
        Err(GzipError::SizeMismatch {
            member: 0,
            expected: 10,
            actual: 11
        })
    ));

    // CRC is checked before ISIZE when both trailer fields are corrupt.
    let mut both = bad_size;
    both[crc_position] ^= 0x01;
    assert!(matches!(
        gunzip(&both, 100),
        Err(GzipError::CrcMismatch { member: 0, .. })
    ));

    // Errors in later concatenated members report their zero-based index.
    let mut concatenated = member(b"first");
    concatenated.extend_from_slice(&member(b"second"));
    let second_crc = concatenated.len() - 8;
    concatenated[second_crc] ^= 0x80;
    assert!(matches!(
        gunzip(&concatenated, 100),
        Err(GzipError::CrcMismatch { member: 1, .. })
    ));
    let mut concatenated = member(b"first");
    concatenated.extend_from_slice(&member(b"second"));
    let second_size = concatenated.len() - 4;
    concatenated[second_size] ^= 0x01;
    assert!(matches!(
        gunzip(&concatenated, 100),
        Err(GzipError::SizeMismatch {
            member: 1,
            expected: 7,
            actual: 6
        })
    ));
}

#[test]
fn decodes_concatenated_and_empty_members_and_tracks_first_name() {
    let empty = from_hex(EMPTY);
    let empty_info = gunzip_with_info(&empty, 0).unwrap();
    assert!(empty_info.data.is_empty());
    assert_eq!(empty_info.members, 1);

    let mut concatenated = Vec::new();
    concatenated.extend_from_slice(&member_with(
        b"first member\n",
        &HeaderOptions {
            name: Some(b"one.txt"),
            ..HeaderOptions::default()
        },
    ));
    concatenated.extend_from_slice(&empty);
    concatenated.extend_from_slice(&member_with(
        b"second member\n",
        &HeaderOptions {
            name: Some(b"two.txt"),
            ..HeaderOptions::default()
        },
    ));
    let info = gunzip_with_info(&concatenated, 1024).unwrap();
    assert_eq!(info.data, b"first member\nsecond member\n");
    assert_eq!(info.members, 3);
    assert_eq!(info.first_name.as_deref(), Some(&b"one.txt"[..]));

    let mut unnamed_first = member(b"one");
    unnamed_first.extend_from_slice(&member_with(
        b"two",
        &HeaderOptions {
            name: Some(b"later.txt"),
            ..HeaderOptions::default()
        },
    ));
    let info = gunzip_with_info(&unnamed_first, 1024).unwrap();
    assert_eq!(info.first_name, None);
    assert_eq!(info.members, 2);

    let raw_name = HeaderOptions {
        name: Some(&[0xFF, b'a', 0x80]),
        ..HeaderOptions::default()
    };
    let info = gunzip_with_info(&member_with(b"raw", &raw_name), 1024).unwrap();
    assert_eq!(info.first_name.as_deref(), Some(&[0xFF, b'a', 0x80][..]));

    let empty_name = HeaderOptions {
        name: Some(b""),
        ..HeaderOptions::default()
    };
    let info = gunzip_with_info(&member_with(b"empty name", &empty_name), 1024).unwrap();
    assert_eq!(info.first_name.as_deref(), Some(&b""[..]));
}

#[test]
fn output_limit_is_cumulative_across_members_and_checked_before_growth() {
    let mut concatenated = member(b"12345");
    concatenated.extend_from_slice(&member(b"678901"));
    let info = gunzip_with_info(&concatenated, 11).unwrap();
    assert_eq!(info.data, b"12345678901");
    assert_eq!(info.members, 2);

    for limit in 0..11 {
        let error = gunzip(&concatenated, limit).unwrap_err();
        match error {
            GzipError::OutputLimitExceeded {
                limit: reported,
                produced,
                requested,
            } => {
                assert_eq!(reported, limit);
                assert!(produced <= limit, "limit {limit}, produced {produced}");
                assert!(requested > 0);
            }
            other => panic!("limit {limit}: unexpected error {other:?}"),
        }
    }

    // A first member that exactly fills the budget can be followed by an
    // empty member; a non-empty second member must fail before any growth.
    let mut exact_then_empty = member(b"12345");
    exact_then_empty.extend_from_slice(&from_hex(EMPTY));
    let info = gunzip_with_info(&exact_then_empty, 5).unwrap();
    assert_eq!(info.data, b"12345");
    assert_eq!(info.members, 2);

    let mut exact_then_more = member(b"12345");
    exact_then_more.extend_from_slice(&member(b"6"));
    assert!(matches!(
        gunzip(&exact_then_more, 5),
        Err(GzipError::OutputLimitExceeded {
            limit: 5,
            produced: 5,
            requested: 1
        })
    ));

    let single = member(b"abc");
    assert!(matches!(
        gunzip(&single, 2),
        Err(GzipError::OutputLimitExceeded { limit: 2, .. })
    ));
}

#[test]
fn rejects_trailing_garbage_and_incomplete_next_headers() {
    let base = member(b"ok");
    for garbage in [
        &b"\0"[..],
        &b"\0\0\0"[..],
        b"garbage",
        b"\x1f\x00",
        b"\x1f\x8b\x09\x00\0\0\0\0\0\xff",
    ] {
        let mut input = base.clone();
        let offset = input.len();
        input.extend_from_slice(garbage);
        let error = gunzip(&input, 100).unwrap_err();
        if garbage.starts_with(&[0x1F, 0x8B, 9]) {
            assert!(
                matches!(
                    error,
                    GzipError::UnsupportedMethod {
                        offset: actual,
                        method: 9
                    } if actual == offset + 2
                ),
                "{garbage:?}: {error:?}"
            );
        } else {
            assert!(
                matches!(error, GzipError::TrailingData { offset: actual } if actual == offset),
                "{garbage:?}: {error:?}"
            );
        }
    }

    for tail in [
        &b"\x1f"[..],
        &b"\x1f\x8b"[..],
        &b"\x1f\x8b\x08"[..],
        &b"\x1f\x8b\x08\x00\0\0\0"[..],
    ] {
        let mut input = base.clone();
        input.extend_from_slice(tail);
        let error = gunzip(&input, 100).unwrap_err();
        assert!(
            matches!(
                error,
                GzipError::UnexpectedEof {
                    offset,
                    phase: GzipPhase::Header
                } if offset == input.len()
            ),
            "{tail:?}: {error:?}"
        );
    }
}

#[test]
fn wraps_invalid_deflate_errors_with_stream_offset() {
    let mut input = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF];
    input.push(0x07); // BFINAL=1, BTYPE=3 (reserved)
    input.extend_from_slice(&[0u8; 8]);
    let error = gunzip(&input, 100).unwrap_err();
    assert!(matches!(
        error,
        GzipError::Deflate {
            offset: 10,
            source: CodecError::InvalidBlockType(3)
        }
    ));
    assert!(std::error::Error::source(&error).is_some());

    // Stored-block LEN/NLEN mismatch is surfaced as the underlying codec error.
    let mut bad_stored = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF];
    bad_stored.extend_from_slice(&[0x01, 0x05, 0x00, 0x00, 0x00, b'h', b'i']);
    bad_stored.extend_from_slice(&[0u8; 8]);
    assert!(matches!(
        gunzip(&bad_stored, 100),
        Err(GzipError::Deflate {
            offset: 10,
            source: CodecError::StoredLengthMismatch { .. }
        })
    ));
}

#[test]
fn every_truncation_of_a_valid_member_is_rejected_without_panicking() {
    let options = HeaderOptions {
        extra: Some(b"extra"),
        name: Some(b"name.txt"),
        comment: Some(b"comment"),
        fhcrc: true,
        ftext: true,
        mtime: 123,
        xfl: 2,
        os: 7,
    };
    let complete = member_with(b"some payload bytes for truncation checks", &options);
    for cut in 0..complete.len() {
        let result = gunzip(&complete[..cut], 1_000);
        assert!(result.is_err(), "cut {cut} unexpectedly succeeded");
    }
    assert_eq!(
        gunzip(&complete, 1_000).unwrap(),
        b"some payload bytes for truncation checks"
    );

    // Every single-byte mutation of a valid member must either fail or, if it
    // only touches ignored header metadata, still decode to the same payload.
    let expected = b"some payload bytes for truncation checks";
    for index in 0..complete.len() {
        let mut mutated = complete.clone();
        mutated[index] ^= 0x01;
        if let Ok(data) = gunzip(&mutated, 1_000) {
            assert_eq!(data, expected, "mutation at {index}");
        }
    }
}

#[test]
fn reader_streaming_matches_slice_decoder_for_concatenated_members() {
    use arcty_codecs::gunzip_reader_to_sink;
    use std::io::Read;
    struct Chunked<'a> {
        data: &'a [u8],
        pos: usize,
    }
    impl Read for Chunked<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(3).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    let mut input = member(b"first member\n");
    input.extend_from_slice(&member(b"second member\n"));
    let expected = gunzip_with_info(&input, 4096).unwrap().data;
    let mut output = Vec::new();
    let info = gunzip_reader_to_sink(
        Chunked {
            data: &input,
            pos: 0,
        },
        4096,
        &mut |chunk| {
            output.extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(info.members, 2);
    assert_eq!(output, expected);
    assert!(gunzip_reader_to_sink(
        Chunked {
            data: &input,
            pos: 0
        },
        5,
        &mut |_| Ok(())
    )
    .is_err());
}
