use arcty_codecs::zstd::{decompress_zstd, decompress_zstd_to_sink, ZstdError};

fn decode(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

#[test]
fn decodes_zstd_reference_stream_and_limits() {
    let bytes = decode("28 b5 2f fd 04 58 c5 00 00 88 68 65 6c 6c 6f 20 7a 73 74 64 20 77 6f 72 6c 64 0a 01 00 81 48 9d 4b 35 3c fc 3a");
    let expected = b"hello zstd world\n".repeat(20);
    assert_eq!(decompress_zstd(&bytes, 4096).unwrap(), expected);
    let mut streamed = Vec::new();
    decompress_zstd_to_sink(&bytes, 4096, &mut |chunk| {
        streamed.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(streamed, expected);
    assert!(matches!(
        decompress_zstd(&bytes, 10),
        Err(ZstdError::OutputLimitExceeded { .. })
    ));
    assert!(matches!(
        decompress_zstd(&bytes[..bytes.len() - 1], 4096),
        Err(ZstdError::Decode(_))
    ));
    assert!(matches!(
        decompress_zstd(&[], 4096),
        Err(ZstdError::Decode(_))
    ));
}

#[test]
fn malformed_and_truncated_zstd_inputs_never_panic() {
    let good = decode("28 b5 2f fd 04 58 c5 00 00 88 68 65 6c 6c 6f 20 7a 73 74 64 20 77 6f 72 6c 64 0a 01 00 81 48 9d 4b 35 3c fc 3a");
    let limit = 1024u64;
    for length in 0..good.len() {
        if let Ok(out) = decompress_zstd(&good[..length], limit) {
            assert!(out.len() as u64 <= limit);
        }
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            if let Ok(out) = decompress_zstd(&mutated, limit) {
                assert!(out.len() as u64 <= limit);
            }
        }
    }
}

#[test]
fn decodes_concatenated_zstd_frames() {
    let hex = "28 b5 2f fd 04 58 89 00 00 66 69 72 73 74 20 7a 73 74 64 20 66 72 61 6d 65 0a 91 63 4d b1 28 b5 2f fd 04 58 91 00 00 73 65 63 6f 6e 64 20 7a 73 74 64 20 66 72 61 6d 65 0a f9 f6 f8 e7";
    let bytes = decode(hex);
    assert_eq!(
        decompress_zstd(&bytes, 1024).unwrap(),
        b"first zstd frame\nsecond zstd frame\n"
    );
}

#[test]
fn decodes_zstd_with_dictionary_and_requires_it() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let dict = std::fs::read(base.join("dict")).unwrap();
    let compressed = std::fs::read(base.join("dict_payload.zst")).unwrap();
    let expected = b"dictionary payload from zstd with dictionary\n".repeat(20);
    assert_eq!(
        arcty_codecs::zstd::decompress_zstd_with_dictionary(&compressed, 4096, &dict).unwrap(),
        expected
    );
    assert!(decompress_zstd(&compressed, 4096).is_err());
}

#[test]
fn malformed_dictionary_compressed_zstd_never_panics() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let dict = std::fs::read(base.join("dict")).unwrap();
    let good = std::fs::read(base.join("dict_payload.zst")).unwrap();
    let limit = 4096u64;
    for length in 0..good.len() {
        let _ = arcty_codecs::zstd::decompress_zstd_with_dictionary(&good[..length], limit, &dict);
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            let _ = arcty_codecs::zstd::decompress_zstd_with_dictionary(&mutated, limit, &dict);
        }
    }
}

#[test]
fn reader_streaming_matches_slice_for_frames_and_dictionary() {
    use arcty_codecs::zstd::decompress_zstd_reader_to_sink;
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
            let n = buf.len().min(5).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let dict = std::fs::read(base.join("dict")).unwrap();
    let good = std::fs::read(base.join("dict_payload.zst")).unwrap();
    let mut output = Vec::new();
    decompress_zstd_reader_to_sink(
        Chunked {
            data: &good,
            pos: 0,
        },
        4096,
        Some(&dict),
        &mut |chunk| {
            output.extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        output,
        b"dictionary payload from zstd with dictionary\n".repeat(20)
    );
    let two = decode("28 b5 2f fd 04 58 89 00 00 66 69 72 73 74 20 7a 73 74 64 20 66 72 61 6d 65 0a 91 63 4d b1 28 b5 2f fd 04 58 91 00 00 73 65 63 6f 6e 64 20 7a 73 74 64 20 66 72 61 6d 65 0a f9 f6 f8 e7");
    let mut concatenated = Vec::new();
    decompress_zstd_reader_to_sink(Chunked { data: &two, pos: 0 }, 1024, None, &mut |chunk| {
        concatenated.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(concatenated, b"first zstd frame\nsecond zstd frame\n");
}

#[test]
fn malformed_reader_zstd_inputs_never_panic() {
    use arcty_codecs::zstd::decompress_zstd_reader_to_sink;
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let dict = std::fs::read(base.join("dict")).unwrap();
    let good = std::fs::read(base.join("dict_payload.zst")).unwrap();
    for length in 0..good.len() {
        let _ = decompress_zstd_reader_to_sink(&good[..length], 4096, Some(&dict), &mut |_| Ok(()));
        let _ = decompress_zstd_reader_to_sink(&good[..length], 4096, None, &mut |_| Ok(()));
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            let _ =
                decompress_zstd_reader_to_sink(&mutated[..], 4096, Some(&dict), &mut |_| Ok(()));
        }
    }
}

#[test]
fn invalid_zstd_dictionaries_fail_without_panicking() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let good = std::fs::read(base.join("dict_payload.zst")).unwrap();
    for bad in [&b""[..], &b"not a dictionary"[..], &[0u8; 8][..]] {
        assert!(arcty_codecs::zstd::decompress_zstd_with_dictionary(&good, 4096, bad).is_err());
        assert!(arcty_codecs::zstd::decompress_zstd_reader_to_sink(
            &good[..],
            4096,
            Some(bad),
            &mut |_| Ok(())
        )
        .is_err());
    }
}

fn raw_dictionary_fixture() -> (Vec<u8>, Vec<u8>) {
    let dictionary =
        b"raw content dictionary phrase: Arcty zstandard history window. 0123456789\n".repeat(70);
    let mut payload = Vec::new();
    for (index, chunk) in dictionary.chunks(128).enumerate() {
        let offset = index * 128;
        payload.extend_from_slice(chunk);
        payload.extend_from_slice(format!("payload marker {offset:03}\n").as_bytes());
    }
    payload.extend_from_slice(&dictionary[..1000]);
    payload.extend_from_slice(b"end of raw dictionary payload\n");
    (dictionary, payload)
}

#[test]
fn decodes_raw_content_dictionary_frames_slice_reader_and_concatenated() {
    use arcty_codecs::zstd::decompress_zstd_reader_to_sink;
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let dictionary = std::fs::read(base.join("raw_dict")).unwrap();
    let compressed = std::fs::read(base.join("raw_dict_payload.zst")).unwrap();
    let (generated_dictionary, expected) = raw_dictionary_fixture();
    assert_eq!(dictionary, generated_dictionary);
    assert!(!dictionary.starts_with(&[0x37, 0xA4, 0x30, 0xEC]));
    assert_eq!(
        arcty_codecs::zstd::decompress_zstd_with_dictionary(
            &compressed,
            expected.len() as u64,
            &dictionary
        )
        .unwrap(),
        expected
    );
    // The frame does not carry the raw dictionary, so omitting it fails.
    assert!(decompress_zstd(&compressed, expected.len() as u64).is_err());
    assert!(matches!(
        arcty_codecs::zstd::decompress_zstd_with_dictionary(
            &compressed,
            expected.len() as u64 - 1,
            &dictionary
        ),
        Err(arcty_codecs::zstd::ZstdError::OutputLimitExceeded { .. })
    ));
    let mut output = Vec::new();
    decompress_zstd_reader_to_sink(
        &compressed[..],
        expected.len() as u64,
        Some(&dictionary),
        &mut |chunk| {
            output.extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(output, expected);
    // Two concatenated raw-dictionary frames exercise the parallel frame path.
    let mut concatenated = compressed.clone();
    concatenated.extend_from_slice(&compressed);
    let doubled = arcty_codecs::zstd::decompress_zstd_with_dictionary(
        &concatenated,
        expected.len() as u64 * 2,
        &dictionary,
    )
    .unwrap();
    let mut expected_double = expected.clone();
    expected_double.extend_from_slice(&expected);
    assert_eq!(doubled, expected_double);
}

#[test]
fn corrupt_raw_dictionary_frames_never_panic() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus/zstd");
    let dictionary = std::fs::read(base.join("raw_dict")).unwrap();
    let good = std::fs::read(base.join("raw_dict_payload.zst")).unwrap();
    let limit = 7022u64;
    for length in 0..good.len() {
        let _ = arcty_codecs::zstd::decompress_zstd_with_dictionary(
            &good[..length],
            limit,
            &dictionary,
        );
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            if let Ok(output) =
                arcty_codecs::zstd::decompress_zstd_with_dictionary(&mutated, limit, &dictionary)
            {
                assert!(output.len() as u64 <= limit);
            }
        }
    }
}

fn raw_rle_frame(with_checksum: bool) -> (Vec<u8>, Vec<u8>) {
    let mut frame = vec![
        0x28,
        0xb5,
        0x2f,
        0xfd,
        if with_checksum { 0x04 } else { 0x00 },
        0x00,
    ];
    frame.extend_from_slice(&[0x20, 0x00, 0x00, 1, 2, 3, 4]);
    frame.extend_from_slice(&[0x2a, 0x00, 0x00, 0xaa]);
    frame.extend_from_slice(&[0x19, 0x00, 0x00, 5, 6, 7]);
    let expected = vec![1, 2, 3, 4, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 5, 6, 7];
    if with_checksum {
        use std::hash::Hasher as _;
        let mut hasher = twox_hash::XxHash64::with_seed(0);
        hasher.write(&expected);
        let checksum = (hasher.finish() as u32).to_le_bytes();
        frame.extend_from_slice(&checksum);
    }
    (frame, expected)
}

#[test]
fn decodes_parallel_raw_rle_frame_and_checksum() {
    let (frame, expected) = raw_rle_frame(true);
    assert_eq!(decompress_zstd(&frame, 100).unwrap(), expected);
    let mut streamed = Vec::new();
    decompress_zstd_to_sink(&frame, 100, &mut |chunk| {
        streamed.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(streamed, expected);
    let mut bad = frame.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    assert!(matches!(
        decompress_zstd(&bad, 100),
        Err(ZstdError::Decode(_))
    ));
    assert!(matches!(
        decompress_zstd(&frame, 5),
        Err(ZstdError::OutputLimitExceeded { .. })
    ));
    assert!(matches!(
        decompress_zstd_to_sink(&frame, 100, &mut |_| Err("sink full".to_owned())),
        Err(ZstdError::Sink(_))
    ));
    let (no_checksum, expected) = raw_rle_frame(false);
    assert_eq!(decompress_zstd(&no_checksum, 100).unwrap(), expected);
}
