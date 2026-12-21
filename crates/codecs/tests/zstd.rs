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
