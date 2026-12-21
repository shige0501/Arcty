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
