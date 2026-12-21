use arcty_codecs::lzma::{decompress_lzma_unknown_size, LzmaLimits};

fn decode(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

#[test]
fn decodes_legacy_lzma_with_unknown_size_and_bounds_output() {
    let bytes = decode("5d 00 00 80 00 ff ff ff ff ff ff ff ff 00 34 19 49 ee 8d e9 14 8a 6a a5 d6 b6 a5 f3 27 58 28 b8 bb c7 75 2a 68 2e 63 ff ff ef 39 80 00");
    let properties = &bytes[..5];
    let body = &bytes[13..];
    let out = decompress_lzma_unknown_size(body, properties, LzmaLimits::default()).unwrap();
    assert_eq!(out, b"hello lzma world\n".repeat(20));
    let limited = LzmaLimits {
        max_output_size: 10,
        ..LzmaLimits::default()
    };
    assert!(decompress_lzma_unknown_size(body, properties, limited).is_err());
}
