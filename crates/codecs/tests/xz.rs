use arcty_codecs::xz::{decompress_xz, decompress_xz_to_sink, XzError};

fn decode(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

const CRC64: &str = "fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 00 21 01 16 00 00 00 74 2f e5 a3 e0 01 2b 00 17 5d 00 34 19 49 ee 8d e9 17 d0 b4 0e 4d 09 64 16 eb d0 28 ec 2b f6 e9 00 00 00 00 d8 c1 8b 3f cd bb fc f0 00 01 33 ac 02 00 00 00 c2 1b 65 5e b1 c4 67 fb 02 00 00 00 00 04 59 5a";
const CRC32: &str = "fd 37 7a 58 5a 00 00 01 69 22 de 36 02 00 21 01 16 00 00 00 74 2f e5 a3 e0 01 2b 00 17 5d 00 34 19 49 ee 8d e9 17 d0 b4 0e 4d 09 64 16 eb d0 28 ec 2b f6 e9 00 00 00 00 9a b1 d7 f1 00 01 2f ac 02 00 00 00 22 d9 71 2a 3e 30 0d 8b 02 00 00 00 00 01 59 5a";
const NONE: &str = "fd 37 7a 58 5a 00 00 00 ff 12 d9 41 02 00 21 01 16 00 00 00 74 2f e5 a3 e0 01 2b 00 17 5d 00 34 19 49 ee 8d e9 17 d0 b4 0e 4d 09 64 16 eb d0 28 ec 2b f6 e9 00 00 00 00 00 01 2b ac 02 00 00 00 34 9b e0 b1 a8 00 0a fc 02 00 00 00 00 00 59 5a";
const PAYLOAD_LEN: usize = 300;

const PAYLOAD: &[u8] = b"hello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\nhello xz world\n";

#[test]
fn decodes_reference_crc64_crc32_and_none_streams() {
    for hex in [CRC64, CRC32, NONE] {
        let bytes = decode(hex);
        let out = decompress_xz(&bytes, 1024).unwrap();
        assert_eq!(out.len(), PAYLOAD_LEN);
        assert_eq!(out, PAYLOAD);
        let mut streamed = Vec::new();
        let written = decompress_xz_to_sink(&bytes, 1024, &mut |chunk| {
            streamed.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        assert_eq!(written as usize, PAYLOAD_LEN);
        assert_eq!(streamed, PAYLOAD);
    }
}

#[test]
fn rejects_bad_crc_truncation_and_output_limit() {
    let mut bytes = decode(CRC32);
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    assert!(matches!(
        decompress_xz(&bytes, 1024),
        Err(XzError::ChecksumMismatch { .. }) | Err(XzError::InvalidHeader(_))
    ));
    let good = decode(CRC32);
    let truncated = decompress_xz(&good[..good.len() - 3], 1024).unwrap_err();
    assert!(
        matches!(
            truncated,
            XzError::Truncated
                | XzError::InvalidData(_)
                | XzError::InvalidHeader(_)
                | XzError::ChecksumMismatch { .. }
        ),
        "{truncated:?}"
    );
    assert!(matches!(
        decompress_xz(&good, 10),
        Err(XzError::OutputLimitExceeded { .. })
    ));
}

#[test]
fn decodes_sha256_check_and_rejects_corruption() {
    let bytes = decode("fd 37 7a 58 5a 00 00 0a e1 fb 0c a1 02 00 21 01 16 00 00 00 74 2f e5 a3 e0 01 2b 00 17 5d 00 34 19 49 ee 8d e9 17 d0 b4 0e 4d 09 64 16 eb d0 28 ec 2b f6 e9 00 00 00 00 42 49 4b cf 0d fb 87 95 01 b6 e3 38 7a 33 d8 19 e1 0f 74 9d 5c 36 c7 d4 1a bb 04 2d bb 93 4d 2a 00 01 4b ac 02 00 00 00 6e 94 14 b9 b6 e9 df 1c 02 00 00 00 00 0a 59 5a");
    assert_eq!(decompress_xz(&bytes, 1024).unwrap(), PAYLOAD);
    let mut bad = bytes.clone();
    let idx = bad.len() - 28;
    bad[idx] ^= 0xFF;
    assert!(matches!(
        decompress_xz(&bad, 1024),
        Err(XzError::InvalidData(_))
    ));
}

#[test]
fn decodes_delta_lzma2_filter_chains() {
    let delta1 = decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 01 03 01 00 21 01 16 79 20 c4 ee e0 01 2b 00 19 5d 00 34 3f 3c e0 00 21 95 0c 6c 51 07 68 11 61 79 14 0e a8 07 42 e1 3f f6 80 00 00 00 00 00 d8 c1 8b 3f cd bb fc f0 00 01 35 ac 02 00 00 00 df f8 3c 88 b1 c4 67 fb 02 00 00 00 00 04 59 5a");
    let delta4 = decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 01 03 01 03 21 01 16 97 8f 71 fc e0 01 2b 00 1c 5d 00 34 19 49 ee 1c 4b 24 59 09 6b 2c 39 18 65 49 ec a3 82 ce 8a 7a 75 ee 49 f1 64 00 00 00 d8 c1 8b 3f cd bb fc f0 00 01 38 ac 02 00 00 00 01 eb a2 34 b1 c4 67 fb 02 00 00 00 00 04 59 5a");
    assert_eq!(decompress_xz(&delta1, 1024).unwrap(), PAYLOAD);
    assert_eq!(decompress_xz(&delta4, 1024).unwrap(), PAYLOAD);
}

#[test]
fn decodes_concatenated_xz_streams_with_mixed_checks() {
    let bytes = decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 00 21 01 16 00 00 00 74 2f e5 a3 01 00 0f 66 69 72 73 74 20 78 7a 20 73 74 72 65 61 6d 0a 00 b7 be 77 8e f0 be 55 1c 00 01 28 10 e5 0b 6c 60 1f b6 f3 7d 01 00 00 00 00 04 59 5a fd 37 7a 58 5a 00 00 01 69 22 de 36 02 00 21 01 16 00 00 00 74 2f e5 a3 01 00 10 73 65 63 6f 6e 64 20 78 7a 20 73 74 72 65 61 6d 0a 00 00 00 00 bd ac 21 af 00 01 25 11 3e 45 c5 a2 90 42 99 0d 01 00 00 00 00 01 59 5a");
    assert_eq!(
        decompress_xz(&bytes, 1024).unwrap(),
        b"first xz stream\nsecond xz stream\n"
    );
    assert!(matches!(
        decompress_xz(&bytes, 10),
        Err(XzError::OutputLimitExceeded { .. })
    ));
}
