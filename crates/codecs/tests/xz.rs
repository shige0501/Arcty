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
