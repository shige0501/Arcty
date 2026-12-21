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

#[test]
fn decodes_arm_bcj_filter() {
    let bytes = decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 01 07 00 21 01 16 00 a3 f4 a1 99 01 01 3f 02 00 00 eb 0a 03 05 eb 12 06 0a eb 1a 09 0f eb 22 0c 14 eb 2a 0f 19 eb 32 12 1e eb 3a 15 23 eb 42 18 28 eb 4a 1b 2d eb 52 1e 32 eb 5a 21 37 eb 62 24 3c eb 6a 27 41 eb 72 2a 46 eb 7a 2d 4b eb 82 30 50 eb 8a 33 55 eb 92 36 5a eb 9a 39 5f eb a2 3c 64 eb aa 3f 69 eb b2 42 6e eb ba 45 73 eb c2 48 78 eb ca 4b 7d eb d2 4e 82 eb da 51 87 eb e2 54 8c eb ea 57 91 eb f2 5a 96 eb fa 5d 9b eb 02 61 a0 eb 0a 64 a5 eb 12 67 aa eb 1a 6a af eb 22 6d b4 eb 2a 6f b9 eb 32 72 be eb 3a 75 c3 eb 42 78 c8 eb 4a 7b cd eb 52 7e d2 eb 5a 81 d7 eb 62 84 dc eb 6a 87 e1 eb 72 8a e6 eb 7a 8d eb eb 82 90 f0 eb 8a 93 f5 eb 92 96 fa eb 9a 99 ff eb a2 9c 04 eb aa 9f 09 eb b2 a2 0e eb ba a5 13 eb c2 a8 18 eb ca ab 1d eb d2 ae 22 eb da b1 27 eb e2 b4 2c eb ea b7 31 eb f2 ba 36 eb fa bd 3b eb 02 c1 40 eb 0a c4 45 eb 12 c7 4a eb 1a ca 4f eb 22 cd 54 eb 2a d0 59 eb 32 d3 5e eb 3a d6 63 eb 42 d9 68 eb 4a dc 6d eb 52 de 72 eb 5a e1 77 eb 62 e4 7c eb 6a e7 81 eb 72 ea 86 eb 7a ed 8b eb 00 af 68 e3 0d d2 b4 61 b4 00 01 d8 02 c0 02 00 00 97 23 31 32 b1 c4 67 fb 02 00 00 00 00 04 59 5a");
    let mut expected = Vec::new();
    for i in 0..80u32 {
        expected.extend_from_slice(&[(i * 7) as u8, (i * 3) as u8, (i * 5) as u8, 0xEB]);
    }
    assert_eq!(decompress_xz(&bytes, 4096).unwrap(), expected);
}
