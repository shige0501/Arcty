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

#[test]
fn decodes_powerpc_and_sparc_bcj_filters() {
    let mut ppc_expected = Vec::new();
    for i in 0..40u32 {
        let w = 0x48000000 | ((i * 4 + 1) & 0x03FFFFFC) | 1;
        ppc_expected.extend_from_slice(&w.to_be_bytes());
    }
    assert_eq!(decompress_xz(&decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 01 05 00 21 01 16 00 a8 55 69 d4 e0 00 9f 00 46 5d 00 24 00 2c 03 08 60 b5 1e cb f2 f0 75 76 7d 3e 96 3f 52 86 6e d2 9d e3 b3 cb cc af 74 53 20 a0 7a 1c 59 a1 3d 42 ba cf 2e 56 e1 ff 61 f1 57 07 c5 71 bb 14 91 2e 87 77 75 43 cc ed ba 73 e9 5d 79 63 66 1f a3 86 84 00 00 00 e8 89 73 da 53 a0 0e c5 00 01 62 a0 01 00 00 00 7f 82 f2 4e b1 c4 67 fb 02 00 00 00 00 04 59 5a"), 4096).unwrap(), ppc_expected);
    let mut sparc_expected = Vec::new();
    for i in 0..40u32 {
        let w = 0x40000000 | ((i * 4) & 0x3FFFFFFF);
        sparc_expected.extend_from_slice(&w.to_be_bytes());
    }
    assert_eq!(decompress_xz(&decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 01 09 00 21 01 16 00 d3 95 ab a3 e0 00 9f 00 44 5d 00 20 00 30 21 0c 0b a2 1c ce 0e ec 5b 9e a2 24 6a 84 a2 13 7f 69 4c 37 1b 71 18 d3 40 92 f5 4a 31 14 0f bc e3 17 34 db b8 07 ab 1c 9d b5 84 d0 54 0c 3c 37 d4 86 b0 3f c4 91 2f b2 b2 a0 be a9 7f 9e 32 fb 00 00 d0 b4 f0 d2 89 b9 e4 d3 00 01 60 a0 01 00 00 00 74 23 3a 03 b1 c4 67 fb 02 00 00 00 00 04 59 5a"), 4096).unwrap(), sparc_expected);
}

#[test]
fn decodes_x86_bcj_filter_with_protected_bytes() {
    let bytes = decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 01 04 00 21 01 16 00 0d 86 35 1f e0 01 df 00 ee 5d 00 74 01 3c 18 37 4a 52 a8 33 52 30 30 3a 49 b0 5f 7d 96 52 ea 32 c6 59 e1 57 63 9b 17 1f 1a 47 2e fc af 0c 9a 55 cd 53 b0 40 18 1e 2a a0 a9 be 93 40 3a 56 d5 02 ff 20 4b 93 6d c9 75 24 51 0e 0a 7b 21 0b 17 dd b6 ca dd de c9 92 bd 1f bc 85 05 70 d0 3c ef 0c 2b f8 61 5f b1 a6 35 e8 52 ac af 23 b7 f1 1f 43 e7 1d af b7 9c ae 38 f6 96 14 4f b8 36 5e bf 0c f3 91 7c 98 ea e0 e1 fb 8e 42 e8 17 58 e7 b0 54 2d c1 6e f1 1a 8d bd 69 f5 24 89 96 af 04 0d 2c 7e 88 d7 ff f9 01 30 45 92 b6 66 03 e6 08 91 e0 a7 df 50 4d 5a 73 43 a7 85 22 bb a8 e2 a7 89 18 38 ee 91 d7 1f 51 1c 0b bb 99 62 ee c7 cc c4 9c 4f 9f 72 3d 7e b6 6c 04 bc 01 9d d0 16 55 78 9e 6c 03 08 2a 38 78 1d a2 15 ce 9d 91 33 47 7b 1f 9b 76 36 4a 71 98 73 9b 79 00 00 00 7e b8 00 3a 75 82 b1 76 00 01 8a 02 e0 03 00 00 62 4f 87 d2 b1 c4 67 fb 02 00 00 00 00 04 59 5a");
    let expected = decode("e8 00 00 00 ff 90 e8 e8 55 e8 55 00 e9 03 05 07 00 90 e8 e8 55 e8 55 00 e8 06 0a 0e 00 90 e8 e8 55 e8 55 00 e9 09 0f 15 ff 90 e8 e8 55 e8 55 00 e8 0c 14 1c 00 90 e8 e8 55 e8 55 00 e9 0f 19 23 00 90 e8 e8 55 e8 55 00 e8 12 1e 2a ff 90 e8 e8 55 e8 55 00 e9 15 23 31 00 90 e8 e8 55 e8 55 00 e8 18 28 38 00 90 e8 e8 55 e8 55 00 e9 1b 2d 3f ff 90 e8 e8 55 e8 55 00 e8 1e 32 46 00 90 e8 e8 55 e8 55 00 e9 21 37 4d 00 90 e8 e8 55 e8 55 00 e8 24 3c 54 ff 90 e8 e8 55 e8 55 00 e9 27 41 5b 00 90 e8 e8 55 e8 55 00 e8 2a 46 62 00 90 e8 e8 55 e8 55 00 e9 2d 4b 69 ff 90 e8 e8 55 e8 55 00 e8 30 50 70 00 90 e8 e8 55 e8 55 00 e9 33 55 77 00 90 e8 e8 55 e8 55 00 e8 36 5a 7e ff 90 e8 e8 55 e8 55 00 e9 39 5f 85 00 90 e8 e8 55 e8 55 00 e8 3c 64 8c 00 90 e8 e8 55 e8 55 00 e9 3f 69 93 ff 90 e8 e8 55 e8 55 00 e8 42 6e 9a 00 90 e8 e8 55 e8 55 00 e9 45 73 a1 00 90 e8 e8 55 e8 55 00 e8 48 78 a8 ff 90 e8 e8 55 e8 55 00 e9 4b 7d af 00 90 e8 e8 55 e8 55 00 e8 4e 82 b6 00 90 e8 e8 55 e8 55 00 e9 51 87 bd ff 90 e8 e8 55 e8 55 00 e8 54 8c c4 00 90 e8 e8 55 e8 55 00 e9 57 91 cb 00 90 e8 e8 55 e8 55 00 e8 5a 96 d2 ff 90 e8 e8 55 e8 55 00 e9 5d 9b d9 00 90 e8 e8 55 e8 55 00 e8 60 a0 e0 00 90 e8 e8 55 e8 55 00 e9 63 a5 e7 ff 90 e8 e8 55 e8 55 00 e8 66 aa ee 00 90 e8 e8 55 e8 55 00 e9 69 af f5 00 90 e8 e8 55 e8 55 00 e8 6c b4 fc ff 90 e8 e8 55 e8 55 00 e9 6f b9 03 00 90 e8 e8 55 e8 55 00 e8 72 be 0a 00 90 e8 e8 55 e8 55 00 e9 75 c3 11 ff 90 e8 e8 55 e8 55 00");
    assert_eq!(decompress_xz(&bytes, 8192).unwrap(), expected);
}

#[test]
fn decodes_armthumb_bcj_filter() {
    assert_eq!(decompress_xz(&decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 01 08 00 21 01 16 00 76 46 f7 68 01 00 9f 00 f0 02 f8 07 f3 09 fa 0e f6 10 fc 15 f1 17 fe 1c f4 1e f8 23 f7 25 fa 2a f2 2c fc 31 f5 33 fe 38 f0 3a f8 3f f3 41 fa 46 f6 48 fc 4d f1 4f fe 54 f4 56 f8 5b f7 5d fa 62 f2 64 fc 69 f5 6b fe 70 f0 72 f8 77 f3 79 fa 7e f6 80 fc 85 f1 87 fe 8c f4 8e f8 93 f7 95 fa 9a f2 9c fc a1 f5 a3 fe a8 f0 aa f8 af f3 b1 fa b6 f6 b8 fc bd f1 bf fe c4 f4 c6 f8 cb f7 cd fa d2 f2 d4 fc d9 f5 db fe e0 f0 e2 f8 e7 f3 e9 fa ee f6 f0 fc f5 f1 f7 fe fc f4 fe f8 03 f7 05 fb 0a f2 0c fd 11 f5 13 ff 00 ba e8 2b 41 c5 f2 d5 25 00 01 b8 01 a0 01 00 00 47 1f 05 44 b1 c4 67 fb 02 00 00 00 00 04 59 5a"), 8192).unwrap(), decode("00 f0 00 f8 07 f3 05 fa 0e f6 0a fc 15 f1 0f fe 1c f4 14 f8 23 f7 19 fa 2a f2 1e fc 31 f5 23 fe 38 f0 28 f8 3f f3 2d fa 46 f6 32 fc 4d f1 37 fe 54 f4 3c f8 5b f7 41 fa 62 f2 46 fc 69 f5 4b fe 70 f0 50 f8 77 f3 55 fa 7e f6 5a fc 85 f1 5f fe 8c f4 64 f8 93 f7 69 fa 9a f2 6e fc a1 f5 73 fe a8 f0 78 f8 af f3 7d fa b6 f6 82 fc bd f1 87 fe c4 f4 8c f8 cb f7 91 fa d2 f2 96 fc d9 f5 9b fe e0 f0 a0 f8 e7 f3 a5 fa ee f6 aa fc f5 f1 af fe fc f4 b4 f8 03 f7 b9 fa 0a f2 be fc 11 f5 c3 fe"));
}

#[test]
fn decodes_ia64_bcj_filter() {
    assert_eq!(decompress_xz(&decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 02 01 06 00 21 01 16 00 06 27 fd 52 e0 02 7f 00 62 5d 00 08 00 35 65 c8 4a 0c 1d 26 36 86 15 0a 4e ad 84 24 e0 58 a7 d1 1b b8 7b ad a5 d5 7d 3c eb bd 8a 55 69 bc e3 fc 45 f4 9e 8c 9b 53 e7 46 86 96 1b da 7f 5d 75 6d a2 c1 60 1f 01 10 5c 4f 82 c6 72 34 18 10 c1 9b 41 1e d1 dc 14 b5 af 27 c8 25 25 57 48 f4 e7 f4 3d 27 de 36 38 3b 5b ac f6 2d d6 20 00 00 00 00 83 06 96 e6 30 70 5a 31 00 01 7e 80 05 00 00 00 cc f8 45 74 b1 c4 67 fb 02 00 00 00 00 04 59 5a"), 8192).unwrap(), decode("10 00 00 00 00 00 00 00 00 00 00 00 70 00 00 50 10 00 00 00 00 00 00 00 00 00 00 00 40 01 00 51 10 00 00 00 00 00 00 00 00 00 00 00 10 02 00 50 10 00 00 00 00 00 00 00 00 00 00 00 e0 02 00 51 10 00 00 00 00 00 00 00 00 00 00 00 b0 03 00 50 10 00 00 00 00 00 00 00 00 00 00 00 80 04 00 51 10 00 00 00 00 00 00 00 00 00 00 00 50 05 00 50 10 00 00 00 00 00 00 00 00 00 00 00 20 06 00 51 10 00 00 00 00 00 00 00 00 00 00 00 f0 06 00 50 10 00 00 00 00 00 00 00 00 00 00 00 c0 07 00 51 10 00 00 00 00 00 00 00 00 00 00 00 90 08 00 50 10 00 00 00 00 00 00 00 00 00 00 00 60 09 00 51 10 00 00 00 00 00 00 00 00 00 00 00 30 0a 00 50 10 00 00 00 00 00 00 00 00 00 00 00 00 0b 00 51 10 00 00 00 00 00 00 00 00 00 00 00 d0 0b 00 50 10 00 00 00 00 00 00 00 00 00 00 00 a0 0c 00 51 10 00 00 00 00 00 00 00 00 00 00 00 70 0d 00 50 10 00 00 00 00 00 00 00 00 00 00 00 40 0e 00 51 10 00 00 00 00 00 00 00 00 00 00 00 10 0f 00 50 10 00 00 00 00 00 00 00 00 00 00 00 e0 0f 00 51 10 00 00 00 00 00 00 00 00 00 00 00 b0 10 00 50 10 00 00 00 00 00 00 00 00 00 00 00 80 11 00 51 10 00 00 00 00 00 00 00 00 00 00 00 50 12 00 50 10 00 00 00 00 00 00 00 00 00 00 00 20 13 00 51 10 00 00 00 00 00 00 00 00 00 00 00 f0 13 00 50 10 00 00 00 00 00 00 00 00 00 00 00 c0 14 00 51 10 00 00 00 00 00 00 00 00 00 00 00 90 15 00 50 10 00 00 00 00 00 00 00 00 00 00 00 60 16 00 51 10 00 00 00 00 00 00 00 00 00 00 00 30 17 00 50 10 00 00 00 00 00 00 00 00 00 00 00 00 18 00 51 10 00 00 00 00 00 00 00 00 00 00 00 d0 18 00 50 10 00 00 00 00 00 00 00 00 00 00 00 a0 19 00 51 10 00 00 00 00 00 00 00 00 00 00 00 70 1a 00 50 10 00 00 00 00 00 00 00 00 00 00 00 40 1b 00 51 10 00 00 00 00 00 00 00 00 00 00 00 10 1c 00 50 10 00 00 00 00 00 00 00 00 00 00 00 e0 1c 00 51 10 00 00 00 00 00 00 00 00 00 00 00 b0 1d 00 50 10 00 00 00 00 00 00 00 00 00 00 00 80 1e 00 51 10 00 00 00 00 00 00 00 00 00 00 00 50 1f 00 50 10 00 00 00 00 00 00 00 00 00 00 00 20 20 00 51"));
}

#[test]
fn decodes_multiple_xz_blocks_in_order() {
    let bytes = decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 03 c0 1f 80 02 21 01 16 00 00 00 00 17 66 01 12 e0 00 ff 00 17 5d 00 18 0c 42 92 6a 67 bc 0e d1 33 2c e4 cc 42 29 c0 9c 48 3d 39 3e 00 00 00 00 c6 34 cb f9 1f d9 b6 3d 03 c0 1f 80 02 21 01 16 00 00 00 00 17 66 01 12 e0 00 ff 00 17 5d 00 18 0c 42 92 6a 67 bc 0e d1 33 2c e4 cc 42 29 c0 9c 48 3d 39 3e 00 00 00 00 c6 34 cb f9 1f d9 b6 3d 03 c0 1f 80 02 21 01 16 00 00 00 00 17 66 01 12 e0 00 ff 00 17 5d 00 18 0c 42 92 6a 67 bc 0e d1 33 2c e4 cc 42 29 c0 9c 48 3d 39 3e 00 00 00 00 c6 34 cb f9 1f d9 b6 3d 03 c0 1f 80 02 21 01 16 00 00 00 00 17 66 01 12 e0 00 ff 00 17 5d 00 18 0c 42 92 6a 67 bc 0e d1 33 2c e4 cc 42 29 c0 9c 48 3d 39 3e 00 00 00 00 c6 34 cb f9 1f d9 b6 3d 00 04 37 80 02 37 80 02 37 80 02 37 80 02 00 00 8c 13 25 9a ac 27 3e 2d 04 00 00 00 00 04 59 5a");
    let expected = b"0123456789abcdef".repeat(64);
    assert_eq!(decompress_xz(&bytes, 4096).unwrap(), expected);
    assert!(matches!(
        decompress_xz(&bytes, 10),
        Err(XzError::OutputLimitExceeded { .. })
    ));
}

#[test]
fn decodes_arm64_bcj_filter() {
    let mut expected = Vec::new();
    for i in 0..40u32 {
        expected.extend_from_slice(&(0x94000000u32 | ((i * 7 + 3) & 0x03FFFFFF)).to_le_bytes());
    }
    assert_eq!(decompress_xz(&decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 04 c1 4f a0 01 0a 00 21 01 16 00 00 00 00 00 00 78 51 10 25 e0 00 9f 00 47 5d 00 01 80 35 46 94 ab 1d c6 37 74 6b be 1e a3 10 cc c3 a4 e5 70 79 70 ad a2 6d 7b 49 14 10 1c 3b 54 ad c3 9c d8 56 35 51 7a f3 a6 df 41 3d 94 d1 71 68 03 80 3f 66 d1 01 25 62 4f 4d 4e 71 98 e0 ba a5 a1 ae d9 0d ed be 00 00 bc 8f 04 25 ba 40 d5 15 00 01 6b a0 01 00 00 00 b7 d3 fd 69 b1 c4 67 fb 02 00 00 00 00 04 59 5a"), 4096).unwrap(), expected);
}

#[test]
fn decodes_riscv_bcj_filter() {
    let mut expected = Vec::new();
    for i in 0..12u32 {
        expected
            .extend_from_slice(&(0x000000EFu32 | (((i * 12345) & 0xFFFFF) << 12)).to_le_bytes());
        expected.extend_from_slice(
            &(0x00000017u32 | ((1 + (i % 5)) << 7) | (((i * 77) & 0xFFFFF) << 12)).to_le_bytes(),
        );
        expected.extend_from_slice(&(((1 + (i % 5)) << 15) | 0x03 | ((i * 3) << 20)).to_le_bytes());
    }
    assert_eq!(decompress_xz(&decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 04 c1 7c 90 01 0b 00 21 01 16 00 00 00 00 00 00 f8 02 50 34 e0 00 8f 00 74 5d 00 77 80 30 02 e2 f7 80 21 0e e6 ac 06 3f b6 23 f6 2f f2 7b c8 50 61 f7 1c ad 30 1e 52 ea a3 ba ee 20 83 76 17 64 95 a5 27 6d 59 07 04 a1 35 8f fe 0b 76 b4 68 c3 e8 7b 81 90 dd e7 e2 e8 ca c4 47 9b a0 bf 07 e7 cf 2b 4a 5a 6e 39 f1 1e 0e 53 4b 63 48 47 da 87 52 2a 6f 22 42 ea d7 1e bc b6 02 37 1b 3e 45 94 e9 cf 86 e8 2d 00 c0 be 56 97 a9 ac 6e d9 b5 00 e6 82 3c ad a2 49 cc 59 00 01 98 01 90 01 00 00 d0 e2 82 b3 b1 c4 67 fb 02 00 00 00 00 04 59 5a"), 4096).unwrap(), expected);
}

#[test]
fn malformed_and_truncated_xz_inputs_never_panic_and_respect_limit() {
    let good = decode(CRC32);
    let limit = 1024u64;
    for length in 0..good.len() {
        if let Ok(out) = decompress_xz(&good[..length], limit) {
            assert!(out.len() as u64 <= limit);
        }
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            if let Ok(out) = decompress_xz(&mutated, limit) {
                assert!(out.len() as u64 <= limit);
            }
        }
    }
}

#[test]
fn range_input_decodes_reference_streams() {
    use arcty_codecs::xz::{decompress_xz_input_to_sink, XzInput};
    struct Access<'a> {
        data: &'a [u8],
        reads: std::cell::Cell<usize>,
    }
    impl XzInput for Access<'_> {
        fn len(&self) -> usize {
            self.data.len()
        }
        fn read_range(&self, start: usize, len: usize) -> Result<Vec<u8>, XzError> {
            self.reads.set(self.reads.get() + 1);
            let end = start.checked_add(len).ok_or(XzError::Truncated)?;
            self.data
                .get(start..end)
                .map(|bytes| bytes.to_vec())
                .ok_or(XzError::Truncated)
        }
    }
    for hex in [CRC64, CRC32, NONE] {
        let bytes = decode(hex);
        let access = Access {
            data: &bytes,
            reads: std::cell::Cell::new(0),
        };
        let mut output = Vec::new();
        let written = decompress_xz_input_to_sink(&access, 1024, &mut |chunk| {
            output.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        assert_eq!(written as usize, PAYLOAD_LEN);
        assert_eq!(output, PAYLOAD);
        assert!(access.reads.get() >= 5);
    }
}

#[test]
fn range_input_decodes_concatenated_streams_in_order() {
    use arcty_codecs::xz::{decompress_xz_input_streams_to_sink, XzInput};
    struct Access<'a> {
        data: &'a [u8],
    }
    impl XzInput for Access<'_> {
        fn len(&self) -> usize {
            self.data.len()
        }
        fn read_range(&self, start: usize, len: usize) -> Result<Vec<u8>, XzError> {
            let end = start.checked_add(len).ok_or(XzError::Truncated)?;
            self.data
                .get(start..end)
                .map(|bytes| bytes.to_vec())
                .ok_or(XzError::Truncated)
        }
    }
    let mut joined = decode(CRC64);
    joined.extend_from_slice(&decode(CRC32));
    joined.extend_from_slice(&decode(NONE));
    let access = Access { data: &joined };
    let mut output = Vec::new();
    let written = decompress_xz_input_streams_to_sink(&access, 10_000, &mut |chunk| {
        output.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(written as usize, PAYLOAD_LEN * 3);
    let mut expected = Vec::new();
    for _ in 0..3 {
        expected.extend_from_slice(PAYLOAD);
    }
    assert_eq!(output, expected);
}

#[test]
fn single_block_lzma2_streaming_propagates_sink_failure() {
    let bytes = decode(CRC64);
    let result = decompress_xz_to_sink(&bytes, 1024, &mut |_| Err("sink full".to_owned()));
    assert!(matches!(result, Err(XzError::Sink(_))), "{result:?}");
    let result = decompress_xz_to_sink(&bytes, 10, &mut |_| Ok(()));
    assert!(
        matches!(result, Err(XzError::OutputLimitExceeded { .. })),
        "{result:?}"
    );
}

#[test]
fn decodes_multi_filter_delta_and_x86_chain() {
    let bytes = decode("fd 37 7a 58 5a 00 00 04 e6 d6 b4 46 05 c2 33 b0 04 03 01 03 04 00 21 01 16 00 00 00 00 00 00 00 06 f4 50 76 e0 02 2f 00 2b 5d 00 34 19 49 ee 1c 4b 24 59 09 6a d5 2c 21 84 32 1d ed 74 25 3a 6c b9 f8 19 5f 08 8a 71 9a 49 bb c5 e4 a3 70 2f e4 a2 e8 de 13 00 00 00 00 eb e5 12 1c 5b 4d 5a a2 00 01 53 b0 04 00 00 00 c7 31 ea d6 b1 c4 67 fb 02 00 00 00 00 04 59 5a");
    let expected = b"hello xz multi filter chain\n".repeat(20);
    assert_eq!(decompress_xz(&bytes, 4096).unwrap(), expected);
    let mut streamed = Vec::new();
    let written = decompress_xz_to_sink(&bytes, 4096, &mut |chunk| {
        streamed.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(written as usize, expected.len());
    assert_eq!(streamed, expected);
}
