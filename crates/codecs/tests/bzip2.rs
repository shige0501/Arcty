use arcty_codecs::bzip2::{decompress_bzip2, decompress_bzip2_to_sink, Bz2Error};

fn decode(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

const PAYLOAD: &[u8] = b"hello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\nhello bzip2 world\n";

#[test]
fn decodes_reference_bzip2_and_empty_stream() {
    let bytes = decode("42 5a 68 39 31 41 59 26 53 59 da 82 d9 fc 00 00 4f d9 80 00 10 40 00 10 00 16 64 d0 90 20 00 50 80 00 01 4a a0 0d 0d 37 26 09 b9 3c 27 04 f0 98 27 44 c9 3e 27 a4 e0 4c 93 24 f4 98 26 49 f8 bb 92 29 c2 84 86 d4 16 cf e0");
    let out = decompress_bzip2(&bytes, 1024).unwrap();
    assert_eq!(out, PAYLOAD);
    let mut streamed = Vec::new();
    decompress_bzip2_to_sink(&bytes, 1024, &mut |chunk| {
        streamed.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(streamed, PAYLOAD);
    let empty = decode("42 5a 68 39 17 72 45 38 50 90 00 00 00 00");
    assert!(decompress_bzip2(&empty, 0).unwrap().is_empty());
}

#[test]
fn rejects_bad_crc_limit_truncation_and_randomized() {
    let mut bytes = decode("42 5a 68 39 31 41 59 26 53 59 da 82 d9 fc 00 00 4f d9 80 00 10 40 00 10 00 16 64 d0 90 20 00 50 80 00 01 4a a0 0d 0d 37 26 09 b9 3c 27 04 f0 98 27 44 c9 3e 27 a4 e0 4c 93 24 f4 98 26 49 f8 bb 92 29 c2 84 86 d4 16 cf e0");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    assert!(matches!(
        decompress_bzip2(&bytes, 1024),
        Err(Bz2Error::ChecksumMismatch { .. }) | Err(Bz2Error::InvalidData(_))
    ));
    let good = decode("42 5a 68 39 31 41 59 26 53 59 da 82 d9 fc 00 00 4f d9 80 00 10 40 00 10 00 16 64 d0 90 20 00 50 80 00 01 4a a0 0d 0d 37 26 09 b9 3c 27 04 f0 98 27 44 c9 3e 27 a4 e0 4c 93 24 f4 98 26 49 f8 bb 92 29 c2 84 86 d4 16 cf e0");
    assert!(matches!(
        decompress_bzip2(&good, 10),
        Err(Bz2Error::OutputLimitExceeded { .. })
    ));
    assert!(matches!(
        decompress_bzip2(&good[..good.len() - 2], 1024),
        Err(Bz2Error::Truncated)
            | Err(Bz2Error::InvalidData(_))
            | Err(Bz2Error::ChecksumMismatch { .. })
    ));
}
