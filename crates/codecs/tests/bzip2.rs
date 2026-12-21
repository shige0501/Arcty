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

#[test]
fn decodes_concatenated_bzip2_streams() {
    let bytes = decode("42 5a 68 39 31 41 59 26 53 59 cd be af e5 00 00 03 d9 80 00 10 40 00 10 00 33 22 1c 10 20 00 22 99 30 d1 94 20 1a 00 06 10 a3 7b 80 cd 2e 2f 8b b9 22 9c 28 48 66 df 57 f2 80 42 5a 68 39 31 41 59 26 53 59 cd 5a f0 e4 00 00 07 59 80 00 10 40 00 10 00 3e 03 9c 10 20 00 31 4c 00 01 43 4c 03 29 0f e3 2d ca c1 40 11 2c 7e 2e e4 8a 70 a1 21 9a b5 e1 c8");
    assert_eq!(
        decompress_bzip2(&bytes, 1024).unwrap(),
        b"first bz2 stream\nsecond bz2 stream\n"
    );
    assert!(matches!(
        decompress_bzip2(&bytes, 10),
        Err(Bz2Error::OutputLimitExceeded { .. })
    ));
}

#[test]
fn malformed_and_truncated_bzip2_inputs_never_panic_and_respect_limit() {
    let good = decode("42 5a 68 39 31 41 59 26 53 59 da 82 d9 fc 00 00 4f d9 80 00 10 40 00 10 00 16 64 d0 90 20 00 50 80 00 01 4a a0 0d 0d 37 26 09 b9 3c 27 04 f0 98 27 44 c9 3e 27 a4 e0 4c 93 24 f4 98 26 49 f8 bb 92 29 c2 84 86 d4 16 cf e0");
    let limit = 1024u64;
    for length in 0..good.len() {
        if let Ok(out) = decompress_bzip2(&good[..length], limit) {
            assert!(out.len() as u64 <= limit);
        }
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            if let Ok(out) = decompress_bzip2(&mutated, limit) {
                assert!(out.len() as u64 <= limit);
            }
        }
    }
}

#[test]
fn reader_streaming_matches_slice_decoder() {
    use arcty_codecs::bzip2::decompress_bzip2_reader_to_sink;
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
    let good = decode("42 5a 68 39 31 41 59 26 53 59 da 82 d9 fc 00 00 4f d9 80 00 10 40 00 10 00 16 64 d0 90 20 00 50 80 00 01 4a a0 0d 0d 37 26 09 b9 3c 27 04 f0 98 27 44 c9 3e 27 a4 e0 4c 93 24 f4 98 26 49 f8 bb 92 29 c2 84 86 d4 16 cf e0");
    let expected = decompress_bzip2(&good, 4096).unwrap();
    let mut output = Vec::new();
    decompress_bzip2_reader_to_sink(
        Chunked {
            data: &good,
            pos: 0,
        },
        4096,
        &mut |chunk| {
            output.extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(output, expected);
}

#[test]
fn malformed_reader_bzip2_inputs_never_panic() {
    use arcty_codecs::bzip2::decompress_bzip2_reader_to_sink;
    let good = decode("42 5a 68 39 31 41 59 26 53 59 da 82 d9 fc 00 00 4f d9 80 00 10 40 00 10 00 16 64 d0 90 20 00 50 80 00 01 4a a0 0d 0d 37 26 09 b9 3c 27 04 f0 98 27 44 c9 3e 27 a4 e0 4c 93 24 f4 98 26 49 f8 bb 92 29 c2 84 86 d4 16 cf e0");
    for length in 0..good.len() {
        let _ = decompress_bzip2_reader_to_sink(&good[..length], 4096, &mut |_| Ok(()));
    }
    for index in 0..good.len().min(16) {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            let _ = decompress_bzip2_reader_to_sink(&mutated[..], 4096, &mut |_| Ok(()));
        }
    }
}
