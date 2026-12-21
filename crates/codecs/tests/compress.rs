use arcty_codecs::compress::{decompress_compress, decompress_compress_to_sink, CompressError};

fn decode(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

#[test]
fn decodes_unix_compress_reference_stream_and_limits() {
    let bytes = decode("1f 9d 90 68 ca b0 61 f3 06 c4 98 37 6d e0 c8 29 33 67 0e 88 3b 6f e4 b0 21 a3 20 e0 c0 82 07 13 2e 6c f8 30 e2 c4 8a 02 09 1a 44 a8 90 a1 43 88 12 29 5a 14 99 b1 24 47 94 1f 57 62 24 b9 f1 a4 47 95 21 67 6a 34 d9 31 25 c8 8b 23 77 be bc f9 93 25 4d 9e 30 71 02 6d 59 b3 67 cc 9c 41 5d da f4 29 33 6a d3 a4 45 75 4a 75 aa d4 a8 d0 a9 4f 97 1e 1d 4a 15 2a 53 a4 44 ab 9e 25 1b d6 eb 56 ac 6a c7 82 ed aa f5 6a 5a b3 72 b9 2a 00");
    let expected = b"hello compress world\n".repeat(20);
    assert_eq!(decompress_compress(&bytes, 4096).unwrap(), expected);
    let mut streamed = Vec::new();
    decompress_compress_to_sink(&bytes, 4096, &mut |chunk| {
        streamed.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(streamed, expected);
    assert!(matches!(
        decompress_compress(&bytes, 10),
        Err(CompressError::OutputLimitExceeded { .. })
    ));
    assert!(matches!(
        decompress_compress(&decode("1f 9d 91"), 4096),
        Err(CompressError::InvalidHeader(_))
    ));
}

#[test]
fn malformed_and_truncated_unix_compress_inputs_never_panic() {
    let good = decode("1f 9d 90 68 ca b0 61 f3 06 c4 98 37 6d e0 c8 29 33 67 0e 88 3b 6f e4 b0 21 a3 20 e0 c0 82 07 13 2e 6c f8 30 e2 c4 8a 02 09 1a 44 a8 90 a1 43 88 12 29 5a 14 99 b1 24 47 94 1f 57 62 24 b9 f1 a4 47 95 21 67 6a 34 d9 31 25 c8 8b 23 77 be bc f9 93 25 4d 9e 30 71 02 6d 59 b3 67 cc 9c 41 5d da f4 29 33 6a d3 a4 45 75 4a 75 aa d4 a8 d0 a9 4f 97 1e 1d 4a 15 2a 53 a4 44 ab 9e 25 1b d6 eb 56 ac 6a c7 82 ed aa f5 6a 5a b3 72 b9 2a 00");
    let limit = 4096u64;
    for length in 0..good.len() {
        if let Ok(out) = decompress_compress(&good[..length], limit) {
            assert!(out.len() as u64 <= limit);
        }
    }
    for index in 0..good.len() {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            if let Ok(out) = decompress_compress(&mutated, limit) {
                assert!(out.len() as u64 <= limit);
            }
        }
    }
}

#[test]
fn reader_streaming_matches_slice_decoder() {
    use arcty_codecs::compress::decompress_compress_reader_to_sink;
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
    let bytes = decode("1f 9d 90 68 ca b0 61 f3 06 c4 98 37 6d e0 c8 29 33 67 0e 88 3b 6f e4 b0 21 a3 20 e0 c0 82 07 13 2e 6c f8 30 e2 c4 8a 02 09 1a 44 a8 90 a1 43 88 12 29 5a 14 99 b1 24 47 94 1f 57 62 24 b9 f1 a4 47 95 21 67 6a 34 d9 31 25 c8 8b 23 77 be bc f9 93 25 4d 9e 30 71 02 6d 59 b3 67 cc 9c 41 5d da f4 29 33 6a d3 a4 45 75 4a 75 aa d4 a8 d0 a9 4f 97 1e 1d 4a 15 2a 53 a4 44 ab 9e 25 1b d6 eb 56 ac 6a c7 82 ed aa f5 6a 5a b3 72 b9 2a 00");
    let expected = b"hello compress world\n".repeat(20);
    let mut output = Vec::new();
    decompress_compress_reader_to_sink(
        Chunked {
            data: &bytes,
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
fn malformed_reader_unix_compress_inputs_never_panic() {
    use arcty_codecs::compress::decompress_compress_reader_to_sink;
    let good = decode("1f 9d 90 68 ca b0 61 f3 06 c4 98 37 6d e0 c8 29 33 67 0e 88 3b 6f e4 b0 21 a3 20 e0 c0 82 07 13 2e 6c f8 30 e2 c4 8a 02 09 1a 44 a8 90 a1 43 88 12 29 5a 14 99 b1 24 47 94 1f 57 62 24 b9 f1 a4 47 95 21 67 6a 34 d9 31 25 c8 8b 23 77 be bc f9 93 25 4d 9e 30 71 02 6d 59 b3 67 cc 9c 41 5d da f4 29 33 6a d3 a4 45 75 4a 75 aa d4 a8 d0 a9 4f 97 1e 1d 4a 15 2a 53 a4 44 ab 9e 25 1b d6 eb 56 ac 6a c7 82 ed aa f5 6a 5a b3 72 b9 2a 00");
    for length in 0..good.len() {
        let _ = decompress_compress_reader_to_sink(&good[..length], 4096, &mut |_| Ok(()));
    }
    for index in 0..good.len().min(16) {
        for bit in 0..8u8 {
            let mut mutated = good.clone();
            mutated[index] ^= 1 << bit;
            let _ = decompress_compress_reader_to_sink(&mutated[..], 4096, &mut |_| Ok(()));
        }
    }
}
